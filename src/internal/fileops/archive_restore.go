package fileops

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/zeebo/blake3"
)

// restoreChecker lives only inside unpack, while all original directory
// observations and published identities (including copy fallbacks) are held.
type restoreChecker struct {
	manifest *VerifiedArchive
	digest   *blake3.Hasher
	cancel   CancelFunc
	strict   bool
}

func newRestoreChecker(opts UnpackOptions) *restoreChecker {
	if opts.Manifest == nil {
		return nil
	}
	return &restoreChecker{manifest: opts.Manifest, digest: blake3.New(), cancel: opts.Cancel, strict: opts.VerifyRestored}
}

func (c *restoreChecker) close() {
	if c != nil {
		clearArchiveHash(c.digest)
	}
}

func (c *restoreChecker) matches(e *archiveEntry, written int64) bool {
	return e != nil && written == e.size && bytes.Equal(c.digest.Sum(nil), e.digest[:])
}

// Never wrap an unsupported timestamp through UnixNano or reopen a name to set
// attributes. Failure to restore an attribute must not destroy verified data.
func restoreHandleTime(f *os.File, want time.Time) bool {
	if !time.Unix(0, want.UnixNano()).Equal(want) {
		return false
	}
	if err := setUnpackModTime(f, want); err != nil {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.ModTime().Equal(want)
}

func (c *restoreChecker) directoryTimes(dirs *unpackDirectories) error {
	created := make(map[string]bool, len(dirs.missing))
	for _, name := range dirs.missing {
		created[name] = true
	}
	for i := len(c.manifest.entries) - 1; i >= 0; i-- {
		e := &c.manifest.entries[i]
		if !e.directory || e.modified.IsZero() {
			continue
		}
		if c.cancel != nil && c.cancel() {
			return errZIPCancelled
		}
		name := filepath.FromSlash(e.name)
		root, err := dirs.open(name, false)
		if err != nil {
			return err
		}
		ok := false
		if created[name] {
			// A pre-existing directory may contain unrelated files. Only
			// newly created directories belong to this operation.
			f, openErr := root.Open(".")
			if openErr == nil {
				ok = restoreHandleTime(f, e.modified)
				err = f.Close()
			}
		} else {
			info, statErr := root.Stat(".")
			ok = statErr == nil && info.ModTime().Equal(e.modified)
		}
		if err = errors.Join(err, dirs.close(root)); err != nil {
			return errors.Join(ErrUnpackCleanupIncomplete, err)
		}
		if !ok {
			c.manifest.summary.MetadataDifferences++
		}
	}
	return nil
}

// finish runs only after publication and directory synchronization. Late
// failures affect the report, never the truth that the files were published.
func (c *restoreChecker) finish(dirs *unpackDirectories, files []stagedUnpackEntry, buf []byte) {
	report := &c.manifest.summary
	report.Extracted = true
	for i := range files {
		if files[i].metadataIssue {
			report.MetadataDifferences++
		}
	}
	if !c.strict {
		return
	}
	report.Readback = ReadbackMatch
	for i := range files {
		if c.cancel != nil && c.cancel() {
			report.Readback = ReadbackCancelled
			return
		}
		if err := c.verifyFile(dirs, &files[i], buf); err != nil {
			report.Readback = classifyReadback(err)
			return
		}
	}
	// Count only inside directories we created. Other content already in
	// the chosen parent is never part of this restore.
	if len(dirs.missing) > 0 {
		children := make(map[string]int, len(dirs.missing))
		for _, e := range c.manifest.entries {
			children[filepath.Dir(filepath.FromSlash(e.name))]++
		}
		for _, name := range dirs.missing {
			if err := c.verifyDirectory(dirs, name, children[name]); err != nil {
				report.Readback = classifyReadback(err)
				return
			}
		}
	}
	if c.cancel != nil && c.cancel() {
		report.Readback = ReadbackCancelled
	}
}

func classifyReadback(err error) ArchiveReadback {
	switch {
	case errors.Is(err, errZIPCancelled):
		return ReadbackCancelled
	case errors.Is(err, ErrInvalidArchiveManifest), errors.Is(err, os.ErrNotExist), errors.Is(err, ErrArchiveSelectionChanged):
		return ReadbackMismatch
	default:
		return ReadbackUnavailable
	}
}

func (c *restoreChecker) verifyDirectory(dirs *unpackDirectories, name string, count int) (err error) {
	root, err := dirs.open(name, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dirs.close(root)) }()
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	for {
		if c.cancel != nil && c.cancel() {
			return errZIPCancelled
		}
		names, e := f.Readdirnames(32)
		count -= len(names)
		if count < 0 {
			return ErrArchiveSelectionChanged
		}
		if e == io.EOF { //nolint:errorlint // Only clean EOF ends enumeration.
			if count != 0 {
				return ErrArchiveSelectionChanged
			}
			return nil
		}
		if e != nil {
			return e
		}
		if len(names) == 0 {
			return io.ErrNoProgress
		}
	}
}

type readbackSource struct {
	*os.File
	cancel CancelFunc
}

func (r readbackSource) Read(b []byte) (int, error) {
	if r.cancel != nil && r.cancel() {
		return 0, errZIPCancelled
	}
	return r.File.Read(b)
}

func (c *restoreChecker) verifyFile(dirs *unpackDirectories, entry *stagedUnpackEntry, buf []byte) (err error) {
	parent := filepath.Dir(entry.targetName)
	root, err := dirs.open(parent, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, dirs.close(root)) }()
	if err = entry.checkPublished(root, entry.publishedInfo); err != nil {
		return errors.Join(ErrArchiveSelectionChanged, err)
	}
	f, err := openZIPInputInRoot(root, filepath.Base(entry.targetName))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	before, err := f.Stat()
	if err != nil {
		return err
	}
	if !before.Mode().IsRegular() || !os.SameFile(before, entry.publishedInfo) || before.Size() != entry.manifest.size {
		return ErrArchiveSelectionChanged
	}
	sum, err := digestArchiveFile(context.Background(), c.digest, readbackSource{File: f, cancel: c.cancel}, before.Size(), buf, nil, nil)
	if err != nil {
		return err
	}
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if sum != entry.manifest.digest || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return ErrArchiveSelectionChanged
	}
	if !entry.metadataIssue && entry.modified != nil && !after.ModTime().Equal(*entry.modified) {
		c.manifest.summary.MetadataDifferences++
	}
	if err = entry.checkPublished(root, after); err != nil {
		return errors.Join(ErrArchiveSelectionChanged, err)
	}
	return dirs.verify(parent)
}
