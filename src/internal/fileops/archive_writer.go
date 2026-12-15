package fileops

import (
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/secret"
	"archive/zip"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/zeebo/blake3"
)

// ArchiveFingerprint comes from the first successful read of a provider
// document. Its time is the original timestamp, not the staging copy's.
type ArchiveFingerprint struct {
	Size     int64
	Digest   [32]byte
	Modified time.Time
	HasTime  bool // Distinguishes a reported UTC year-one timestamp from absence.
}

// ArchiveInputCloseError identifies an input cleanup failure independently
// of the reason archive production stopped.
type ArchiveInputCloseError struct{ err error }

func (*ArchiveInputCloseError) Error() string { return "archive input close failed" }

func (err *ArchiveInputCloseError) Unwrap() error { return err.err }

func closeArchiveInput(input io.Closer) error {
	if err := input.Close(); err != nil {
		return &ArchiveInputCloseError{err: err}
	}
	return nil
}

// ArchiveEvidence is local to the operation. Only accepted paths and a subset
// bit leave the sender in the authenticated payload. Keys are local paths.
type ArchiveEvidence struct {
	Files       map[string]ArchiveFingerprint
	Directories map[string]time.Time // Only paths with a reported modification time.
	Subset      bool
	SingleName  string // Approved name for a single compressed provider copy in a fixed private slot.
}

// ArchiveSelection borrows the same discovery identities as the ZIP writer.
// Direct and Folders describe the original user selection before expansion.
type ArchiveSelection struct {
	ZipOptions
	Direct, Folders []string
	FollowSymlinks  bool
	Source          *ZIPSequentialSource
	Evidence        *ArchiveEvidence
}

type archiveInput struct {
	id       ZIPInputIdentity
	expected *ArchiveFingerprint
	row      int64
}

// ArchivePlan has one owner. Use it synchronously, write at most once to a
// private destination and close it on every exit. Copies have no authority.
type ArchivePlan struct {
	self              *ArchivePlan
	budget            *ZIPResourceBudget
	charged           uint64
	metadata          ZIPInputMetadataReservation
	entries           []archiveEntry
	summary           ArchiveSummary
	header            [archiveFrame]byte
	leaves            map[string]archiveInput
	direct, folders   []string
	ids               []ZIPInputIdentity
	source            *ZIPSequentialSource
	providerOpen      func(int64) (*os.File, error)
	providerVerify    func() bool
	providerCancel    func()
	providerSeconds   bool
	transfer          TransferFunc
	cancel            CancelFunc
	compressed, used  bool
	followSymlinks    bool
	logical, registry uint64
}

func (p *ArchivePlan) reserve(cost uint64) error {
	if err := p.budget.Reserve(cost); err != nil {
		return err
	}
	p.charged += cost
	return nil
}

func (p *ArchivePlan) Close() error {
	if p == nil || p.self == nil {
		return nil
	}
	if p.self != p {
		return os.ErrInvalid
	}
	for _, in := range p.leaves {
		if in.expected != nil {
			clear(in.expected.Digest[:])
		}
	}
	clear(p.entries)
	ok := p.metadata.Release()
	if !p.budget.Release(p.charged) {
		ok = false
	}
	*p = ArchivePlan{}
	if !ok {
		return ErrZIPMetadataLimit
	}
	return nil
}

func (p *ArchivePlan) Summary() ArchiveSummary { return p.summary }

func (p *ArchivePlan) ExactLength() (uint64, bool, error) {
	if p == nil || p.self != p {
		return 0, false, os.ErrInvalid
	}
	return p.logical, !p.compressed, nil
}

// PlanArchive freezes paths and file identities before reading or hashing
// content. Storage is charged to the same budget as discovery and ZIP.
func PlanArchive(ctx context.Context, s ArchiveSelection) (*ArchivePlan, error) {
	if ctx == nil || s.Budget == nil || len(s.Files) == 0 || s.InputIdentities == nil {
		return nil, os.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.Source != nil && (len(s.Files) != 1 || s.Source.Info == nil || !s.Source.Info.Mode().IsRegular() || s.Source.Info.Size() < 0 || s.Source.Open == nil) {
		return nil, os.ErrInvalid
	}
	p := &ArchivePlan{budget: s.Budget, compressed: s.Compress, followSymlinks: s.FollowSymlinks, transfer: s.Transfer, cancel: s.Cancel}
	p.self = p
	keep := false
	defer func() {
		if !keep {
			_ = p.Close()
		}
	}()
	cost, err := zipWriterWorkingBytes(s.ZipOptions)
	if err != nil {
		return nil, err
	}
	if err = p.reserve(cost); err != nil {
		return nil, err
	}
	ids, err := p.metadata.captureInputs(s.Budget, s.Files, s.InputIdentities, true)
	if err != nil {
		return nil, err
	}
	for _, list := range [][]string{s.Direct, s.Folders} {
		for _, name := range list {
			cost, e := zipDiscoveryBytes(64, 2, len(name))
			if e != nil {
				return nil, e
			}
			if e = p.reserve(cost); e != nil {
				return nil, e
			}
		}
	}
	p.ids = slices.Clone(ids)
	p.direct, p.folders = slices.Clone(s.Direct), slices.Clone(s.Folders)
	if s.Source != nil {
		source := *s.Source
		p.source = &source
	}
	if err = p.reconcile(ctx); err != nil {
		return nil, err
	}
	p.leaves = make(map[string]archiveInput, len(ids))
	type directoryTime struct {
		value time.Time
		known bool
	}
	parents := make(map[string]directoryTime)
	for i, id := range ids {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		name, e := entryNameForPath(s.ZipOptions, s.Files[i])
		if e != nil {
			return nil, e
		}
		if _, e = ParseZIPEntryPath(name, false, ZIPPathPortableExact); e != nil {
			return nil, e
		}
		if _, exists := p.leaves[name]; exists {
			return nil, ErrArchiveSelectionChanged
		}
		entry := archiveEntry{name: name, directory: id.info.IsDir(), modified: id.info.ModTime().UTC(), hasTime: true}
		input := archiveInput{id: id}
		parent := id.parent
		if entry.directory {
			if parent == nil || p.source != nil {
				return nil, ErrArchiveSelectionChanged
			}
			parent = parent.parent
		} else {
			if !id.info.Mode().IsRegular() {
				return nil, ErrArchiveSelectionChanged
			}
			entry.size = id.info.Size()
			if s.Source != nil {
				entry.size = s.Source.Info.Size()
				// The private spool's timestamp is not a property of stdin.
				entry.modified = time.Time{}
				entry.hasTime = false
			}
			if s.Evidence != nil && s.Evidence.Files != nil {
				expected, ok := s.Evidence.Files[s.Files[i]]
				if !ok || expected.Size != entry.size {
					return nil, ErrArchiveSelectionChanged
				}
				entry.modified = expected.Modified.UTC()
				entry.hasTime = expected.HasTime || !entry.modified.IsZero()
				input.expected = &expected
			}
		}
		if s.Evidence != nil && entry.directory && s.Evidence.Directories != nil {
			entry.modified, entry.hasTime = s.Evidence.Directories[s.Files[i]]
			entry.modified = entry.modified.UTC()
		}
		p.entries = append(p.entries, entry)
		p.leaves[name] = input

		// Frontends pin explicit empty leaves and regular files. Add each
		// nonempty parent exactly once. Never capture it as an empty leaf.
		local := s.Files[i]
		for prefix := path.Dir(name); prefix != "."; prefix = path.Dir(prefix) {
			previous, exists := parents[prefix]
			if !exists {
				cost, e := zipDiscoveryBytes(1536, 6, len(prefix))
				if e != nil {
					return nil, e
				}
				if e = p.reserve(cost); e != nil {
					return nil, e
				}
			}
			local = filepath.Dir(local)
			if !exists || !previous.known {
				var stamp directoryTime
				if s.Evidence != nil && s.Evidence.Directories != nil {
					stamp.value, stamp.known = s.Evidence.Directories[local]
					stamp.value = stamp.value.UTC()
				} else if parent != nil && !id.followedLink {
					stamp = directoryTime{value: parent.info.ModTime().UTC(), known: true}
				}
				parents[prefix] = stamp
			}
			if parent != nil {
				parent = parent.parent
			}
		}
	}
	for name, stamp := range parents {
		p.entries = append(p.entries, archiveEntry{name: name, directory: true, modified: stamp.value, hasTime: stamp.known})
	}
	slices.SortFunc(p.entries, func(a, b archiveEntry) int { return strings.Compare(a.name, b.name) })
	p.summary, err = archiveTree(p.entries, s.Evidence != nil && s.Evidence.Subset)
	if err != nil {
		return nil, err
	}
	if s.Evidence != nil && s.Evidence.Files != nil && p.summary.Files != len(s.Evidence.Files) {
		return nil, ErrArchiveSelectionChanged
	}
	p.header = archiveHeader(p.entries, p.summary, s.Compress)
	if err = p.geometry(); err != nil {
		return nil, err
	}
	keep = true
	return p, nil
}

func (p *ArchivePlan) reconcile(ctx context.Context) error {
	if p.providerVerify != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		verified := p.providerVerify()
		if err := ctx.Err(); err != nil {
			return err
		}
		if !verified {
			return ErrArchiveSelectionChanged
		}
		return nil
	}
	return ReconcileArchiveInputs(ctx, p.budget, p.ids, p.direct, p.folders, p.followSymlinks)
}

func (p *ArchivePlan) geometry() error {
	var l archiveLayout
	for i := range p.entries {
		e := &p.entries[i]
		p.registry += uint64(archiveFrame + len(e.name)) //nolint:gosec // Bounded by portable paths and the admitted u32 count.
		if !p.compressed {
			size := uint64(e.size) //nolint:gosec // Validated by archiveTree.
			if err := l.add(len(e.zipName()), e.timeBytes(), size, size, !e.directory); err != nil {
				return err
			}
		}
	}
	if !p.compressed {
		z, err := l.length()
		if err != nil || z > math.MaxInt64-2*archiveFrame-p.registry {
			return ErrInvalidArchiveManifest
		}
		p.logical = 2*archiveFrame + p.registry + z
	}
	return nil
}

type archiveCounter struct {
	dst   io.Writer
	count uint64
}

func (c *archiveCounter) Write(b []byte) (int, error) {
	if uint64(len(b)) > math.MaxInt64-c.count {
		return 0, ErrInvalidArchiveManifest
	}
	n, err := c.dst.Write(b)
	if n < 0 || n > len(b) {
		return 0, io.ErrShortWrite
	}
	c.count += uint64(n)
	if n != len(b) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

func (p *ArchivePlan) WriteToContext(ctx context.Context, dst io.Writer) error {
	if p == nil || p.self != p || p.used || dst == nil {
		return os.ErrInvalid
	}
	p.used = true
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.providerOpen != nil {
		cancelled := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(cancelled)
			p.providerCancel()
		})
		defer func() {
			if !stop() {
				<-cancelled
			}
		}()
		if err := p.reconcile(ctx); err != nil {
			return err
		}
	}
	out := &archiveCounter{dst: &zipCancelWriter{Writer: dst, cancel: func() bool { return ctx.Err() != nil || p.cancel != nil && p.cancel() }}}
	if _, err := out.Write(p.header[:]); err != nil {
		return err
	}
	z := zip.NewWriter(out)
	if p.compressed {
		var compressor *flate.Writer
		z.RegisterCompressor(zip.Deflate, func(to io.Writer) (io.WriteCloser, error) {
			if compressor != nil {
				compressor.Reset(to)
			} else {
				var err error
				compressor, err = flate.NewWriter(to, 5)
				if err != nil {
					return nil, err
				}
			}
			return &archiveDeflater{Writer: compressor}, nil
		})
	}
	buf := make([]byte, archiveBufferSize)
	defer secret.SecureZero(buf)
	h := blake3.New()
	defer clearArchiveHash(h)
	start := time.Now()
	var done int64
	for i := range p.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if p.cancel != nil && p.cancel() {
			return errZIPCancelled
		}
		e := &p.entries[i]
		report := func(n int) {
			done += int64(n)
			reportTransfer(p.transfer, nil, nil, legacyprogress.Compressing, i+1, len(p.entries), done, p.summary.UnpackedBytes, start)
		}
		report(0)
		if err := p.emit(ctx, z, e, buf, h, report); err != nil {
			return err
		}
	}
	if done != p.summary.UnpackedBytes || archiveHeader(p.entries, p.summary, p.compressed) != p.header {
		return ErrArchiveSelectionChanged
	}
	if err := p.reconcile(ctx); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	zipBytes := out.count - archiveFrame
	if !p.compressed && out.count+p.registry+archiveFrame != p.logical {
		return ErrInvalidArchiveManifest
	}
	if err := p.writeRegistry(out, zipBytes); err != nil {
		return err
	}
	if out.count != zipBytes+2*archiveFrame+p.registry {
		return ErrInvalidArchiveManifest
	}
	return ctx.Err()
}

// Keep even long, constant inputs readable under the standard decompression
// limit. A deflate sync point bounds compression runs without dropping bytes.
type archiveDeflater struct {
	*flate.Writer
	used int
}

func (w *archiveDeflater) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := w.Writer.Write(b[:min(archiveBufferSize-w.used, len(b))])
		total += n
		w.used += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
		if w.used == archiveBufferSize {
			if err = w.Flush(); err != nil {
				return total, err
			}
			w.used = 0
		}
	}
	return total, nil
}

type archiveProgressWriter struct {
	dst    io.Writer
	report func(int)
}

func (w archiveProgressWriter) Write(b []byte) (int, error) {
	n, err := w.dst.Write(b)
	if n > 0 {
		w.report(n)
	}
	if n != len(b) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

func (p *ArchivePlan) emit(ctx context.Context, z *zip.Writer, e *archiveEntry, buf []byte, h *blake3.Hasher, report func(int)) (err error) {
	header := &zip.FileHeader{Name: e.zipName(), Modified: e.zipTime()}
	source, leaf := p.leaves[e.name]
	if e.directory {
		if leaf {
			f, openErr := source.id.Open()
			if openErr != nil {
				return openErr
			}
			names, readErr := f.Readdirnames(1)
			err = closeArchiveInput(f)
			if len(names) != 0 || readErr != io.EOF {
				return errors.Join(ErrArchiveSelectionChanged, readErr, err)
			} //nolint:errorlint // Require exact EOF.
			if err != nil {
				return err
			}
		}
		header.SetMode(os.ModeDir | 0o700)
		_, err = z.CreateHeader(header)
		return err
	}
	if !leaf {
		return ErrArchiveSelectionChanged
	}
	var in io.ReadCloser
	var file *os.File
	switch {
	case p.providerOpen != nil:
		file, err = p.providerOpen(source.row)
		if err == nil && file == nil {
			return ErrArchiveSelectionChanged
		}
		in = file
	case p.source != nil:
		in, err = p.source.Open()
	default:
		file, err = source.id.Open()
		in = file
	}
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, closeArchiveInput(in)) }()
	if err = ctx.Err(); err != nil {
		return err
	}
	var providerInfo os.FileInfo
	check := func() error {
		if file == nil {
			return nil
		}
		info, statErr := file.Stat()
		if statErr != nil {
			return statErr
		}
		if p.providerOpen != nil {
			mtime := info.ModTime()
			matchesTime := mtime.UnixMilli() == e.modified.UnixMilli()
			if p.providerSeconds && e.modified.Nanosecond() == 0 {
				matchesTime = mtime.Unix() == e.modified.Unix()
			}
			if !info.Mode().IsRegular() || info.Size() != e.size ||
				e.hasTime && !matchesTime ||
				providerInfo != nil && !unchangedProviderArchiveFile(providerInfo, info) {
				return ErrArchiveSelectionChanged
			}
			providerInfo = info
		} else if source.id.CheckInfo(info) != nil || info.Size() != source.id.info.Size() || !info.ModTime().Equal(source.id.info.ModTime()) {
			return ErrArchiveSelectionChanged
		}
		return nil
	}
	if err = check(); err != nil {
		return err
	}
	header.SetMode(0o600)
	if p.compressed {
		header.Method = zip.Deflate
	}
	out, err := z.CreateHeader(header)
	if err != nil {
		return err
	}
	var reader io.Reader = in
	if providerInfo != nil {
		// Read from byte zero regardless of the incoming descriptor's offset.
		// Keep one extra byte visible to the exact-length reader if it grows.
		reader = io.NewSectionReader(file, 0, e.size+1)
	}
	body := io.TeeReader(reader, archiveProgressWriter{dst: out, report: report})
	e.digest, err = digestArchiveFile(ctx, h, body, e.size, buf, nil, nil)
	if err != nil {
		return err
	}
	if source.expected != nil && source.expected.Digest != e.digest {
		return ErrArchiveSelectionChanged
	}
	return check()
}

func (p *ArchivePlan) writeRegistry(dst io.Writer, zipBytes uint64) error {
	var end [archiveFrame]byte
	copy(end[:], archiveEndMagic)
	binary.LittleEndian.PutUint64(end[8:], zipBytes)
	binary.LittleEndian.PutUint64(end[16:], p.registry)
	h := blake3.New()
	defer clearArchiveHash(h)
	_, _ = h.WriteString(registryDomain)
	_, _ = h.Write(p.header[:])
	records := io.MultiWriter(dst, h)
	for i := range p.entries {
		entry := &p.entries[i]
		meta := entry.metadata()
		if _, err := records.Write(meta[:]); err != nil {
			return err
		}
		if _, err := io.WriteString(records, entry.name); err != nil {
			return err
		}
		if _, err := records.Write(entry.digest[:]); err != nil {
			return err
		}
	}
	_, _ = h.Write(end[:archiveFixed])
	h.Sum(end[archiveFixed:archiveFixed])
	_, err := dst.Write(end[:])
	return err
}
