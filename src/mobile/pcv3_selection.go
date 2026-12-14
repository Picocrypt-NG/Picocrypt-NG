package mobile

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/secret"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
	"unicode/utf8"
)

// PCV3Selection is an Android-local, single-use receipt for the first provider
// reads. Copies of the handle share ownership. No URI or digest crosses JNI.
type PCV3Selection struct{ slot *selectionSlot }

type selectionSlot struct {
	mu   sync.Mutex
	data *providerSelection
}

type providerEntry struct {
	row, declared             int64
	path                      string
	modified                  time.Time
	hasTime                   bool
	directory, parent, listed bool
	info                      os.FileInfo
}

type providerSelection struct {
	revision, rows, registered        int64
	single, changed, approved, sealed bool
	root, name                        string
	entries                           []*providerEntry
	paths                             map[string]*providerEntry
	next                              int
	current                           *fileops.ArchiveFingerprintWriter
	evidence                          fileops.ArchiveEvidence
	budget                            *fileops.ZIPResourceBudget
	charge                            uint64
}

// BeginPCV3Selection counts all reviewed rows, including omissions and parents.
// The existing 4096 limit remains per wire list, not a limit on all tree nodes.
func BeginPCV3Selection(revision, rows int64, single bool) *PCV3Selection {
	budget := fileops.NewZIPResourceBudget()
	// One active first-read hash, borrowed and short JNI buffers, and map headers.
	const overhead = 512 << 10
	if revision <= 0 || rows <= 0 || single && rows != 1 || uint64(rows) > budget.LimitBytes()/64 || budget.Reserve(overhead) != nil {
		return nil
	}
	data := &providerSelection{
		revision: revision, rows: rows, single: single, budget: budget, charge: overhead,
		paths:    make(map[string]*providerEntry),
		evidence: fileops.ArchiveEvidence{Files: make(map[string]fileops.ArchiveFingerprint), Directories: make(map[string]time.Time)},
	}
	return &PCV3Selection{slot: &selectionSlot{data: data}}
}

func (d *providerSelection) close() {
	if d == nil || d.budget == nil {
		return
	}
	d.current.Close()
	clear(d.evidence.Files)
	clear(d.evidence.Directories)
	clear(d.paths)
	clear(d.entries)
	d.budget.Release(d.charge)
	*d = providerSelection{}
}

// Every rejected transition consumes the session. A failed transfer cannot
// later be sealed by retrying a method with different arguments.
func (s *PCV3Selection) step(revision int64, action func(*providerSelection) bool) bool {
	if s == nil || s.slot == nil {
		return false
	}
	s.slot.mu.Lock()
	defer s.slot.mu.Unlock()
	data := s.slot.data
	if data != nil && !data.sealed && data.revision == revision && action(data) {
		return true
	}
	s.slot.data = nil
	data.close()
	return false
}

func (s *PCV3Selection) Close() {
	if s != nil && s.slot != nil {
		s.slot.mu.Lock()
		defer s.slot.mu.Unlock()
		s.slot.data.close()
		s.slot.data = nil
	}
}

// Record binds the approved component and local path before opening the URI.
// Parent zero denotes a top-level row. Declared -1 denotes an unknown length.
func (s *PCV3Selection) Record(revision, row, parent int64, path, name string, directory, renamed bool, declared int64, hasTime bool, millis int64) bool {
	return s.step(revision, func(d *providerSelection) bool {
		if d.approved || row != d.registered+1 || row > d.rows || declared < -1 || directory && declared != -1 ||
			len(path) > maxPCV3PathBytes || !utf8.ValidString(path) || !filepath.IsAbs(path) || filepath.Clean(path) != path || d.paths[path] != nil ||
			len(name) > maxPCV3PathBytes || !utf8.ValidString(name) || !d.single && filepath.Base(path) != name {
			return false
		}
		archiveName := name
		// A lone file can still be encrypted as raw data. Multiple reviewed
		// rows imply an archive, even if all but one file are omitted.
		deferArchiveName := d.rows == 1 && !directory
		if parent == 0 {
			if d.root != "" || directory && (d.single || len(d.entries) != 0) {
				return false
			}
			if directory {
				d.root = path
			}
			if deferArchiveName {
				d.name = name
			}
			if len(d.entries) > 0 && filepath.Dir(path) != filepath.Dir(d.entries[0].path) {
				return false
			}
		} else {
			p := d.paths[filepath.Dir(path)]
			if p == nil || p.row != parent || !p.directory {
				return false
			}
			// The ZIP writer includes the selected folder name in each path.
			relative, err := filepath.Rel(filepath.Dir(d.root), path)
			if err != nil {
				return false
			}
			archiveName = filepath.ToSlash(relative)
			p.parent = true
		}
		if !deferArchiveName {
			if _, err := fileops.ParseZIPEntryPath(archiveName, directory, fileops.ZIPPathPortableExact); err != nil {
				return false
			}
		}
		// Charge retained strings, entry, identity, indexes, and map growth
		// against the same budget later used by preflight and the ZIP writer.
		charge := uint64(1536 + 6*(len(path)+len(name)))
		if d.budget.Reserve(charge) != nil {
			return false
		}
		d.charge += charge
		entry := &providerEntry{row: row, declared: declared, path: path, directory: directory, hasTime: hasTime}
		if hasTime {
			entry.modified = time.UnixMilli(millis).UTC()
		}
		d.paths[path] = entry
		d.entries = append(d.entries, entry)
		d.registered++
		d.changed = d.changed || renamed
		return true
	})
}

func (s *PCV3Selection) Skip(revision, row int64) bool {
	return s.step(revision, func(d *providerSelection) bool {
		if d.single || d.approved || row != d.registered+1 || row > d.rows {
			return false
		}
		d.registered++
		d.changed = true
		d.evidence.Subset = true
		return true
	})
}

func (s *PCV3Selection) Approve(revision int64, confirmed bool) bool {
	return s.step(revision, func(d *providerSelection) bool {
		if d.approved || d.registered != d.rows || len(d.entries) == 0 || d.changed && !confirmed ||
			d.root != "" && len(d.entries) == 1 && d.evidence.Subset {
			return false
		}
		d.approved = true
		return true
	})
}

func (d *providerSelection) active(row int64) *providerEntry {
	if !d.approved || d.next >= len(d.entries) || d.entries[d.next].row != row {
		return nil
	}
	entry := d.entries[d.next]
	if !entry.directory && d.current == nil {
		d.current = fileops.NewArchiveFingerprintWriter(entry.declared)
	}
	return entry
}

// Write consumes and clears one exact, synchronous chunk after the private
// copy write. Never pass a password or keyfile through this interface.
func (s *PCV3Selection) Write(revision, row int64, data []byte) bool {
	defer secret.SecureZero(data)
	return s.step(revision, func(d *providerSelection) bool {
		e := d.active(row)
		return e != nil && !e.directory && len(data) <= 64<<10 && d.current.Append(data)
	})
}

// Finish verifies the Android staging identity after both streams close
// and the local copy reaches its final private name. Empty files and directories
// require the same check.
func (s *PCV3Selection) Finish(revision, row, actual int64, identity string) bool {
	return s.finish(revision, row, actual, func(info os.FileInfo) bool {
		return identity != "" && len(identity) <= 41 && stagedNodeIdentity(info) == identity
	})
}

func (s *PCV3Selection) finish(revision, row, actual int64, matches func(os.FileInfo) bool) bool {
	return s.step(revision, func(d *providerSelection) bool {
		e := d.active(row)
		if e == nil {
			return false
		}
		info, err := os.Lstat(e.path)
		if err != nil || !matches(info) {
			return false
		}
		if e.directory {
			if !info.IsDir() || actual != 0 {
				return false
			}
			if e.hasTime {
				d.evidence.Directories[e.path] = e.modified
			}
		} else {
			if !info.Mode().IsRegular() || info.Size() != actual {
				return false
			}
			fp, ok := d.current.Finish(actual, e.modified)
			if !ok {
				return false
			}
			fp.HasTime = e.hasTime
			d.current = nil
			d.evidence.Files[e.path] = fp
			clear(fp.Digest[:])
		}
		e.info = info
		d.next++
		return true
	})
}

func (s *PCV3Selection) Seal(revision int64) bool {
	return s.step(revision, func(d *providerSelection) bool {
		d.sealed = d.approved && d.next == len(d.entries)
		return d.sealed
	})
}

func (s *PCV3Selection) take(revision int64) *providerSelection {
	if s == nil || s.slot == nil {
		return nil
	}
	s.slot.mu.Lock()
	defer s.slot.mu.Unlock()
	d := s.slot.data
	s.slot.data = nil
	if d == nil || d.revision != revision || !d.sealed {
		d.close()
		return nil
	}
	return d
}

// CanCompress checks the accepted single-file name before the frontend
// transfers the form. It does not consume the receipt or the staged input.
func (s *PCV3Selection) CanCompress(revision int64) bool {
	if s == nil || s.slot == nil {
		return false
	}
	s.slot.mu.Lock()
	defer s.slot.mu.Unlock()
	d := s.slot.data
	return d != nil && d.sealed && d.revision == revision &&
		(d.rows > 1 || d.root != "" || portableSingleArchiveName(d.name))
}

func portableSingleArchiveName(name string) bool {
	if filepath.Base(name) != name {
		return false
	}
	_, err := fileops.ParseZIPEntryPath(name, false, fileops.ZIPPathPortableExact)
	return err == nil
}

// Match by path, never by independent Kotlin/Go sort order. All nonempty
// parents are explicit evidence even though only empty leaves cross JSON.
func (d *providerSelection) matches(e pcv3Envelope) bool {
	if !e.create {
		return false
	}
	paths := e.inputFiles
	switch {
	case d.single:
		if len(paths) != 0 || len(e.onlyFiles) != 0 || len(e.onlyFolders) != 0 {
			return false
		}
		paths = []string{e.source}
		if e.compress {
			if !portableSingleArchiveName(d.name) {
				return false
			}
			d.evidence.SingleName = d.name
		}
	case d.root != "":
		if len(e.onlyFolders) != 1 || e.onlyFolders[0] != d.root || len(e.onlyFiles) != 0 {
			return false
		}
	default:
		if len(e.onlyFolders) != 0 || !slices.Equal(paths, e.onlyFiles) ||
			(e.compress && d.rows == 1 && !portableSingleArchiveName(d.name)) {
			return false
		}
	}
	for _, path := range paths {
		entry := d.paths[path]
		if entry == nil || entry.listed || entry.parent {
			return false
		}
		entry.listed = true
	}
	for _, entry := range d.entries {
		if !entry.parent && !entry.listed {
			return false
		}
		info, err := os.Lstat(entry.path)
		if err != nil || !os.SameFile(info, entry.info) {
			return false
		}
	}
	return true
}
