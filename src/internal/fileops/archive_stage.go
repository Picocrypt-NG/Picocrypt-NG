package fileops

import (
	"Picocrypt-NG/internal/secret"
	"context"
	"errors"
	"io"
	"math"
	"os"
)

// ManifestPrefix keeps only the fixed P31 prefix in memory during private
// staging. ZIP starts at byte zero in the stage, so publishing it after
// verification requires a single truncate, never shifting the whole archive.
type ManifestPrefix struct {
	header [archiveFrame]byte
	n      int
	closed bool
}

// Body returns the portion of a verified input record for the private stage.
func (p *ManifestPrefix) Body(b []byte) []byte {
	n := copy(p.header[p.n:], b)
	p.n += n
	return b[n:]
}

func (p *ManifestPrefix) Close() {
	secret.SecureZero(p.header[:])
	p.closed = true
}

type prefixedStage struct {
	header []byte
	f      *os.File
}

func (s prefixedStage) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	n := 0
	if off < int64(len(s.header)) {
		n = copy(b, s.header[off:])
		if n == len(b) {
			return n, nil
		}
		off += int64(n)
	}
	m, err := s.f.ReadAt(b[n:], off-int64(len(s.header)))
	return n + m, err
}

// Verify consumes the prefix after the entire outer volume has succeeded.
// The file remains private on every failure, including truncation failure.
func (p *ManifestPrefix) Verify(ctx context.Context, f *os.File, budget *ZIPResourceBudget) (*VerifiedArchive, error) {
	if p == nil || p.closed || f == nil {
		return nil, ErrInvalidArchiveManifest
	}
	defer p.Close()
	if p.n != archiveFrame {
		return nil, ErrInvalidArchiveManifest
	}
	before, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() < 0 || before.Size() > math.MaxInt64-archiveFrame {
		return nil, ErrInvalidArchiveManifest
	}
	verified, err := VerifyArchive(ctx, prefixedStage{p.header[:], f}, before.Size()+archiveFrame, budget)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = verified.Close()
		}
	}()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, ErrInvalidArchiveManifest
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	if err = f.Truncate(verified.zipSize); err != nil {
		return nil, err
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	verified.stage, verified.stageInfo = f, info
	keep = true
	return verified, nil
}

// StageBudget only lends the original ledger for the same held manifest stage.
func (a *VerifiedArchive) StageBudget(f *os.File) (*ZIPResourceBudget, error) {
	if a == nil || f == nil || a.stage != f || a.stageInfo == nil || a.budget == nil {
		return nil, ErrInvalidArchiveManifest
	}
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, a.stageInfo) || info.Size() != a.zipSize || !info.ModTime().Equal(a.stageInfo.ModTime()) {
		return nil, ErrInvalidArchiveManifest
	}
	return a.budget, nil
}

// authenticatedSpoolAt borrows an already sealed spool under the owner's lock.
// It uses the same STREAM record reader as sequential output, with one cached
// plaintext block for nearby ZIP reads. No decrypted file is ever created.
type authenticatedSpoolAt struct {
	owner  *EncryptedSpool
	reader tempStreamReader
	block  [tempStreamBlock]byte
	start  uint64
	size   int
}

func (v *authenticatedSpoolAt) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, os.ErrInvalid
	}
	s := v.owner
	total := 0
	for len(b) > 0 {
		if s.cancel() {
			return total, errZIPCancelled
		}
		pos := uint64(off)
		if pos >= s.length {
			return total, io.EOF
		}
		if pos < v.start || pos-v.start >= uint64(v.size) {
			record := pos / tempStreamBlock
			start := record * tempStreamBlock
			physical := record * (tempStreamBlock + tempStreamTag)
			if physical > math.MaxInt64 {
				return total, ErrTempStreamBudget
			}
			v.reader = tempStreamReader{
				src: s.stage.File(), a: s.a, offset: int64(physical), record: record, remaining: s.length - start,
				cancel: s.cancel, checkExtent: s.checkExtent,
			}
			v.size = 0
			n, e := v.reader.Read(v.block[:])
			if e != nil {
				return total, e
			}
			if n != int(min(s.length-start, uint64(tempStreamBlock))) {
				return total, errTempStream
			}
			v.start, v.size = start, n
		}
		n := copy(b, v.block[pos-v.start:v.size])
		b = b[n:]
		off += int64(n)
		total += n
	}
	return total, nil
}

// VerifyArchive restricts subsequent readers to the exact ZIP range. Failed
// verification revokes the sealed state, preventing raw output on retry.
func (s *EncryptedSpool) VerifyArchive(ctx context.Context, budget *ZIPResourceBudget) (ArchiveSummary, error) {
	if s == nil || s.self != s {
		return ArchiveSummary{}, os.ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.sealed || s.reader != nil || s.archiveBytes != 0 {
		return ArchiveSummary{}, errTempStreamClosed
	}
	s.sealed = false
	if budget == nil {
		return ArchiveSummary{}, os.ErrInvalid
	}
	if err := s.checkExtent(); err != nil {
		return ArchiveSummary{}, err
	}
	if err := budget.Reserve(2*tempStreamBlock + 1024); err != nil {
		return ArchiveSummary{}, err
	}
	defer budget.Release(2*tempStreamBlock + 1024)
	view := &authenticatedSpoolAt{owner: s}
	defer view.reader.close()
	defer secret.SecureZero(view.block[:])
	verified, err := VerifyArchive(ctx, view, int64(s.length), budget) //nolint:gosec // Seal proved the physical extent fits int64.
	if err != nil {
		return ArchiveSummary{}, err
	}
	result := verified.Summary()
	size := verified.zipSize
	if err = errors.Join(verified.Close(), s.checkExtent(), ctx.Err()); err != nil {
		return ArchiveSummary{}, err
	}
	s.archiveBytes = uint64(size) //nolint:gosec // Verified size is positive.
	s.sealed = true
	return result, nil
}
