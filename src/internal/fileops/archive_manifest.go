package fileops

import (
	"Picocrypt-NG/internal/secret"
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path"
	"runtime"
	"time"

	"github.com/zeebo/blake3"
)

// P31 is used only after the outer format has authenticated the payload type.
// Neither a ZIP signature nor a manifest hash is authentication authority.
const (
	archiveMagic      = "PCNGAR31"
	archiveEndMagic   = "PCNGEND1"
	planDomain        = "PCNG 3.1 plan\x00"
	registryDomain    = "PCNG 3.1 registry\x00"
	archiveFixed      = 24
	archiveFrame      = archiveFixed + 32
	archiveFile       = 1
	archiveDirectory  = 2
	archiveBufferSize = 64 << 10
	archiveMinSecond  = -62135596800 // Start of year 1 UTC.
	archiveMaxSecond  = 253402300799 // Last second of year 9999 UTC.
)

// ErrInvalidArchiveManifest forbids fallback to an ordinary file or legacy ZIP.
var ErrInvalidArchiveManifest = errors.New("archive manifest is invalid or incomplete")

// ArchiveSummary is presentation metadata. It grants no access to the archive.
type ArchiveSummary struct {
	ZIPSummary
	EmptyDirectories    int
	Subset              bool
	Extracted           bool
	PublishedFiles      int
	MetadataDifferences int
	Readback            ArchiveReadback
}

// ArchiveReadback concerns the published destination only, independently of
// the authentication and private-stage checks.
type ArchiveReadback uint8

const (
	ReadbackNotRequested ArchiveReadback = iota
	ReadbackMatch
	ReadbackMismatch
	ReadbackUnavailable
	ReadbackCancelled
)

type archiveEntry struct {
	name      string
	modified  time.Time
	hasTime   bool
	size      int64
	directory bool
	digest    [32]byte
}

func (e *archiveEntry) zipName() string {
	if e.directory {
		return e.name + "/"
	}
	return e.name
}

// Only the unsigned, second-resolution ZIP timestamp is lossy. The manifest
// preserves nanoseconds and the distinction between absent and epoch.
func (e *archiveEntry) zipTime() time.Time {
	if !e.hasTime || e.modified.Unix() < 0 || e.modified.Unix() > math.MaxUint32 {
		return time.Time{}
	}
	return e.modified.UTC().Truncate(time.Second)
}

func (e *archiveEntry) metadata() [archiveFixed]byte {
	var b [archiveFixed]byte
	b[0] = archiveFile
	if e.directory {
		b[0] = archiveDirectory
	}
	le := binary.LittleEndian
	le.PutUint16(b[2:], uint16(len(e.name))) //nolint:gosec // Portable names are bounded to 4096 bytes.
	le.PutUint64(b[4:], uint64(e.size))      //nolint:gosec // Entry size is validated as non-negative.
	if e.hasTime {
		b[1] = 1
		le.PutUint64(b[12:], uint64(e.modified.Unix()))       //nolint:gosec // Signed seconds are encoded in two's complement.
		le.PutUint32(b[20:], uint32(e.modified.Nanosecond())) //nolint:gosec // Nanoseconds are in [0,1e9).
	}
	return b
}

// A reset leaves part of the last plaintext block in this implementation.
// Clear all state we own, including its inline buffer, at each operation exit.
//
//go:noinline
func clearArchiveHash(h *blake3.Hasher) {
	*h = blake3.Hasher{}
	runtime.KeepAlive(h)
}

func archiveHeader(entries []archiveEntry, summary ArchiveSummary, compressed bool) [archiveFrame]byte {
	var b [archiveFrame]byte
	copy(b[:], archiveMagic)
	b[8], b[9] = 1, 1 // schema, unkeyed BLAKE3-256
	if compressed {
		b[10] = 1
	}
	if summary.Subset {
		b[11] = 1
	}
	binary.LittleEndian.PutUint32(b[12:], uint32(len(entries)))          //nolint:gosec // Count bounded by planning or the checked u32 field.
	binary.LittleEndian.PutUint64(b[16:], uint64(summary.UnpackedBytes)) //nolint:gosec // Non-negative checked sum.
	h := blake3.New()
	defer clearArchiveHash(h)
	_, _ = h.WriteString(planDomain)
	_, _ = h.Write(b[:archiveFixed])
	for i := range entries {
		meta := entries[i].metadata()
		_, _ = h.Write(meta[:])
		_, _ = h.WriteString(entries[i].name)
	}
	h.Sum(b[archiveFixed:archiveFixed])
	return b
}

// archiveTree validates the canonical order as well as file/parent conflicts.
// A directory must be present before any of its children, including empty ones.
func archiveTree(entries []archiveEntry, subset bool) (ArchiveSummary, error) {
	result := ArchiveSummary{Subset: subset}
	if len(entries) == 0 || uint64(len(entries)) > math.MaxUint32 {
		return result, ErrInvalidArchiveManifest
	}
	dirs := make(map[string]bool)
	for i := range entries {
		e := &entries[i]
		name, err := ParseZIPEntryPath(e.name, false, ZIPPathPortableExact)
		if err != nil || name != e.name || i > 0 && entries[i-1].name >= e.name {
			return result, ErrInvalidArchiveManifest
		}
		if e.hasTime && (e.modified.Unix() < archiveMinSecond || e.modified.Unix() > archiveMaxSecond) {
			return result, ErrInvalidArchiveManifest
		}
		if parent := path.Dir(name); parent != "." {
			empty, ok := dirs[parent]
			if !ok {
				return result, ErrInvalidArchiveManifest
			}
			if empty {
				result.EmptyDirectories--
				dirs[parent] = false
			}
		}
		if e.directory {
			if e.size != 0 || e.digest != [32]byte{} {
				return result, ErrInvalidArchiveManifest
			}
			result.Directories++
			result.EmptyDirectories++
			dirs[name] = true
		} else {
			if e.size < 0 || e.size > math.MaxInt64-result.UnpackedBytes {
				return result, ErrInvalidArchiveManifest
			}
			result.UnpackedBytes += e.size
			result.Files++
		}
	}
	return result, nil
}

// VerifiedArchive owns its metadata budget. Its caller owns the authenticated
// stage and must hold it unchanged until it has been consumed or disposed.
type VerifiedArchive struct {
	entries    []archiveEntry
	summary    ArchiveSummary
	zipSize    int64
	budget     *ZIPResourceBudget
	charged    uint64
	compressed bool
	stage      *os.File
	stageInfo  os.FileInfo
}

func (a *VerifiedArchive) Summary() ArchiveSummary { return a.summary }

// ZIPBounds returns the verified ZIP's half-open range within the unchanged
// source passed to VerifyArchive. It is valid only until Close.
func (a *VerifiedArchive) ZIPBounds() (start, end int64) {
	return archiveFrame, archiveFrame + a.zipSize
}

func (a *VerifiedArchive) Close() error {
	if a == nil || a.budget == nil {
		return nil
	}
	clear(a.entries)
	ok := a.budget.Release(a.charged)
	*a = VerifiedArchive{}
	if !ok {
		return ErrZIPMetadataLimit
	}
	return nil
}

// VerifyArchive validates the entire P31 payload before the first visible
// output. Only a successful whole-volume result may call this entry point.
func VerifyArchive(ctx context.Context, src io.ReaderAt, size int64, budget *ZIPResourceBudget) (*VerifiedArchive, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if src == nil || size < 2*archiveFrame+22+archiveFrame+1 || budget == nil {
		return nil, ErrInvalidArchiveManifest
	}
	var head, end [archiveFrame]byte
	if _, err := src.ReadAt(head[:], 0); err != nil {
		return nil, err
	}
	if _, err := src.ReadAt(end[:], size-archiveFrame); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	count := uint64(le.Uint32(head[12:]))
	z, n := le.Uint64(end[8:]), le.Uint64(end[16:])
	payload := uint64(size - 2*archiveFrame) //nolint:gosec // Minimum framing size checked above.
	if string(head[:8]) != archiveMagic || head[8] != 1 || head[9] != 1 || head[10] > 1 || head[11] > 1 || count == 0 ||
		string(end[:8]) != archiveEndMagic || z < 22 || z > payload || n != payload-z || n < count*(archiveFrame+1) || n > count*(archiveFrame+portableZIPPathMaxBytes) {
		return nil, ErrInvalidArchiveManifest
	}
	// Count is u32. The checked maximum record size also bounds n before
	// arithmetic. Retain the names and records through publication/cleanup.
	a := &VerifiedArchive{budget: budget, charged: count*320 + 2*n, zipSize: int64(z), compressed: head[10] == 1} //nolint:gosec // z <= payload <= MaxInt64.
	if err := budget.Reserve(a.charged); err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = a.Close()
		}
	}()
	const working = 1 << 20
	if err := budget.Reserve(working); err != nil {
		return nil, err
	}
	defer budget.Release(working)
	a.entries = make([]archiveEntry, int(count))                          //nolint:gosec // Each entry was admitted under a sub-GiB platform budget.
	records := io.NewSectionReader(src, archiveFrame+a.zipSize, int64(n)) //nolint:gosec // n <= payload <= MaxInt64.
	if err := a.decode(ctx, records, head, end); err != nil {
		return nil, err
	}
	section := io.NewSectionReader(src, archiveFrame, a.zipSize)
	if err := a.verifyZIP(ctx, section); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keep = true
	return a, nil
}

func (a *VerifiedArchive) decode(ctx context.Context, src io.Reader, head, end [archiveFrame]byte) error {
	h := blake3.New()
	defer clearArchiveHash(h)
	_, _ = h.WriteString(registryDomain)
	_, _ = h.Write(head[:])
	r := bufio.NewReaderSize(io.TeeReader(src, h), archiveBufferSize)
	var fixed [archiveFixed]byte
	var name [portableZIPPathMaxBytes]byte
	defer secret.SecureZero(name[:])
	le := binary.LittleEndian
	for i := range a.entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := io.ReadFull(r, fixed[:]); err != nil {
			return errors.Join(ErrInvalidArchiveManifest, err)
		}
		e := &a.entries[i]
		length := int(le.Uint16(fixed[2:]))
		size := le.Uint64(fixed[4:])
		if length == 0 || length > len(name) || size > math.MaxInt64 {
			return ErrInvalidArchiveManifest
		}
		if _, err := io.ReadFull(r, name[:length]); err != nil {
			return errors.Join(ErrInvalidArchiveManifest, err)
		}
		e.name = string(name[:length])
		e.directory = fixed[0] == archiveDirectory
		e.size = int64(size)
		if fixed[1] == 1 {
			sec, ns := int64(le.Uint64(fixed[12:])), le.Uint32(fixed[20:]) //nolint:gosec // Signed Unix seconds.
			if sec < archiveMinSecond || sec > archiveMaxSecond || ns >= 1e9 {
				return ErrInvalidArchiveManifest
			}
			e.modified = time.Unix(sec, int64(ns)).UTC()
			e.hasTime = true
		}
		if e.metadata() != fixed {
			return ErrInvalidArchiveManifest
		}
		if _, err := io.ReadFull(r, e.digest[:]); err != nil {
			return errors.Join(ErrInvalidArchiveManifest, err)
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return ErrInvalidArchiveManifest
	} //nolint:errorlint // Only clean EOF is allowed.
	_, _ = h.Write(end[:archiveFixed])
	if !bytes.Equal(h.Sum(nil), end[archiveFixed:]) {
		return ErrInvalidArchiveManifest
	}
	summary, err := archiveTree(a.entries, head[11] == 1)
	if err != nil || archiveHeader(a.entries, summary, head[10] == 1) != head {
		return ErrInvalidArchiveManifest
	}
	a.summary = summary
	return nil
}

func (a *VerifiedArchive) verifyZIP(ctx context.Context, section io.ReaderAt) (err error) {
	opts := ZIPReadOptions{Budget: a.budget, Cancel: func() bool { return ctx.Err() != nil }}
	z, err := OpenZIPReader(section, a.zipSize, opts)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, z.Close()) }()
	if err = a.checkZIPStructure(ctx, section, z, opts); err != nil {
		return err
	}
	buf := make([]byte, archiveBufferSize)
	defer secret.SecureZero(buf)
	h := blake3.New()
	defer clearArchiveHash(h)
	for i, f := range z.File {
		if err = ctx.Err(); err != nil {
			return err
		}
		if a.entries[i].directory {
			continue
		}
		limit, ok := ZIPDecompressionLimit(f.CompressedSize64)
		if !ok || a.entries[i].size > limit {
			return ErrInvalidArchiveManifest
		}
		in, e := f.Open()
		if e != nil {
			return e
		}
		sum, e := digestArchiveFile(ctx, h, in, a.entries[i].size, buf, f, nil)
		if e = errors.Join(e, in.Close()); e != nil {
			return e
		}
		if sum != a.entries[i].digest {
			return ErrInvalidArchiveManifest
		}
	}
	return nil
}

// CheckStageZIP matches the offered manifest to the retained stage before any
// destination effects. StreamStageMember checks the complete bytes at transfer.
func (a *VerifiedArchive) CheckStageZIP(ctx context.Context, f *os.File, z *ZIPReader, opts ZIPReadOptions) error {
	budget, err := a.StageBudget(f)
	if err != nil {
		return err
	}
	if z == nil || z.Budget() != budget {
		return ErrInvalidArchiveManifest
	}
	return a.checkZIPStructure(ctx, f, z, opts)
}

func (a *VerifiedArchive) checkZIPStructure(ctx context.Context, src io.ReaderAt, z *ZIPReader, opts ZIPReadOptions) error {
	if len(z.File) != len(a.entries) || z.Comment != "" {
		return ErrInvalidArchiveManifest
	}
	if err := ValidateZIPPayloadRanges(z.File, opts); err != nil {
		return err
	}
	return a.checkLayout(ctx, src, z.File, a.compressed)
}

// StageMemberTime supplies the exact timestamp from a checked member, including
// timestamps outside the range or precision of the ZIP extra fields.
func (a *VerifiedArchive) StageMemberTime(index int) time.Time {
	return a.entries[index].modified
}

// StageMemberHasTime distinguishes the earliest supported time from an absent time.
func (a *VerifiedArchive) StageMemberHasTime(index int) bool {
	return a.entries[index].hasTime
}

// StreamStageMember copies and verifies one member of a previously checked ZIP.
// The caller retains both the ZIP reader and the exclusive stage throughout.
func (a *VerifiedArchive) StreamStageMember(index int, f *zip.File, target io.Writer, buf []byte) (err error) {
	e := &a.entries[index]
	if e.directory || f.Name != e.zipName() {
		return ErrInvalidArchiveManifest
	}
	limit, ok := ZIPDecompressionLimit(f.CompressedSize64)
	if !ok || e.size > limit {
		return ErrInvalidArchiveManifest
	}
	in, err := f.Open()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	h := blake3.New()
	defer clearArchiveHash(h)
	sum, err := digestArchiveFile(context.Background(), h, in, e.size, buf, f, target)
	if err == nil && sum != e.digest {
		err = ErrInvalidArchiveManifest
	}
	return err
}

// CheckStageMemberReadback checks a freshly opened, regular destination file.
func (a *VerifiedArchive) CheckStageMemberReadback(index int, f *os.File, buf []byte) ArchiveReadback {
	return a.StageMemberReadback(index)(context.Background(), f, buf).Content
}

// ArchiveMemberReadback reports the content verdict and a stable timestamp difference independently.
type ArchiveMemberReadback struct {
	Content          ArchiveReadback
	TimestampDiffers bool
}

// StageMemberReadback captures the expected length, digest and timestamp. The check can
// outlive the verified archive if a provider stalls while reading its file.
func (a *VerifiedArchive) StageMemberReadback(index int) func(context.Context, *os.File, []byte) ArchiveMemberReadback {
	entry := a.entries[index]
	size, digest, modified, hasTime := entry.size, entry.digest, entry.modified, entry.hasTime
	return func(ctx context.Context, f *os.File, buf []byte) ArchiveMemberReadback {
		return checkStageMemberReadback(ctx, f, buf, size, digest, modified, hasTime)
	}
}

func checkStageMemberReadback(ctx context.Context, f *os.File, buf []byte, size int64, digest [32]byte, modified time.Time, hasTime bool) ArchiveMemberReadback {
	if ctx.Err() != nil {
		return ArchiveMemberReadback{Content: ReadbackUnavailable}
	}
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return ArchiveMemberReadback{Content: ReadbackUnavailable}
	}
	if before.Size() != size {
		return ArchiveMemberReadback{Content: ReadbackMismatch}
	}
	h := blake3.New()
	defer clearArchiveHash(h)
	sum, err := digestArchiveFile(ctx, h, archiveReadbackReader{f}, size, buf, nil, nil)
	if errors.Is(err, ErrInvalidArchiveManifest) {
		return ArchiveMemberReadback{Content: ReadbackMismatch}
	}
	if err != nil {
		return ArchiveMemberReadback{Content: ReadbackUnavailable}
	}
	if ctx.Err() != nil {
		return ArchiveMemberReadback{Content: ReadbackUnavailable}
	}
	after, err := f.Stat()
	if err != nil {
		return ArchiveMemberReadback{Content: ReadbackUnavailable}
	}
	if !os.SameFile(before, after) || after.Size() != size || !after.ModTime().Equal(before.ModTime()) {
		return ArchiveMemberReadback{Content: ReadbackMismatch}
	}
	result := ArchiveMemberReadback{Content: ReadbackMatch, TimestampDiffers: hasTime && !after.ModTime().Equal(modified)}
	if sum != digest {
		result.Content = ReadbackMismatch
	}
	return result
}

type archiveReadbackReader struct{ file *os.File }

func (r archiveReadbackReader) Read(buf []byte) (int, error) {
	// A stalled read must not retain the previous plaintext chunk in memory.
	secret.SecureZero(buf)
	return r.file.Read(buf)
}

// A final Read can return both the last expected bytes and a provider error.
// Only an exact byte count followed by clean EOF is successful.
func digestArchiveFile(ctx context.Context, h *blake3.Hasher, r io.Reader, size int64, buf []byte, member *zip.File, target io.Writer) ([32]byte, error) {
	var sum [32]byte
	var crc uint32
	h.Reset()
	for {
		if err := ctx.Err(); err != nil {
			return sum, err
		}
		n, err := r.Read(buf)
		if err != nil && err != io.EOF {
			return sum, err
		} //nolint:errorlint // A wrapped EOF may carry a separate error.
		if n < 0 || n > len(buf) || int64(n) > size {
			return sum, ErrInvalidArchiveManifest
		}
		if n > 0 {
			if target != nil {
				written, writeErr := target.Write(buf[:n])
				if writeErr != nil {
					return sum, writeErr
				}
				if written != n {
					return sum, io.ErrShortWrite
				}
			}
			_, _ = h.Write(buf[:n])
			// archive/zip skips CRC validation for some entries with CRC zero.
			if member != nil && member.CRC32 == 0 {
				crc = crc32.Update(crc, crc32.IEEETable, buf[:n])
			}
			size -= int64(n)
		}
		if err == io.EOF {
			break
		} //nolint:errorlint // Exact EOF as above.
		if n == 0 {
			return sum, io.ErrNoProgress
		}
	}
	if size != 0 || crc != 0 {
		return sum, ErrInvalidArchiveManifest
	}
	h.Sum(sum[:0])
	return sum, ctx.Err()
}
