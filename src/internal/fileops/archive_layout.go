package fileops

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
)

// The manifest profile exports the original ZIP byte range. Require one
// interpretation for central-directory and sequential readers. In particular
// no prefixed data, silent extra members, per-entry comments, or trailing gaps
// are permitted. These restrictions do not apply to historical ZIPs.
type archiveLayout struct {
	local, central, count uint64
	wide                  bool
}

func (l *archiveLayout) add(nameBytes, extraBytes int, compressed, plain uint64, descriptor bool) error {
	// Names and local extra fields have already been bounded by the profile.
	variable := uint64(nameBytes + extraBytes) //nolint:gosec // Non-negative, bounded ZIP lengths.
	local := 30 + variable
	central := 46 + variable
	if descriptor {
		local += 16
		if compressed > math.MaxUint32 || plain > math.MaxUint32 {
			local += 8
		}
	}
	var wide uint64
	for _, v := range [...]uint64{plain, compressed, l.local} {
		if v >= math.MaxUint32 {
			wide += 8
		}
	}
	if wide != 0 {
		l.wide = true
		central += 4 + wide
	}
	if local > math.MaxInt64-l.local || compressed > math.MaxInt64-l.local-local || central > math.MaxInt64-l.central {
		return ErrInvalidArchiveManifest
	}
	l.local += local + compressed
	l.central += central
	l.count++
	if l.local >= math.MaxUint32 || l.central >= math.MaxUint32 || l.count >= math.MaxUint16 {
		l.wide = true
	}
	return nil
}

func (l archiveLayout) length() (uint64, error) {
	var end uint64 = 22
	if l.wide {
		end += 76
	}
	if l.central > math.MaxInt64-end || l.local > math.MaxInt64-end-l.central {
		return 0, ErrInvalidArchiveManifest
	}
	return l.local + l.central + end, nil
}

func (l archiveLayout) checkEnd(src io.ReaderAt, size int64) error {
	n, err := l.length()
	if err != nil || size < 0 || n != uint64(size) {
		return ErrInvalidArchiveManifest
	}
	var b [98]byte
	tail := b[76:]
	if l.wide {
		tail = b[:]
	}
	if _, err = src.ReadAt(tail, size-int64(len(tail))); err != nil {
		return err
	}
	le := binary.LittleEndian
	if l.wide {
		if le.Uint32(b[:]) != zip64DirectoryEnd || le.Uint64(b[4:]) != 44 || le.Uint64(b[16:]) != 0 ||
			le.Uint64(b[24:]) != l.count || le.Uint64(b[32:]) != l.count || le.Uint64(b[40:]) != l.central || le.Uint64(b[48:]) != l.local ||
			le.Uint32(b[56:]) != zip64Locator || le.Uint32(b[60:]) != 0 || le.Uint64(b[64:]) != l.local+l.central || le.Uint32(b[72:]) != 1 {
			return ErrInvalidArchiveManifest
		}
		tail = b[76:]
	}
	if le.Uint32(tail) != zipDirectoryEnd || le.Uint32(tail[4:]) != 0 ||
		uint64(le.Uint16(tail[8:])) != min(l.count, math.MaxUint16) || le.Uint16(tail[8:]) != le.Uint16(tail[10:]) ||
		uint64(le.Uint32(tail[12:])) != min(l.central, math.MaxUint32) || uint64(le.Uint32(tail[16:])) != min(l.local, math.MaxUint32) ||
		le.Uint16(tail[20:]) != 0 {
		return ErrInvalidArchiveManifest
	}
	return nil
}

func (e *archiveEntry) timeBytes() int {
	if e.zipTime().IsZero() {
		return 0
	}
	return 9
}

func (e *archiveEntry) checkExtra(f *zip.File, offset uint64) bool {
	le := binary.LittleEndian
	field := f.Extra
	if stamp := e.zipTime(); !stamp.IsZero() {
		if len(field) < 9 || !bytes.Equal(field[:5], []byte{0x55, 0x54, 5, 0, 1}) ||
			int64(le.Uint32(field[5:])) != stamp.Unix() || !stamp.Equal(f.Modified) {
			return false
		}
		field = field[9:]
	}
	if len(field) > 0 {
		if len(field) < 12 || le.Uint16(field) != 1 || int(le.Uint16(field[2:])) != len(field)-4 {
			return false
		}
		field = field[4:]
	}
	for _, v := range [...]uint64{f.UncompressedSize64, f.CompressedSize64, offset} {
		if v >= math.MaxUint32 {
			if len(field) < 8 || le.Uint64(field) != v {
				return false
			}
			field = field[8:]
		}
	}
	return len(field) == 0
}

func (a *VerifiedArchive) checkLayout(ctx context.Context, src io.ReaderAt, files []*zip.File, compressed bool) error {
	le := binary.LittleEndian
	var l archiveLayout
	var local [30 + portableZIPPathMaxBytes + 1 + 9]byte
	for i, f := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		e := &a.entries[i]
		method := zip.Store
		if compressed && !e.directory {
			method = zip.Deflate
		}
		descriptor := f.Flags&8 != 0
		if f.Name != e.zipName() || f.Method != method || f.NonUTF8 || f.Comment != "" || f.Flags & ^uint16(0x0808) != 0 ||
			uint64(e.size) != f.UncompressedSize64 || method == zip.Store && f.CompressedSize64 != f.UncompressedSize64 ||
			(e.directory && (!f.Mode().IsDir() || descriptor || f.CRC32 != 0)) || (!e.directory && !f.Mode().IsRegular()) ||
			!e.checkExtra(f, l.local) {
			return ErrInvalidArchiveManifest
		}
		extra := e.timeBytes()
		b := local[:30+len(f.Name)+extra]
		if _, err := src.ReadAt(b, int64(l.local)); err != nil {
			return err
		} //nolint:gosec // layout.add enforces signed offsets.
		if le.Uint32(b) != 0x04034b50 || le.Uint16(b[6:]) != f.Flags || le.Uint16(b[8:]) != f.Method ||
			le.Uint16(b[10:]) != f.ModifiedTime || le.Uint16(b[12:]) != f.ModifiedDate ||
			int(le.Uint16(b[26:])) != len(f.Name) || int(le.Uint16(b[28:])) != extra ||
			string(b[30:30+len(f.Name)]) != f.Name || !bytes.Equal(b[30+len(f.Name):], f.Extra[:extra]) {
			return ErrInvalidArchiveManifest
		}
		offset, err := f.DataOffset()
		if err != nil || offset < 0 || uint64(offset) != l.local+uint64(len(b)) {
			return ErrInvalidArchiveManifest
		}
		if err = l.add(len(f.Name), extra, f.CompressedSize64, f.UncompressedSize64, descriptor); err != nil {
			return err
		}
		if descriptor {
			if le.Uint32(b[14:]) != 0 || le.Uint64(b[18:]) != 0 {
				return ErrInvalidArchiveManifest
			}
			if err = checkArchiveDescriptor(src, f, offset); err != nil {
				return err
			}
		} else if le.Uint32(b[14:]) != f.CRC32 || uint64(le.Uint32(b[18:])) != f.CompressedSize64 || uint64(le.Uint32(b[22:])) != f.UncompressedSize64 {
			return ErrInvalidArchiveManifest
		}
	}
	return l.checkEnd(src, a.zipSize)
}

func checkArchiveDescriptor(src io.ReaderAt, f *zip.File, offset int64) error {
	le := binary.LittleEndian
	var d [24]byte
	b := d[:16]
	if f.UncompressedSize64 > math.MaxUint32 || f.CompressedSize64 > math.MaxUint32 {
		b = d[:]
	}
	if _, err := src.ReadAt(b, offset+int64(f.CompressedSize64)); err != nil {
		return err
	} //nolint:gosec // End of body validated by archiveLayout.add.
	if le.Uint32(b) != 0x08074b50 || le.Uint32(b[4:]) != f.CRC32 {
		return ErrInvalidArchiveManifest
	}
	c, u := uint64(le.Uint32(b[8:])), uint64(le.Uint32(b[12:]))
	if len(b) == 24 {
		c, u = le.Uint64(b[8:]), le.Uint64(b[16:])
	}
	if c != f.CompressedSize64 || u != f.UncompressedSize64 {
		return ErrInvalidArchiveManifest
	}
	return nil
}
