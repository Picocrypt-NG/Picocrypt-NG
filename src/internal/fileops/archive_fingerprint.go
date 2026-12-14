package fileops

import (
	"math"
	"time"

	"github.com/zeebo/blake3"
)

// ArchiveFingerprintWriter has one synchronous owner. Only a successful
// provider EOF and close may be followed by Finish. Abort with Close.
type ArchiveFingerprintWriter struct {
	hash           *blake3.Hasher
	declared, size int64
}

// NewArchiveFingerprintWriter accepts -1 only for an unknown provider length.
func NewArchiveFingerprintWriter(declared int64) *ArchiveFingerprintWriter {
	if declared < -1 {
		return nil
	}
	return &ArchiveFingerprintWriter{hash: blake3.New(), declared: declared}
}

// Append borrows the exact range of bytes read. No input slice is retained.
func (w *ArchiveFingerprintWriter) Append(data []byte) bool {
	if w == nil || w.hash == nil {
		return false
	}
	n := int64(len(data))
	if n == 0 || n > math.MaxInt64-w.size || w.declared >= 0 && n > w.declared-w.size {
		w.Close()
		return false
	}
	_, _ = w.hash.Write(data)
	w.size += n
	return true
}

func (w *ArchiveFingerprintWriter) Finish(actual int64, modified time.Time) (ArchiveFingerprint, bool) {
	if w == nil || w.hash == nil {
		return ArchiveFingerprint{}, false
	}
	defer w.Close()
	if w.size != actual || w.declared >= 0 && w.size != w.declared {
		return ArchiveFingerprint{}, false
	}
	result := ArchiveFingerprint{Size: w.size, Modified: modified}
	w.hash.Sum(result.Digest[:0])
	return result, true
}

func (w *ArchiveFingerprintWriter) Close() {
	if w != nil && w.hash != nil {
		clearArchiveHash(w.hash)
		*w = ArchiveFingerprintWriter{}
	}
}
