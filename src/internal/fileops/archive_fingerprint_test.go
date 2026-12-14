package fileops

import (
	"encoding/hex"
	"math"
	"testing"
	"time"
)

// Frozen unkeyed BLAKE3-256 vectors, independent of the archive writer.
func TestProviderFingerprintRequiresExactlyOneCompleteStream(t *testing.T) {
	for _, tc := range []struct {
		declared, actual int64
		parts            []string
		want             string
	}{
		{0, 0, nil, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
		{-1, 3, []string{"a", "bc"}, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"},
		{3, 3, []string{"a", "bc"}, "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"},
		{0, 0, []string{"extra"}, ""},
		{4, 3, []string{"abc"}, ""},
		{-1, 4, []string{"abc"}, ""},
		{-2, 0, nil, ""},
	} {
		w := NewArchiveFingerprintWriter(tc.declared)
		for _, p := range tc.parts {
			b := []byte(p)
			accepted := w.Append(b)
			clear(b)
			if tc.declared == 0 && accepted {
				t.Fatal("accepted bytes for a declared empty file")
			}
		}
		stamp := time.UnixMilli(-1)
		got, ok := w.Finish(tc.actual, stamp)
		if ok != (tc.want != "") || ok && (got.Size != tc.actual || got.Modified != stamp || hex.EncodeToString(got.Digest[:]) != tc.want) {
			t.Fatalf("first read declared=%d actual=%d verified=%v", tc.declared, tc.actual, ok)
		}
		if _, ok := w.Finish(tc.actual, stamp); ok || w.Append([]byte("x")) {
			t.Fatal("stream reused after completion")
		}
		w.Close()
	}
	w := NewArchiveFingerprintWriter(-1)
	w.size = math.MaxInt64
	if w.Append([]byte("x")) {
		t.Fatal("accepted overflowing provider length")
	}
}
