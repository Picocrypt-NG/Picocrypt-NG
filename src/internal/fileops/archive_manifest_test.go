package fileops

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func archiveVector(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "manifest", name+".bin"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The fixtures use a seekable Python ZIP writer and independent Rust digests.
func TestArchiveManifestIndependentWriters(t *testing.T) {
	for _, name := range []string{"store", "deflate"} {
		t.Run(name, func(t *testing.T) {
			data := archiveVector(t, name)
			budget := NewZIPResourceBudget()
			verified, err := VerifyArchive(t.Context(), bytes.NewReader(data), int64(len(data)), budget)
			if err != nil {
				t.Fatal(err)
			}
			stats := verified.Summary()
			if stats.Files != 2 || stats.Directories != 2 || stats.EmptyDirectories != 1 || stats.UnpackedBytes != 3 || stats.Subset != (name == "deflate") {
				t.Fatal(stats)
			}
			if len(verified.entries) != 4 || verified.entries[2].name != "docs/β.txt" || !verified.entries[2].modified.Equal(time.Unix(981173107, 123456789)) {
				t.Fatal("incorrect UTC timestamp or non-ASCII path")
			}
			if verified.entries[3].digest == [32]byte{} || verified.entries[1].digest != [32]byte{} {
				t.Fatal("zero-byte file confused with directory")
			}
			if budget.CurrentBytes() == 0 {
				t.Fatal("released live manifest")
			}
			if err = verified.Close(); err != nil || budget.CurrentBytes() != 0 {
				t.Fatal("manifest budget not retired", err)
			}
		})
	}
}

func TestArchiveMemberReadbackOwnsExpectationAfterArchiveClose(t *testing.T) {
	data := archiveVector(t, "store")
	budget := NewZIPResourceBudget()
	verified, err := VerifyArchive(t.Context(), bytes.NewReader(data), int64(len(data)), budget)
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Close()
	destination, err := os.CreateTemp(t.TempDir(), "readback")
	if err != nil {
		t.Fatal(err)
	}
	defer destination.Close()
	if _, err := destination.WriteString("abc"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := destination.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if got := verified.CheckStageMemberReadback(2, destination, buf); got != ReadbackMatch {
		t.Fatalf("readback of the frozen fixture member = %v", got)
	}
	check := verified.StageMemberReadback(2)
	if err := verified.Close(); err != nil || budget.CurrentBytes() != 0 {
		t.Fatalf("archive still held after snapshot: %v", err)
	}
	if _, err := destination.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := check(ctx, destination, buf); got.Content != ReadbackUnavailable {
		t.Fatalf("cancelled readback = %v", got)
	}
	if got := check(t.Context(), destination, buf); got.Content != ReadbackMatch {
		t.Fatalf("readback after closing the archive = %v", got)
	}
	if _, err := destination.WriteAt([]byte("XYZ"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := destination.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if got := check(t.Context(), destination, buf); got.Content != ReadbackMismatch {
		t.Fatalf("same-length changed file = %v", got)
	}
}

func TestArchiveManifestRefusesValidZIPWithDifferentSelectionOrBytes(t *testing.T) {
	for _, name := range []string{"different-body", "different-plan"} {
		t.Run(name, func(t *testing.T) {
			data := archiveVector(t, name)
			zlen := int64(binary.LittleEndian.Uint64(data[len(data)-48:]))
			reader, err := zip.NewReader(bytes.NewReader(data[56:]), zlen)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range reader.File {
				r, err := f.Open()
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.Copy(io.Discard, r)
				if err = errors.Join(err, r.Close()); err != nil {
					t.Fatal(err)
				}
			}
			budget := NewZIPResourceBudget()
			got, err := VerifyArchive(t.Context(), bytes.NewReader(data), int64(len(data)), budget)
			if got != nil || !errors.Is(err, ErrInvalidArchiveManifest) || budget.CurrentBytes() != 0 {
				t.Fatal("wrong manifest accepted, wrong error or budget leaked", err)
			}
		})
	}
}

func TestArchiveManifestRejectsInvalidFramingBeforeOutput(t *testing.T) {
	valid := archiveVector(t, "store")
	budget := NewZIPResourceBudget()
	reject := func(b []byte) {
		t.Helper()
		got, err := VerifyArchive(t.Context(), bytes.NewReader(b), int64(len(b)), budget)
		if err == nil || got != nil || budget.CurrentBytes() != 0 {
			t.Fatal("unverified archive accepted or budget retained")
		}
	}
	for i := range valid {
		reject(valid[:i])
	}
	reject(append(bytes.Clone(valid), 0))
	for _, i := range []int{0, 8, 9, 10, 11, 12, 16, 24, 56 + 30, len(valid) - 56, len(valid) - 48, len(valid) - 40, len(valid) - 1} {
		b := bytes.Clone(valid)
		b[i] ^= 0x80
		reject(b)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := VerifyArchive(ctx, bytes.NewReader(valid), int64(len(valid)), budget); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if err := budget.Reserve(budget.LimitBytes() - 32); err != nil {
		t.Fatal(err)
	}
	held := budget.CurrentBytes()
	if got, err := VerifyArchive(t.Context(), bytes.NewReader(valid), int64(len(valid)), budget); got != nil || !errors.Is(err, ErrZIPMetadataLimit) || budget.CurrentBytes() != held {
		t.Fatal("live admission ignored", err)
	}
}
