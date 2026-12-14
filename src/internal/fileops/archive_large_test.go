//go:build archive_large

package fileops

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// This opt-in lane needs space for a 4 GiB temporary ZIP plus sparse inputs.
// The stored body and following member cross both ZIP64 size and offset limits.
func TestArchiveManifestZIP64ActualBytes(t *testing.T) {
	dir := t.TempDir()
	first, next := filepath.Join(dir, "large"), filepath.Join(dir, "next")
	f, err := os.Create(first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte("END"), 1<<32); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(next, []byte("next"), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, budget := singleArchivePlan(t, []string{first, next}, false)
	size, known, err := plan.ExactLength()
	if !known || err != nil {
		t.Fatal("missing geometry", err)
	}
	out, err := os.Create(filepath.Join(dir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err = plan.WriteToContext(t.Context(), out); err != nil {
		t.Fatal(err)
	}
	if err = plan.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := out.Stat()
	if err != nil || uint64(info.Size()) != size {
		t.Fatal("wrong physical extent", err)
	}
	v, err := VerifyArchive(t.Context(), out, info.Size(), budget)
	if err != nil {
		t.Fatal(err)
	}
	if v.Summary().UnpackedBytes != 1<<32+7 {
		t.Fatal("incorrect declared size")
	}
	z, err := zip.NewReader(io.NewSectionReader(out, 56, v.zipSize), v.zipSize)
	if err != nil {
		t.Fatal(err)
	}
	in, err := z.File[1].Open()
	if err != nil {
		t.Fatal(err)
	}
	value, err := io.ReadAll(in)
	if err != nil || string(value) != "next" {
		t.Fatal("wrong bytes after ZIP64 offset", err)
	}
	if err = in.Close(); err != nil {
		t.Fatal(err)
	}
	t.Logf("ZIP64 bytes written and verified %d", info.Size())
	if err = v.Close(); err != nil || budget.CurrentBytes() != 0 {
		t.Fatal("retained charge", err)
	}
}
