//go:build linux || android

package fileops

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestUnpackPublishesAcrossWorkspaceAndDestinationFilesystems(t *testing.T) {
	base := t.TempDir()
	temp, err := os.MkdirTemp("/dev/shm", "picocrypt-unpack-test-")
	if err != nil {
		t.Skipf("second filesystem unavailable: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(temp); err != nil {
			t.Error(err)
		}
	})
	var sourceFS, targetFS syscall.Stat_t
	if err := syscall.Stat(temp, &sourceFS); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Stat(base, &targetFS); err != nil {
		t.Fatal(err)
	}
	if sourceFS.Dev == targetFS.Dev {
		t.Skip("workspace and destination are on the same filesystem")
	}
	t.Setenv("TMPDIR", temp)

	archive := filepath.Join(base, "source.zip")
	data := []byte("valid ZIP content")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", data)
	out := filepath.Join(base, "shared")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o770); err != nil {
		t.Fatal(err)
	}

	copyFile := unpackCopyFn
	t.Cleanup(func() { unpackCopyFn = copyFile })
	copies := 0
	unpackCopyFn = func(dst io.Writer, src io.Reader) (int64, error) {
		copies++
		return copyFile(dst, src)
	}
	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	if result.State() != UnpackStatePublishedDurable || errors.Unwrap(result) != nil {
		t.Fatalf("cross-filesystem extraction = %v, %v", result.State(), errors.Unwrap(result))
	}
	if copies != 1 {
		t.Fatalf("cross-filesystem copy fallback ran %d times, want 1", copies)
	}
	requireUnpackFileBytes(t, filepath.Join(out, "payload.txt"), data)
	requireNoUnpackStages(t, out)
	requireEmptyExtractionDir(t, temp)
}
