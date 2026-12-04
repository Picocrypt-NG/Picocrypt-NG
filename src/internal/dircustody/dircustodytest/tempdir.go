//go:build linux || darwin

// Package dircustodytest supplies filesystem fixtures for cleanup tests.
package dircustodytest

import (
	"Picocrypt-NG/internal/dircustody"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TempDir returns a canonical private fixture path on a filesystem that supports cleanup custody.
func TempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "linux" && !filesystemSupported(t, dir) {
		fallback, err := os.MkdirTemp("/dev/shm", "picocrypt-dircustody-test-")
		if err != nil {
			t.Fatalf("create fixture on a supported temporary filesystem: %v", err)
		}
		t.Cleanup(func() {
			if err := os.RemoveAll(fallback); err != nil {
				t.Errorf("remove temporary filesystem fixture: %v", err)
			}
		})
		if !filesystemSupported(t, fallback) {
			t.Fatal("neither the default temporary filesystem nor /dev/shm supports directory custody")
		}
		t.Log("using verified /dev/shm for the custody fixture")
		dir = fallback
	}
	// Tests may reassign TMPDIR after creating this fixture. Its identity
	// must stay independent of the old system temp alias (e.g. Darwin /var).
	path, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func filesystemSupported(t *testing.T, dir string) bool {
	t.Helper()
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = dircustody.EstablishPrivateFileACL(parent)
	if closeErr := parent.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if errors.Is(err, errors.ErrUnsupported) {
		return false
	}
	if err != nil {
		t.Fatalf("verify temporary filesystem support: %v", err)
	}
	return true
}
