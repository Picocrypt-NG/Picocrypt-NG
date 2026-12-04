//go:build linux || darwin

package dircustody

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

func TestCreatePrivateDirectoryChecksTheParentBeforeCreating(t *testing.T) {
	if !Available() {
		t.Skip("private custody backend unavailable")
	}
	parent, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	child, handle, _, err := CreatePrivateDirectory(root, parent, "stage")
	if child != nil {
		defer child.Close()
	}
	if handle != nil {
		defer handle.Close()
	}
	if !errors.Is(err, os.ErrInvalid) {
		t.Fatalf("creation with a mismatched root and parent returned %v", err)
	}
	if _, err := root.Lstat("stage"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("creation changed an unproven directory: %v", err)
	}
}

func TestPrivateCleanupRequiresOriginalOwnerOnlyDirectory(t *testing.T) {
	if !Available() {
		t.Skip("private custody backend unavailable")
	}
	dir := custodyTestTempDir(t)
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	child, handle, original, err := CreatePrivateDirectory(root, parent, "stage")
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	defer handle.Close()
	if !PrivateCleanupAllowed(handle, original) {
		t.Fatal("fresh private directory did not establish cleanup authority")
	}
	if err := handle.Chmod(0o750); err != nil {
		t.Fatal(err)
	}
	if PrivateCleanupAllowed(handle, original) {
		t.Fatal("cleanup authority survived loss of owner-only directory access")
	}
}

func TestStickyParentOnlyAuthorizesRemovalOfOwnedLeaf(t *testing.T) {
	if !Available() {
		t.Skip("private custody backend unavailable")
	}
	dir := custodyTestTempDir(t)
	temp, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer temp.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	child, parent, _, err := CreatePrivateDirectory(root, temp, "sticky")
	if err != nil {
		t.Fatal(err)
	}
	defer child.Close()
	defer parent.Close()
	if err := parent.Chmod(0o777 | os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	leafPath := filepath.Join(dir, "sticky", "owned")
	if err := os.WriteFile(leafPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	leaf, err := os.Lstat(leafPath)
	if err != nil {
		t.Fatal(err)
	}
	if !CanRemoveName(parent, leaf) {
		t.Fatal("sticky parent did not authorize removal of an owned leaf")
	}
	if CanRemoveName(parent, foreignOwnershipInfo{leaf}) {
		t.Fatal("sticky parent alone authorized removal of a foreign leaf")
	}
	if err := parent.Chmod(0o777); err != nil {
		t.Fatal(err)
	}
	if CanRemoveName(parent, leaf) {
		t.Fatal("parent writable by others without sticky restrictions authorized removal")
	}
}

func custodyTestTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS != "linux" || custodyTestFilesystemSupported(t, dir) {
		return dir
	}

	fallback, err := os.MkdirTemp("/dev/shm", "picocrypt-dircustody-test-")
	if err != nil {
		t.Fatalf("create fixture on a supported temporary filesystem: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(fallback); err != nil {
			t.Errorf("remove temporary filesystem fixture: %v", err)
		}
	})
	if !custodyTestFilesystemSupported(t, fallback) {
		t.Fatal("neither the default temporary filesystem nor /dev/shm supports directory custody")
	}
	t.Log("using verified /dev/shm for the custody fixture")
	return fallback
}

func custodyTestFilesystemSupported(t *testing.T, dir string) bool {
	t.Helper()
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	err = establishPrivateDirectoryACL(parent)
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

type foreignOwnershipInfo struct{ os.FileInfo }

func (info foreignOwnershipInfo) Sys() any {
	stat := *info.FileInfo.Sys().(*syscall.Stat_t)
	stat.Uid ^= 1
	return &stat
}
