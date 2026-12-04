//go:build linux || (darwin && cgo)

package fileops

import (
	"Picocrypt-NG/internal/dircustody/dircustodytest"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRemoveIfSameFilePreservesEntryInSharedDirectory(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	path := filepath.Join(dir, "operation-output")
	want := []byte("operation data")
	if err := os.WriteFile(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}

	removed, err := RemoveIfSameFile(path, info)
	if removed || !errors.Is(err, os.ErrPermission) {
		t.Fatalf("shared directory cleanup = %v, %v", removed, err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(want) {
		t.Fatalf("preserved file = %q, %v", got, err)
	}
}

func TestRemoveIfSameFileRemovesEntryInPrivateDirectory(t *testing.T) {
	path := filepath.Join(dircustodytest.TempDir(t), "operation-output")
	if err := os.WriteFile(path, []byte("operation data"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}

	removed, err := RemoveIfSameFile(path, info)
	if !removed || err != nil {
		t.Fatalf("private directory cleanup = %v, %v", removed, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("removed file stat = %v", err)
	}
}

func TestRemoveIfSameFileRemovesOwnedEntryInStickyDirectory(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	path := filepath.Join(dir, "operation-output")
	if err := os.WriteFile(path, []byte("operation data"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	if removed, err := RemoveIfSameFile(path, info); !removed || err != nil {
		t.Fatalf("owned entry cleanup in sticky directory = %v, %v", removed, err)
	}
}
