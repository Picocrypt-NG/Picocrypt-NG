//go:build linux || (darwin && cgo)

package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnpackStagesPlaintextPrivatelyBeforePublishing(t *testing.T) {
	base := t.TempDir()
	archive := filepath.Join(base, "source.zip")
	createStoredZipEntriesForUnpackStagingTest(t, archive, map[string][]byte{
		"first.txt":  []byte("first plaintext"),
		"second.txt": []byte("second plaintext"),
	})
	out := filepath.Join(base, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}

	syncStage := unpackStageSyncFn
	t.Cleanup(func() { unpackStageSyncFn = syncStage })
	var workspace string
	unpackStageSyncFn = func(file *os.File) error {
		parent := filepath.Dir(file.Name())
		info, err := os.Stat(parent)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(parent) != out || info.Mode().Perm() != 0o700 {
			t.Fatalf("plaintext stage %s lacks a private workspace on its destination volume", file.Name())
		}
		if workspace != "" && workspace != parent {
			t.Fatal("one extraction must share one workspace")
		}
		workspace = parent
		if _, err := os.Stat(filepath.Join(out, "first.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first entry was published before all entries were staged: %v", err)
		}
		return syncStage(file)
	}

	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	if result.State() != UnpackStatePublishedDurable || errors.Unwrap(result) != nil {
		t.Fatalf("extract = %v, %v", result.State(), errors.Unwrap(result))
	}
	requireUnpackFileBytes(t, filepath.Join(out, "first.txt"), []byte("first plaintext"))
	requireUnpackFileBytes(t, filepath.Join(out, "second.txt"), []byte("second plaintext"))
	requireNoUnpackStages(t, out)
}

func TestUnpackChecksFallbackWorkspaceCapacityBeforeWriting(t *testing.T) {
	base := t.TempDir()
	archive := filepath.Join(base, "source.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
	out := filepath.Join(base, "shared")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o770); err != nil {
		t.Fatal(err)
	}
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)

	var fallbackCapacity int64
	options := UnpackOptions{
		ZipPath:    archive,
		ExtractDir: out,
		AvailableSpace: func(path string) (int64, error) {
			if path == out {
				return 1024, nil
			}
			return fallbackCapacity, nil
		},
	}
	result := UnpackWithResult(options)
	if result.State() != UnpackStateNotPublished || errors.Unwrap(result) == nil {
		t.Fatalf("workspace with no capacity published output: %v, %v", result.State(), errors.Unwrap(result))
	}
	requireEmptyExtractionDir(t, out)
	requireEmptyExtractionDir(t, temp)

	syncStage := unpackStageSyncFn
	t.Cleanup(func() { unpackStageSyncFn = syncStage })
	unpackStageSyncFn = func(file *os.File) error {
		if filepath.Dir(filepath.Dir(file.Name())) != temp {
			t.Fatalf("shared output staged plaintext outside private temporary workspace: %s", file.Name())
		}
		return syncStage(file)
	}
	fallbackCapacity = 1024
	result = UnpackWithResult(options)
	if result.State() != UnpackStatePublishedDurable || errors.Unwrap(result) != nil {
		t.Fatalf("temporary workspace extraction = %v, %v", result.State(), errors.Unwrap(result))
	}
	requireUnpackFileBytes(t, filepath.Join(out, "payload.txt"), []byte("plaintext"))
	requireNoUnpackStages(t, out)
	requireEmptyExtractionDir(t, temp)
}

func TestUnpackReportsLostWorkspaceCustody(t *testing.T) {
	base := t.TempDir()
	archive := filepath.Join(base, "source.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
	out := filepath.Join(base, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(out, "existing.txt")
	if err := os.WriteFile(keep, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}

	syncStage := unpackStageSyncFn
	t.Cleanup(func() { unpackStageSyncFn = syncStage })
	var stage string
	unpackStageSyncFn = func(file *os.File) error {
		stage = file.Name()
		if err := os.Chmod(filepath.Dir(stage), 0o750); err != nil {
			return err
		}
		return syncStage(file)
	}

	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	if result.State() != UnpackStatePublicationIndeterminate || !errors.Is(result, ErrUnpackCleanupIncomplete) {
		t.Fatalf("lost workspace custody = %v, %v", result.State(), errors.Unwrap(result))
	}
	if _, err := os.Stat(filepath.Join(out, "payload.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("published from a workspace with lost custody: %v", err)
	}
	requireUnpackFileBytes(t, keep, []byte("existing"))
	requireUnpackFileBytes(t, stage, []byte("plaintext"))
}
