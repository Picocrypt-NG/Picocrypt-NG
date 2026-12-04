//go:build darwin

package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDarwinZIPWorkspaceBarrierRefusesBeforeStaging(t *testing.T) {
	if !dircustody.Available() {
		t.Skip("native Darwin ACL backend requires CGO")
	}
	directory := t.TempDir()
	archive := filepath.Join(directory, "archive.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("private payload"))
	output := filepath.Join(directory, "out")
	if err := os.Mkdir(output, 0o700); err != nil {
		t.Fatal(err)
	}
	var destination unix.Stat_t
	if err := unix.Stat(output, &destination); err != nil {
		t.Fatal(err)
	}

	fullSync, stageSync := darwinFullSync, unpackStageSyncFn
	t.Cleanup(func() {
		darwinFullSync, unpackStageSyncFn = fullSync, stageSync
	})
	checkedWorkspace := false
	darwinFullSync = func(fd uintptr) error {
		var current unix.Stat_t
		if err := unix.Fstat(int(fd), &current); err != nil {
			return err
		}
		if current.Dev == destination.Dev && current.Ino == destination.Ino {
			return nil
		}
		checkedWorkspace = true
		return unix.ENOTSUP
	}
	unpackStageSyncFn = func(file *os.File) error {
		t.Error("extraction wrote a stage after the workspace barrier failed")
		return stageSync(file)
	}

	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: output})
	requireUnpackState(t, result, UnpackStateNotPublished)
	if !checkedWorkspace || !errors.Is(result, unix.ENOTSUP) {
		t.Fatalf("workspace barrier failure not reported: %v", result)
	}
	requireEmptyExtractionDir(t, output)
}

func TestDarwinUnsupportedFullSyncRefusesSplitAndArchiveDurability(t *testing.T) {
	for _, failure := range []error{unix.ENOTSUP, unix.EINVAL, unix.EIO} {
		t.Run(failure.Error(), func(t *testing.T) {
			native := darwinFullSync
			darwinFullSync = func(uintptr) error { return failure }
			t.Cleanup(func() { darwinFullSync = native })
			directory := t.TempDir()
			input := filepath.Join(directory, "complete.pcv")
			payload := bytes.Repeat([]byte("ciphertext"), 300)
			if err := os.WriteFile(input, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			chunks, err := Split(SplitOptions{InputPath: input, ChunkSize: 1, Unit: SplitUnitKiB, RequireDirectorySync: true})
			wantSplitError := failure
			if !dircustody.Available() {
				wantSplitError = errors.ErrUnsupported
			}
			if !errors.Is(err, wantSplitError) || len(chunks) != 0 {
				t.Fatalf("split returned %v/%v; want %v and no chunks", chunks, err, wantSplitError)
			}
			requireUnpackFileBytes(t, input, payload)
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 1 || entries[0].Name() != "complete.pcv" {
				t.Fatalf("failed split must leave only complete container: %v/%v", entries, err)
			}

			archive := filepath.Join(directory, "archive.zip")
			createStoredZipForUnpackStagingTest(t, archive, "nested/payload.txt", payload)
			output := filepath.Join(directory, "out")
			if err := os.Mkdir(output, 0o700); err != nil {
				t.Fatal(err)
			}
			var destination unix.Stat_t
			if err := unix.Stat(output, &destination); err != nil {
				t.Fatal(err)
			}
			darwinFullSync = func(fd uintptr) error {
				var directory unix.Stat_t
				if err := unix.Fstat(int(fd), &directory); err != nil {
					return err
				}
				if directory.Dev == destination.Dev && directory.Ino == destination.Ino {
					return failure
				}
				return nil
			}
			result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: output})
			if !dircustody.Available() {
				requireUnpackState(t, result, UnpackStateNotPublished)
				if !errors.Is(result, errors.ErrUnsupported) {
					t.Fatalf("archive without native ACL support returned %v; want unsupported", result)
				}
				requireEmptyExtractionDir(t, output)
				return
			}
			requireUnpackState(t, result, UnpackStatePublishedDurabilityUncertain)
			if !errors.Is(result, failure) {
				t.Fatalf("archive lost directory barrier failure: %v", result)
			}
			requireUnpackFileBytes(t, filepath.Join(output, "nested", "payload.txt"), payload)
			requireNoUnpackStages(t, output)
		})
	}
}

func TestDarwinDirectoryFullSyncRetriesInterruptionThenRequiresNativeSuccess(t *testing.T) {
	native := darwinFullSync
	attempts := 0
	nativeSucceeded := false
	darwinFullSync = func(fd uintptr) error {
		attempts++
		if attempts == 1 {
			return unix.EINTR
		}
		err := native(fd)
		nativeSucceeded = err == nil
		return err
	}
	t.Cleanup(func() { darwinFullSync = native })
	parent, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := SyncDirectory(parent); err != nil {
		t.Fatalf("required native directory full-sync failed: %v", err)
	}
	if attempts != 2 || !nativeSucceeded {
		t.Fatalf("directory full-sync attempts=%d native success=%v; want EINTR followed by native success", attempts, nativeSucceeded)
	}
}
