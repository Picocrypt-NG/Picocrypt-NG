//go:build linux || (darwin && cgo)

package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/dircustody/dircustodytest"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestUnpackWorkspaceMkdirFailureIsNotPublished(t *testing.T) {
	base := t.TempDir()
	archive := filepath.Join(base, "source.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
	out := t.TempDir()

	create := unpackCreatePrivateDirectory
	t.Cleanup(func() { unpackCreatePrivateDirectory = create })
	unpackCreatePrivateDirectory = func(*os.Root, *os.File, string) (*os.Root, *os.File, os.FileInfo, error) {
		return nil, nil, nil, os.ErrPermission
	}
	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	if result.State() != UnpackStateNotPublished || !errors.Is(result, os.ErrPermission) || errors.Is(result, ErrUnpackCleanupIncomplete) {
		t.Fatalf("workspace creation failure = %v, %v", result.State(), errors.Unwrap(result))
	}
	requireEmptyExtractionDir(t, out)
}

func TestUnpackPreservesUnverifiedCreatedWorkspace(t *testing.T) {
	base := unpackTestTempDir(t)
	archive := filepath.Join(base, "source.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
	out := unpackTestTempDir(t)

	create := unpackCreatePrivateDirectory
	t.Cleanup(func() { unpackCreatePrivateDirectory = create })
	var created string
	unpackCreatePrivateDirectory = func(root *os.Root, _ *os.File, name string) (*os.Root, *os.File, os.FileInfo, error) {
		if root.Name() != out || created != "" {
			t.Fatal("retried with an unverified workspace identity")
		}
		if err := root.Mkdir(name, 0o700); err != nil {
			t.Fatal(err)
		}
		created = name
		return nil, nil, nil, dircustody.ErrPrivateDirectoryUnverified
	}
	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	if result.State() != UnpackStatePublicationIndeterminate || !errors.Is(result, ErrUnpackCleanupIncomplete) {
		t.Fatalf("unverified created workspace = %v, %v", result.State(), errors.Unwrap(result))
	}
	if created == "" {
		t.Fatal("test did not create an unverified workspace")
	}
	requireOnlyExtractionEntry(t, out, created)
	requireEmptyExtractionDir(t, filepath.Join(out, created))
}

func TestUnpackFallsBackAfterUnsupportedWorkspaceMode(t *testing.T) {
	for _, tc := range []struct {
		name         string
		retain       bool
		failFallback bool
	}{
		{name: "remove-empty-workspace"},
		{name: "retain-nonempty-workspace", retain: true},
		{name: "fallback-failure-retains-warning", retain: true, failFallback: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := unpackTestTempDir(t)
			archive := filepath.Join(base, "source.zip")
			createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
			out := unpackTestTempDir(t)
			temp := unpackTestTempDir(t)
			t.Setenv("TMPDIR", temp)

			create := unpackCreatePrivateDirectory
			t.Cleanup(func() { unpackCreatePrivateDirectory = create })
			var rejected string
			unpackCreatePrivateDirectory = func(root *os.Root, parent *os.File, name string) (*os.Root, *os.File, os.FileInfo, error) {
				if root.Name() != out {
					if tc.failFallback {
						return nil, nil, nil, os.ErrPermission
					}
					return create(root, parent, name)
				}
				if err := root.Mkdir(name, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := root.Chmod(name, 0o750); err != nil {
					t.Fatal(err)
				}
				rejected = filepath.Join(out, name)
				if tc.retain {
					if err := os.WriteFile(filepath.Join(rejected, "keep"), []byte("unrelated"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				info, err := root.Lstat(name)
				if err != nil {
					t.Fatal(err)
				}
				return nil, nil, nil, &dircustody.PrivateDirectoryModeError{Info: info}
			}

			opts := UnpackOptions{ZipPath: archive, ExtractDir: out}
			if tc.failFallback {
				err, warning := UnpackWithWorkspaceWarning(opts)
				if !errors.Is(err, os.ErrPermission) || errors.Is(err, ErrUnpackEmptyWorkspaceRetained) || errors.Is(err, ErrUnpackCleanupIncomplete) || !errors.Is(warning, ErrUnpackEmptyWorkspaceRetained) {
					t.Fatalf("failed fallback = error %v, warning %v", err, warning)
				}
				requireOnlyExtractionEntry(t, out, filepath.Base(rejected))
				requireUnpackFileBytes(t, filepath.Join(rejected, "keep"), []byte("unrelated"))
				requireEmptyExtractionDir(t, temp)
				return
			}
			result := UnpackWithResult(opts)
			if result.State() != UnpackStatePublishedDurable || errors.Is(result, ErrUnpackEmptyWorkspaceRetained) != tc.retain || errors.Is(result, ErrUnpackCleanupIncomplete) {
				t.Fatalf("fallback after unsupported mode = %v, %v", result.State(), errors.Unwrap(result))
			}
			if !tc.retain && errors.Unwrap(result) != nil {
				t.Fatalf("ordinary fallback returned an error: %v", errors.Unwrap(result))
			}
			if rejected == "" {
				t.Fatal("destination workspace did not exercise the mode check")
			}
			requireUnpackFileBytes(t, filepath.Join(out, "payload.txt"), []byte("plaintext"))
			requireEmptyExtractionDir(t, temp)
			if tc.retain {
				requireUnpackFileBytes(t, filepath.Join(rejected, "keep"), []byte("unrelated"))
			} else if _, err := os.Lstat(rejected); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unused workspace not retired: %v", err)
			}
		})
	}
}

func TestUnpackRetirementSyncFailureDoesNotChangePublicationState(t *testing.T) {
	base := t.TempDir()
	archive := filepath.Join(base, "source.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
	out := t.TempDir()

	syncParent := unpackSyncWorkspaceParent
	t.Cleanup(func() { unpackSyncWorkspaceParent = syncParent })
	syncErr := errors.New("workspace parent sync failed")
	unpackSyncWorkspaceParent = func(*os.File) error { return syncErr }
	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	if result.State() != UnpackStatePublishedDurable || !errors.Is(result, syncErr) || !errors.Is(result, ErrUnpackCleanupDurabilityUncertain) || errors.Is(result, ErrUnpackCleanupIncomplete) {
		t.Fatalf("workspace retirement sync failure = %v, %v", result.State(), errors.Unwrap(result))
	}
	requireUnpackFileBytes(t, filepath.Join(out, "payload.txt"), []byte("plaintext"))
	requireNoUnpackStages(t, out)
}

func TestLegacyUnpackPreservesWorkspaceWarningSeparatelyFromExtractionFailure(t *testing.T) {
	for _, failExtraction := range []bool{false, true} {
		name := "completed-extraction"
		if failExtraction {
			name = "failed-extraction"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			archive := filepath.Join(base, "source.zip")
			data := []byte("plaintext")
			createStoredZipForUnpackStagingTest(t, archive, "payload.txt", data)
			out := t.TempDir()

			syncParent, syncStage := unpackSyncWorkspaceParent, unpackStageSyncFn
			t.Cleanup(func() {
				unpackSyncWorkspaceParent, unpackStageSyncFn = syncParent, syncStage
			})
			parentErr := errors.New("workspace parent sync failed")
			unpackSyncWorkspaceParent = func(*os.File) error { return parentErr }
			stageErr := errors.New("cannot sync payload stage")
			if failExtraction {
				unpackStageSyncFn = func(*os.File) error { return stageErr }
			}

			err, warning := UnpackWithWorkspaceWarning(UnpackOptions{ZipPath: archive, ExtractDir: out})
			if !errors.Is(warning, ErrUnpackCleanupDurabilityUncertain) || !errors.Is(warning, parentErr) || errors.Is(warning, stageErr) {
				t.Fatalf("workspace warning = %v", warning)
			}
			if failExtraction {
				if !errors.Is(err, stageErr) || errors.Is(err, ErrUnpackCleanupDurabilityUncertain) {
					t.Fatalf("extraction failure = %v", err)
				}
				requireEmptyExtractionDir(t, out)
				return
			}
			if err != nil {
				t.Fatalf("workspace warning failed successful extraction: %v", err)
			}
			requireUnpackFileBytes(t, filepath.Join(out, "payload.txt"), data)
			requireNoUnpackStages(t, out)
		})
	}
}

func TestUnpackStagesPlaintextPrivatelyBeforePublishing(t *testing.T) {
	base, err := filepath.EvalSymlinks(dircustodytest.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", filepath.Join(base, "missing"))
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

func TestUnpackRetriesUnavailableArchiveWorkspaceParent(t *testing.T) {
	// The system temp path on Darwin can start with /var, a symlink.
	// Exercise that setup even on Linux before the subtests switch TMPDIR.
	systemTemp := dircustodytest.TempDir(t)
	alias := filepath.Join(t.TempDir(), "system-temp")
	if err := os.Symlink(systemTemp, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", alias)

	for _, test := range []struct {
		name     string
		fault    error
		fallback bool
	}{
		{"permission", os.ErrPermission, true},
		{"read-only", syscall.EROFS, true},
		{"quota", syscall.EDQUOT, true},
		{"uncertain workspace", errors.Join(dircustody.ErrPrivateDirectoryUnverified, os.ErrPermission), false},
		{"I/O failure", syscall.EIO, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := dircustodytest.TempDir(t)
			archive := filepath.Join(base, "input.zip")
			data := []byte("complete entry")
			createStoredZipForUnpackStagingTest(t, archive, "payload", data)
			out := filepath.Join(base, "shared")
			if err := os.Mkdir(out, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(out, 0o770); err != nil {
				t.Fatal(err)
			}
			preferred, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer preferred.Close()
			temp := dircustodytest.TempDir(t)
			t.Setenv("TMPDIR", temp)
			create := unpackCreatePrivateDirectory
			t.Cleanup(func() { unpackCreatePrivateDirectory = create })
			attempted, fellBack := false, false
			unpackCreatePrivateDirectory = func(root *os.Root, parent *os.File, name string) (*os.Root, *os.File, os.FileInfo, error) {
				if root == preferred {
					attempted = true
					return nil, nil, nil, test.fault
				}
				fellBack = true
				return create(root, parent, name)
			}
			err = Unpack(UnpackOptions{ZipPath: archive, ExtractDir: out, SameLevel: true, workspaceParent: preferred})
			if !attempted || fellBack != test.fallback {
				t.Fatalf("preferred attempted = %t, temporary fallback = %t; want true, %t (unpack error: %v)", attempted, fellBack, test.fallback, err)
			}
			if test.fallback {
				if err != nil {
					t.Fatal(err)
				}
				requireUnpackFileBytes(t, filepath.Join(out, "payload"), data)
			} else {
				if !errors.Is(err, test.fault) {
					t.Fatalf("error = %v; want %v", err, test.fault)
				}
				requireEmptyExtractionDir(t, out)
			}
			requireEmptyExtractionDir(t, temp)
		})
	}
}

func TestUnpackChecksFallbackWorkspaceCapacityBeforeWriting(t *testing.T) {
	base := unpackTestTempDir(t)
	archive := filepath.Join(base, "source.zip")
	createStoredZipForUnpackStagingTest(t, archive, "payload.txt", []byte("plaintext"))
	out := filepath.Join(base, "shared")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o770); err != nil {
		t.Fatal(err)
	}
	temp := unpackTestTempDir(t)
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

	t.Run("bound archive workspace", func(t *testing.T) {
		preferred, err := os.OpenRoot(base)
		if err != nil {
			t.Fatal(err)
		}
		defer preferred.Close()
		opts := options
		opts.workspaceParent = preferred
		opts.AvailableSpace = func(path string) (int64, error) {
			if path != out && filepath.Dir(path) == base {
				return 0, nil
			}
			return 1024, nil // Both the output and the system temporary mount have room.
		}
		result := UnpackWithResult(opts)
		if result.State() != UnpackStateNotPublished || errors.Unwrap(result) == nil {
			t.Fatalf("bound workspace capacity refusal = %v, %v", result.State(), errors.Unwrap(result))
		}
		requireEmptyExtractionDir(t, out)
	})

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
