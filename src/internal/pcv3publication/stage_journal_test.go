//go:build linux || android

package pcv3publication

import (
	"Picocrypt-NG/internal/pcv3result"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCleanupJournaledStageReportsAbsentWithoutClaimingCleanup(t *testing.T) {
	state, err := CleanupJournaledStage(t.TempDir())
	if err != nil || state != CleanupJournalAbsent {
		t.Fatalf("cleanup = (%v, %v); want absent without error", state, err)
	}
}

func TestCleanupJournaledStageConfirmsAbsenceAfterReceiptSyncFailure(t *testing.T) {
	parent := t.TempDir()
	stagePath, _ := newLegacyRecoveryJournal(t, parent)
	failedSync := errors.New("retirement directory sync interrupted")
	operations := nativeJournalCleanupOperations()
	nativeSync := operations.syncDirectory
	retiredReceipt := false
	operations.remove = func(root *os.Root, name string) error {
		if err := root.Remove(name); err != nil {
			return err
		}
		retiredReceipt = retiredReceipt || name == legacyRetirementReceiptName
		return nil
	}
	operations.syncDirectory = func(directory *os.File) error {
		if retiredReceipt {
			return failedSync
		}
		return nativeSync(directory)
	}

	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) || !retiredReceipt {
		t.Fatalf("interrupted cleanup = (%v, %v); want failed receipt barrier", state, err)
	}
	requireAbsent(t, stagePath)
	requireAbsent(t, filepath.Join(parent, cleanupJournalName))
	requireAbsent(t, filepath.Join(parent, legacyRetirementReceiptName))

	state, err = cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("retry with failing directory sync = (%v, %v); want incomplete", state, err)
	}
	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalAbsent || err != nil {
		t.Fatalf("retry after directory recovery = (%v, %v); want confirmed absence", state, err)
	}
}

func TestCleanupJournaledStageRejectsUnjournaledPCV3Entries(t *testing.T) {
	tests := []struct {
		name   string
		entry  string
		create func(*testing.T, string)
		verify func(*testing.T, string)
	}{
		{
			name:  "regular stage",
			entry: ".picocrypt-pcv3-orphan-regular",
			create: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("unjournaled plaintext"), 0o600); err != nil {
					t.Fatalf("write orphan stage: %v", err)
				}
			},
			verify: func(t *testing.T, path string) {
				t.Helper()
				requireFileBytes(t, path, []byte("unjournaled plaintext"))
			},
		},
		{
			name:  "journal temp",
			entry: ".picocrypt-pcv3-journal-tmp-orphan",
			create: func(t *testing.T, path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("interrupted journal temp"), 0o600); err != nil {
					t.Fatalf("write orphan journal temp: %v", err)
				}
			},
			verify: func(t *testing.T, path string) {
				t.Helper()
				requireFileBytes(t, path, []byte("interrupted journal temp"))
			},
		},
		{
			name:  "symlink",
			entry: ".picocrypt-pcv3-orphan-symlink",
			create: func(t *testing.T, path string) {
				t.Helper()
				target := filepath.Join(t.TempDir(), "external-sentinel")
				if err := os.WriteFile(target, []byte("external"), 0o600); err != nil {
					t.Fatalf("write symlink target: %v", err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatalf("create orphan symlink: %v", err)
				}
			},
			verify: func(t *testing.T, path string) {
				t.Helper()
				info, err := os.Lstat(path)
				if err != nil || info.Mode()&os.ModeSymlink == 0 {
					t.Fatalf("orphan symlink after cleanup = (%v, %v); want preserved symlink", info, err)
				}
			},
		},
		{
			name:  "directory",
			entry: ".picocrypt-pcv3-orphan-directory",
			create: func(t *testing.T, path string) {
				t.Helper()
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatalf("create orphan directory: %v", err)
				}
				if err := os.WriteFile(filepath.Join(path, "sentinel"), []byte("preserve"), 0o600); err != nil {
					t.Fatalf("write directory sentinel: %v", err)
				}
			},
			verify: func(t *testing.T, path string) {
				t.Helper()
				requireFileBytes(t, filepath.Join(path, "sentinel"), []byte("preserve"))
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			entryPath := filepath.Join(directory, test.entry)
			test.create(t, entryPath)

			state, err := CleanupJournaledStage(directory)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("cleanup = (%v, %v); want incomplete", state, err)
			}
			test.verify(t, entryPath)
		})
	}
}

func TestCleanupJournaledStageIgnoresUnrelatedEntryWhenJournalAbsent(t *testing.T) {
	directory := t.TempDir()
	unrelatedPath := filepath.Join(directory, "unrelated-sentinel")
	unrelated := []byte("must survive absent-journal cleanup")
	if err := os.WriteFile(unrelatedPath, unrelated, 0o600); err != nil {
		t.Fatalf("write unrelated sentinel: %v", err)
	}

	state, err := CleanupJournaledStage(directory)
	if err != nil || state != CleanupJournalAbsent {
		t.Fatalf("cleanup = (%v, %v); want absent without error", state, err)
	}
	requireFileBytes(t, unrelatedPath, unrelated)
}

func TestStageCleanupJournalCreateRejectsSymlinkSelectedParentBeforeStage(t *testing.T) {
	base := t.TempDir()
	directParent := filepath.Join(base, "direct-parent")
	if err := os.Mkdir(directParent, 0o700); err != nil {
		t.Fatalf("create direct parent: %v", err)
	}
	selectedParent := filepath.Join(base, "selected-parent")
	if err := os.Symlink(directParent, selectedParent); err != nil {
		t.Fatalf("create selected-parent symlink: %v", err)
	}

	stage, err := Create(filepath.Join(selectedParent, "target.pcv"), nil, PolicyNoReplace)
	unexpectedSuccess := err == nil || stage != nil
	if unexpectedSuccess {
		t.Errorf("Create through symlink-selected parent = (%v, %v); want rejection", stage, err)
	}
	entries, readErr := os.ReadDir(directParent)
	if readErr != nil {
		t.Fatalf("inspect direct parent after rejection: %v", readErr)
	}
	if len(entries) != 0 {
		t.Errorf("symlink-selected parent rejection left entries: %v", entries)
	}
	if stage != nil {
		_ = stage.Cleanup()
	}
	if unexpectedSuccess || len(entries) != 0 {
		return
	}

	directStage, err := Create(filepath.Join(directParent, "direct-target.pcv"), nil, PolicyNoReplace)
	if err != nil {
		t.Fatalf("Create through direct parent: %v", err)
	}
	if cleanupErr := directStage.Cleanup(); cleanupErr != nil {
		t.Fatalf("cleanup direct-parent positive control: %v", cleanupErr)
	}
}

func TestCleanupJournaledStageRemovesOnlyPersistedStageAfterRestart(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.pcv")
	source := filepath.Join(directory, "source.txt")
	sourceBytes := []byte("source must survive startup cleanup")
	if err := os.WriteFile(source, sourceBytes, 0o600); err != nil {
		t.Fatalf("write source sentinel: %v", err)
	}

	stage, err := Create(target, []string{source}, PolicyNoReplace)
	if err != nil {
		t.Fatalf("create stage: %v", err)
	}
	stagePath := stage.stagePath
	journalPath := filepath.Join(filepath.Dir(stagePath), cleanupJournalName)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	stageBytes := []byte("operation-owned plaintext archive")
	if _, err := stage.File().Write(stageBytes); err != nil {
		t.Fatalf("write stage after durable ownership journal: %v", err)
	}
	requireFileBytes(t, stagePath, stageBytes)
	requireExistence(t, journalPath, true)
	closeStageHandlesWithoutCleanup(t, stage)

	state, err := CleanupJournaledStage(directory)
	if err != nil {
		t.Fatalf("startup cleanup: %v", err)
	}
	if state != CleanupJournalCleaned {
		t.Fatalf("startup cleanup state = %v; want cleaned", state)
	}
	if _, err := os.Lstat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage after startup cleanup = %v; want absent", err)
	}
	if _, err := os.Lstat(journalPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("journal after startup cleanup = %v; want absent", err)
	}
	requireFileBytes(t, source, sourceBytes)
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("target after startup cleanup = %v; want absent", err)
	}
}

func TestStageCleanupJournalRemovesExactStageAndJournalThenSyncs(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(directory, "target.pcv")
	source := filepath.Join(directory, "source.txt")
	targetBytes := []byte("pre-existing target sentinel")
	sourceBytes := []byte("source sentinel")
	if err := os.WriteFile(target, targetBytes, 0o600); err != nil {
		t.Fatalf("write target sentinel: %v", err)
	}
	if err := os.WriteFile(source, sourceBytes, 0o600); err != nil {
		t.Fatalf("write source sentinel: %v", err)
	}
	stage, err := Create(filepath.Join(directory, "other-target.pcv"), []string{source, target}, PolicyNoReplace)
	if err != nil {
		t.Fatalf("create stage: %v", err)
	}
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	stagePath := stage.stagePath
	journalPath := filepath.Join(filepath.Dir(stagePath), cleanupJournalName)
	stageBytes := []byte("plaintext after journal")
	if _, err := stage.File().Write(stageBytes); err != nil {
		t.Fatalf("write stage: %v", err)
	}
	requireFileBytes(t, stagePath, stageBytes)
	requireExistence(t, journalPath, true)

	if err := stage.Cleanup(); err != nil {
		t.Fatalf("same-process cleanup: %v", err)
	}
	requireAbsent(t, stagePath)
	requireAbsent(t, journalPath)
	requireFileBytes(t, source, sourceBytes)
	requireFileBytes(t, target, targetBytes)
}

func TestStageCleanupJournalCollisionNeverOverwritesFixedJournal(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	privateDirectory := filepath.Dir(stage.stagePath)
	journalPath := filepath.Join(privateDirectory, cleanupJournalName)
	foreign := []byte("foreign journal must not be overwritten")
	if err := os.WriteFile(journalPath, foreign, 0o640); err != nil {
		t.Fatalf("write fixed-name collision: %v", err)
	}
	stagePath := stage.stagePath

	err := stage.PersistCleanupJournal()
	if !errors.Is(err, errCleanupJournalExists) || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("collision error = %v; want unresolved fixed journal collision", err)
	}
	requireFileBytes(t, journalPath, foreign)
	requireFileBytes(t, stagePath, nil)
	requireNoJournalTemps(t, privateDirectory)
	if cleanupErr := stage.Cleanup(); !errors.Is(cleanupErr, ErrCleanupIncomplete) {
		t.Fatalf("foreign journal prevents private directory retirement: %v", cleanupErr)
	}
	requireFileBytes(t, journalPath, foreign)
}

func TestStageCleanupJournalPreservesStageWhenAnExtraPlaintextLinkAppears(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	stagePath := stage.stagePath
	aliasPath := filepath.Join(directory, "unexpected-plaintext-link")
	if err := os.Link(stagePath, aliasPath); err != nil {
		t.Fatalf("create unexpected stage hardlink: %v", err)
	}

	if err := stage.Cleanup(); !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("cleanup error = %v; want incomplete", err)
	}
	if _, err := os.Lstat(stagePath); err != nil {
		t.Fatalf("recorded stage was not preserved: %v", err)
	}
	if _, err := os.Lstat(aliasPath); err != nil {
		t.Fatalf("unexpected link was not preserved: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName)); err != nil {
		t.Fatalf("journal was not preserved: %v", err)
	}
}

func TestCleanupJournaledStageRejectsMalformedOversizedAndSymlinkJournals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*testing.T, string, string)
	}{
		{
			name: "malformed closed schema",
			setup: func(t *testing.T, directory, journalPath string) {
				t.Helper()
				if err := os.WriteFile(journalPath, []byte(`{"version":1,"unexpected":true}`), 0o600); err != nil {
					t.Fatalf("write malformed journal: %v", err)
				}
			},
		},
		{
			name: "oversized",
			setup: func(t *testing.T, directory, journalPath string) {
				t.Helper()
				if err := os.WriteFile(journalPath, make([]byte, cleanupJournalMaxBytes+1), 0o600); err != nil {
					t.Fatalf("write oversized journal: %v", err)
				}
			},
		},
		{
			name: "symlink",
			setup: func(t *testing.T, directory, journalPath string) {
				t.Helper()
				external := filepath.Join(t.TempDir(), "external-journal")
				if err := os.WriteFile(external, []byte("external"), 0o600); err != nil {
					t.Fatalf("write symlink target: %v", err)
				}
				if err := os.Symlink(external, journalPath); err != nil {
					t.Fatalf("create journal symlink: %v", err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			stagePath := filepath.Join(directory, stageNamePrefix+"preserve")
			stageBytes := []byte("foreign plaintext-like sentinel")
			if err := os.WriteFile(stagePath, stageBytes, 0o600); err != nil {
				t.Fatalf("write stage sentinel: %v", err)
			}
			journalPath := filepath.Join(directory, cleanupJournalName)
			test.setup(t, directory, journalPath)

			state, err := CleanupJournaledStage(directory)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("cleanup = (%v, %v); want incomplete", state, err)
			}
			requireFileBytes(t, stagePath, stageBytes)
			if _, err := os.Lstat(journalPath); err != nil {
				t.Fatalf("journal was not preserved: %v", err)
			}
		})
	}
}

func TestCleanupJournaledStagePreservesMovedStageAndForeignReplacement(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	if _, err := stage.File().Write([]byte("owned plaintext")); err != nil {
		t.Fatalf("write stage: %v", err)
	}
	stagePath := stage.stagePath
	escapedPath := filepath.Join(directory, "escaped-owned-stage")
	closeStageHandlesWithoutCleanup(t, stage)
	if err := os.Rename(stagePath, escapedPath); err != nil {
		t.Fatalf("move recorded stage: %v", err)
	}
	foreign := []byte("foreign replacement")
	if err := os.WriteFile(stagePath, foreign, 0o600); err != nil {
		t.Fatalf("write foreign replacement: %v", err)
	}

	state, err := CleanupJournaledStage(directory)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("cleanup = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, stagePath, foreign)
	requireFileBytes(t, escapedPath, []byte("owned plaintext"))
	if _, err := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName)); err != nil {
		t.Fatalf("journal was not preserved: %v", err)
	}
}

func TestCleanupJournaledStageRemovesSingleRenamedIdentityAfterPublishCrash(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	if _, err := stage.File().Write([]byte("plaintext payload")); err != nil {
		t.Fatalf("write stage: %v", err)
	}
	stagePath := stage.stagePath
	renamedPath := filepath.Join(directory, stage.targetName)
	closeStageHandlesWithoutCleanup(t, stage)
	if err := os.Rename(stagePath, renamedPath); err != nil {
		t.Fatalf("simulate atomic publication: %v", err)
	}

	state, err := CleanupJournaledStage(directory)
	if err != nil || state != CleanupJournalCleaned {
		t.Fatalf("cleanup = (%v, %v); want cleaned", state, err)
	}
	requireAbsent(t, renamedPath)
	requireAbsent(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName))
}

func TestCleanupJournaledStageRejectsParentIdentityMismatch(t *testing.T) {
	base := t.TempDir()
	directory := filepath.Join(base, "selected")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatalf("create selected parent: %v", err)
	}
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	if _, err := stage.File().Write([]byte("owned original stage")); err != nil {
		t.Fatalf("write stage: %v", err)
	}
	originalStageName := stage.stageName
	closeStageHandlesWithoutCleanup(t, stage)
	moved := filepath.Join(base, "moved-original")
	if err := os.Rename(directory, moved); err != nil {
		t.Fatalf("move original parent: %v", err)
	}
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatalf("create replacement parent: %v", err)
	}
	journalBytes, err := os.ReadFile(filepath.Join(moved, stage.sourceName, cleanupJournalName))
	if err != nil {
		t.Fatalf("read original journal: %v", err)
	}
	if err := os.WriteFile(filepath.Join(directory, cleanupJournalName), journalBytes, 0o600); err != nil {
		t.Fatalf("copy journal into replacement parent: %v", err)
	}
	foreign := []byte("replacement-parent foreign stage")
	foreignPath := filepath.Join(directory, originalStageName)
	if err := os.WriteFile(foreignPath, foreign, 0o600); err != nil {
		t.Fatalf("write replacement stage: %v", err)
	}

	state, err := CleanupJournaledStage(directory)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("cleanup = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, foreignPath, foreign)
	requireFileBytes(t, filepath.Join(moved, stage.sourceName, originalStageName), []byte("owned original stage"))
}

func TestCleanupJournaledStageReportsRemovalAndDirectorySyncFailures(t *testing.T) {
	tests := []struct {
		name        string
		configure   func(*Stage, *journalCleanupOperations)
		wantStage   bool
		wantJournal bool
	}{
		{
			name: "stage remove",
			configure: func(stage *Stage, operations *journalCleanupOperations) {
				operations.remove = func(root *os.Root, name string) error {
					if name == stage.stageName {
						return errors.New("TEST ONLY stage remove failure")
					}
					return root.Remove(name)
				}
			},
			wantStage: true, wantJournal: true,
		},
		{
			name: "journal remove",
			configure: func(stage *Stage, operations *journalCleanupOperations) {
				operations.remove = func(root *os.Root, name string) error {
					if name == cleanupJournalName {
						return errors.New("TEST ONLY journal remove failure")
					}
					return root.Remove(name)
				}
			},
			wantJournal: true,
		},
		{
			name: "stage removal sync preserves journal",
			configure: func(stage *Stage, operations *journalCleanupOperations) {
				nativeSync := operations.syncDirectory
				operations.syncDirectory = func(parent *os.File) error {
					info, err := parent.Stat()
					_, stageErr := os.Lstat(stage.stagePath)
					if err == nil && os.SameFile(info, stage.sourceInfo) && errors.Is(stageErr, os.ErrNotExist) {
						return errors.New("TEST ONLY stage removal sync failure")
					}
					return nativeSync(parent)
				}
			},
			wantJournal: true,
		},
		{
			name: "journal removal sync remains incomplete",
			configure: func(stage *Stage, operations *journalCleanupOperations) {
				nativeSync := operations.syncDirectory
				operations.syncDirectory = func(parent *os.File) error {
					info, err := parent.Stat()
					_, journalErr := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName))
					if err == nil && os.SameFile(info, stage.sourceInfo) && errors.Is(journalErr, os.ErrNotExist) {
						return errors.New("TEST ONLY journal removal sync failure")
					}
					return nativeSync(parent)
				}
			},
		},
		{
			name: "private custody lost after stage sync preserves journal",
			configure: func(stage *Stage, operations *journalCleanupOperations) {
				nativeSync := operations.syncDirectory
				operations.syncDirectory = func(parent *os.File) error {
					if err := nativeSync(parent); err != nil {
						return err
					}
					info, err := parent.Stat()
					_, stageErr := os.Lstat(stage.stagePath)
					if err == nil && os.SameFile(info, stage.sourceInfo) && errors.Is(stageErr, os.ErrNotExist) {
						return parent.Chmod(0o750)
					}
					return err
				}
			},
			wantJournal: true,
		},
		{
			name: "private custody lost after journal sync preserves directory",
			configure: func(stage *Stage, operations *journalCleanupOperations) {
				nativeSync := operations.syncDirectory
				operations.syncDirectory = func(parent *os.File) error {
					if err := nativeSync(parent); err != nil {
						return err
					}
					info, err := parent.Stat()
					_, journalErr := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName))
					if err == nil && os.SameFile(info, stage.sourceInfo) && errors.Is(journalErr, os.ErrNotExist) {
						return parent.Chmod(0o750)
					}
					return err
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			stage := createTestStage(t, directory)
			if err := stage.PersistCleanupJournal(); err != nil {
				t.Fatalf("persist cleanup journal: %v", err)
			}
			stagePath := stage.stagePath
			closeStageHandlesWithoutCleanup(t, stage)
			operations := nativeJournalCleanupOperations()
			test.configure(stage, &operations)

			state, err := cleanupJournaledStageWithOperations(directory, operations)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("cleanup = (%v, %v); want incomplete", state, err)
			}
			requireExistence(t, stagePath, test.wantStage)
			requireExistence(t, filepath.Dir(stagePath), true)
			requireExistence(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName), test.wantJournal)
		})
	}
}

func newLegacyRecoveryJournal(t *testing.T, parent string) (string, []byte) {
	t.Helper()
	stageName := stageNamePrefix + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	stagePath := filepath.Join(parent, stageName)
	if err := os.WriteFile(stagePath, []byte("owned stage data"), 0o600); err != nil {
		t.Fatal(err)
	}
	parentInfo, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	parentIdentity, err := makeJournalParentIdentity(parentInfo)
	if err != nil {
		t.Fatal(err)
	}
	stageInfo, err := os.Stat(stagePath)
	if err != nil {
		t.Fatal(err)
	}
	stageIdentity, err := makeJournalFileIdentity(stageInfo)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := json.Marshal(cleanupJournal{Version: 1, Stage: stageName, Parent: parentIdentity, File: stageIdentity})
	if err != nil {
		t.Fatal(err)
	}
	journal = append(journal, '\n')
	journalPath := filepath.Join(parent, cleanupJournalName)
	if err := os.WriteFile(journalPath, journal, 0o600); err != nil {
		t.Fatal(err)
	}
	return stagePath, journal
}

func TestLegacyJournalRecoveryPreservesUnrecordedNameWithMatchingIdentity(t *testing.T) {
	parent := t.TempDir()
	stagePath, journal := newLegacyRecoveryJournal(t, parent)
	contents, err := os.ReadFile(stagePath)
	if err != nil {
		t.Fatal(err)
	}
	// A rename gives the sibling the exact stored identity without relying on
	// the filesystem allocator. V1 cannot distinguish this from inode reuse.
	sibling := filepath.Join(parent, "preserve")
	if err := os.Rename(stagePath, sibling); err != nil {
		t.Fatal(err)
	}
	operations := nativeJournalCleanupOperations()
	remove := operations.remove
	operations.remove = func(root *os.Root, name string) error {
		if name == filepath.Base(sibling) {
			t.Error("attempted to remove a name absent from the legacy journal")
			return os.ErrPermission
		}
		return remove(root, name)
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("recovery = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, sibling, contents)
	requireFileBytes(t, filepath.Join(parent, cleanupJournalName), journal)
}

func TestLegacyJournalRecoveryPreservesJournalAfterLosingParentAuthority(t *testing.T) {
	parent := t.TempDir()
	stagePath, journal := newLegacyRecoveryJournal(t, parent)
	journalPath := filepath.Join(parent, cleanupJournalName)
	parentInfo, err := os.Stat(parent)
	if err != nil {
		t.Fatal(err)
	}
	operations := nativeJournalCleanupOperations()
	nativeSync := operations.syncDirectory
	operations.syncDirectory = func(directory *os.File) error {
		if err := nativeSync(directory); err != nil {
			return err
		}
		info, err := directory.Stat()
		_, stageErr := os.Lstat(stagePath)
		if err == nil && os.SameFile(info, parentInfo) && errors.Is(stageErr, os.ErrNotExist) {
			return directory.Chmod(0o770)
		}
		return err
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("cleanup = (%v, %v); want incomplete", state, err)
	}
	requireAbsent(t, stagePath)
	requireFileBytes(t, journalPath, journal)
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("recovery without retirement proof = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, journalPath, journal)
}

func TestLegacyJournalRecoveryResumesProvenRetirement(t *testing.T) {
	// This on-disk recovery name also exercises the restart reader independently.
	const receipt = ".picocrypt-pcv3-retired-stage.journal"
	parent := t.TempDir()
	stagePath, _ := newLegacyRecoveryJournal(t, parent)
	receiptPath := filepath.Join(parent, receipt)

	operations := nativeJournalCleanupOperations()
	operations.remove = func(root *os.Root, name string) error {
		if name == receipt {
			return errors.New("retirement interrupted after the checkpoint")
		}
		return root.Remove(name)
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("interrupted recovery = (%v, %v); want incomplete", state, err)
	}
	requireAbsent(t, stagePath)
	requireAbsent(t, filepath.Join(parent, cleanupJournalName))
	requireExistence(t, receiptPath, true)

	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalCleaned || err != nil {
		t.Fatalf("recovery with retirement proof = (%v, %v); want cleaned", state, err)
	}
	requireAbsent(t, receiptPath)
}

func TestLegacyJournalRecoveryDistinguishesVerifiedReceiptIdentity(t *testing.T) {
	for _, test := range []struct {
		name      string
		wantClean bool
	}{
		{name: "receipt reused the retired inode", wantClean: true},
		{name: "another name matches the recorded stage", wantClean: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			parent := t.TempDir()
			stagePath, oldJournal := newLegacyRecoveryJournal(t, parent)
			record, err := decodeCleanupJournal(oldJournal)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(stagePath); err != nil {
				t.Fatal(err)
			}

			otherPath := filepath.Join(parent, "preserve")
			otherData := []byte("unrelated file")
			if err := os.WriteFile(otherPath, otherData, 0o600); err != nil {
				t.Fatal(err)
			}
			receiptPath := filepath.Join(parent, legacyRetirementReceiptName)
			if err := os.WriteFile(receiptPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			candidate := otherPath
			if test.wantClean {
				// Model inode reuse without depending on the test filesystem's allocator.
				candidate = receiptPath
			}
			info, err := os.Stat(candidate)
			if err != nil {
				t.Fatal(err)
			}
			record.File, err = makeJournalFileIdentity(info)
			if err != nil {
				t.Fatal(err)
			}

			journalPath := filepath.Join(parent, cleanupJournalName)
			journalData, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			journalData = append(journalData, '\n')
			if err := os.WriteFile(journalPath, journalData, 0o600); err != nil {
				t.Fatal(err)
			}
			journalInfo, err := os.Stat(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			journalIdentity, err := makeJournalFileIdentity(journalInfo)
			if err != nil {
				t.Fatal(err)
			}
			receiptData, err := json.Marshal(cleanupRetirementReceipt{Journal: record, JournalFile: journalIdentity})
			if err != nil {
				t.Fatal(err)
			}
			receiptData = append(receiptData, '\n')
			if err := os.WriteFile(receiptPath, receiptData, 0o600); err != nil {
				t.Fatal(err)
			}

			state, err := CleanupJournaledStage(parent)
			if test.wantClean {
				if state != CleanupJournalCleaned || err != nil {
					t.Fatalf("recovery = (%v, %v); want cleaned", state, err)
				}
				requireAbsent(t, journalPath)
				requireAbsent(t, receiptPath)
			} else {
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("recovery = (%v, %v); want incomplete", state, err)
				}
				requireFileBytes(t, journalPath, journalData)
				requireFileBytes(t, receiptPath, receiptData)
			}
			requireFileBytes(t, otherPath, otherData)
		})
	}
}

func TestPrivateJournalRecoveryResumesProvenWorkspaceRetirement(t *testing.T) {
	for _, test := range []struct {
		name     string
		removed  bool
		replaced bool
	}{
		{name: "empty workspace survives the first pass"},
		{name: "workspace removal survives the first pass", removed: true},
		{name: "unrelated replacement is preserved", replaced: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			stage := createTestStage(t, directory)
			if err := stage.PersistCleanupJournal(); err != nil {
				t.Fatal(err)
			}
			if _, err := stage.File().Write([]byte("temporary fixture")); err != nil {
				t.Fatal(err)
			}
			closeStageHandlesWithoutCleanup(t, stage)
			workspace := filepath.Dir(stage.stagePath)
			receipt := privateRetirementName(stage.sourceName)
			failedName := stage.sourceName
			if test.removed {
				failedName = receipt
			}
			operations := nativeJournalCleanupOperations()
			operations.remove = func(root *os.Root, name string) error {
				if name == failedName {
					return errors.New("workspace retirement interrupted")
				}
				return root.Remove(name)
			}
			state, err := cleanupJournaledStageWithOperations(directory, operations)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("interrupted workspace cleanup = (%v, %v); want incomplete", state, err)
			}
			requireAbsent(t, stage.stagePath)
			requireAbsent(t, filepath.Join(workspace, cleanupJournalName))
			requireExistence(t, workspace, !test.removed)
			requireExistence(t, filepath.Join(directory, receipt), true)

			if test.replaced {
				owned := filepath.Join(directory, "retired-original")
				if err := os.Rename(workspace, owned); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(workspace, 0o700); err != nil {
					t.Fatal(err)
				}
				sentinel := filepath.Join(workspace, "unrelated")
				if err := os.WriteFile(sentinel, []byte("preserve this file"), 0o600); err != nil {
					t.Fatal(err)
				}
				state, err = CleanupJournaledStage(directory)
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("replacement workspace recovery = (%v, %v); want incomplete", state, err)
				}
				requireFileBytes(t, sentinel, []byte("preserve this file"))
				requireExistence(t, owned, true)
				requireExistence(t, filepath.Join(directory, receipt), true)
				return
			}
			state, err = CleanupJournaledStage(directory)
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("workspace cleanup with proof = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, workspace)
			requireNoStageEntries(t, directory)
		})
	}
}

func TestCleanupJournaledStageContinuesIndependentPrivateSiblings(t *testing.T) {
	directory := t.TempDir()
	stages := make(map[string]*Stage)
	for range 2 {
		stage := createTestStage(t, directory)
		if err := stage.PersistCleanupJournal(); err != nil {
			t.Fatal(err)
		}
		if _, err := stage.File().Write([]byte("recoverable temporary fixture")); err != nil {
			t.Fatal(err)
		}
		closeStageHandlesWithoutCleanup(t, stage)
		stages[stage.sourceName] = stage
	}

	// Fail the first private entry in directory iteration order.
	parent, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := readPinnedDirectory(parent)
	if closeErr := parent.Close(); err != nil || closeErr != nil || len(entries) != 2 {
		t.Fatalf("read fixture directories: %v, %v, count %d", err, closeErr, len(entries))
	}
	blocked := stages[entries[0].Name()]
	recoverable := stages[entries[1].Name()]
	operations := nativeJournalCleanupOperations()
	operations.remove = func(root *os.Root, name string) error {
		if name == blocked.stageName {
			return errors.New("one temporary fixture could not be retired")
		}
		return root.Remove(name)
	}
	state, err := cleanupJournaledStageWithOperations(directory, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("partial recovery = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, blocked.stagePath, []byte("recoverable temporary fixture"))
	requireAbsent(t, filepath.Dir(recoverable.stagePath))
}

func TestStageCleanupJournalReportsRemovalAndDirectorySyncFailures(t *testing.T) {
	tests := []struct {
		name        string
		configure   func(*Stage)
		wantStage   bool
		wantJournal bool
	}{
		{
			name: "stage remove",
			configure: func(stage *Stage) {
				nativeRemove := stage.operations.removeStage
				stage.operations.removeStage = func(root *os.Root, name string) error {
					if name == stage.stageName {
						return errors.New("TEST ONLY stage remove failure")
					}
					return nativeRemove(root, name)
				}
			},
			wantStage: true, wantJournal: true,
		},
		{
			name: "journal remove",
			configure: func(stage *Stage) {
				nativeRemove := stage.operations.removeStage
				stage.operations.removeStage = func(root *os.Root, name string) error {
					if name == cleanupJournalName {
						return errors.New("TEST ONLY journal remove failure")
					}
					return nativeRemove(root, name)
				}
			},
			wantJournal: true,
		},
		{
			name: "first directory sync preserves journal",
			configure: func(stage *Stage) {
				nativeSync := stage.operations.syncDirectory
				syncCalls := 0
				stage.operations.syncDirectory = func(parent *os.File) error {
					syncCalls++
					if syncCalls == 1 {
						return errors.New("TEST ONLY first directory sync failure")
					}
					return nativeSync(parent)
				}
			},
			wantJournal: true,
		},
		{
			name: "second directory sync remains incomplete",
			configure: func(stage *Stage) {
				nativeSync := stage.operations.syncDirectory
				syncCalls := 0
				stage.operations.syncDirectory = func(parent *os.File) error {
					syncCalls++
					if syncCalls == 2 {
						return errors.New("TEST ONLY second directory sync failure")
					}
					return nativeSync(parent)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			stage := createTestStage(t, directory)
			if err := stage.PersistCleanupJournal(); err != nil {
				t.Fatalf("persist cleanup journal: %v", err)
			}
			stagePath := stage.stagePath
			test.configure(stage)
			if err := stage.Cleanup(); !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("cleanup error = %v; want incomplete", err)
			}
			requireExistence(t, stagePath, test.wantStage)
			requireExistence(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName), test.wantJournal)
		})
	}
}

func TestStageCleanupJournalIsNotOwnedBeforeEveryDurabilityBoundary(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	privateDirectory := filepath.Dir(stage.stagePath)
	nativeSyncFile := stage.operations.syncStage
	nativeSyncDirectory := stage.operations.syncDirectory
	fileSyncs := 0
	stage.operations.syncStage = func(file *os.File) error {
		fileSyncs++
		if _, err := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fixed journal visible during file sync %d: %v", fileSyncs, err)
		}
		return nativeSyncFile(file)
	}
	directorySyncs := 0
	stage.operations.syncDirectory = func(parent *os.File) error {
		directorySyncs++
		if directorySyncs == 1 {
			if stage.journaled {
				t.Fatal("stage claimed journal ownership before directory sync")
			}
			if _, err := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName)); err != nil {
				t.Fatalf("journal not installed at directory sync boundary: %v", err)
			}
			return errors.New("TEST ONLY first directory sync failure")
		}
		return nativeSyncDirectory(parent)
	}

	err := stage.PersistCleanupJournal()
	if !errors.Is(err, errCleanupJournalPersist) || errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("persist error = %v; want cleanly rolled-back persistence failure", err)
	}
	if stage.journaled {
		t.Fatal("failed persistence retained journal ownership")
	}
	if fileSyncs != 2 || directorySyncs != 3 {
		t.Fatalf("durability calls = file %d directory %d; want 2/3", fileSyncs, directorySyncs)
	}
	requireAbsent(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName))
	requireNoJournalTemps(t, privateDirectory)
	if cleanupErr := stage.Cleanup(); cleanupErr != nil {
		t.Fatalf("cleanup stage after rolled-back journal: %v", cleanupErr)
	}
}

func TestStageCleanupJournalPublishRetiresJournalBeforeDurableSuccess(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	payload := []byte("published payload")
	if _, err := stage.File().Write(payload); err != nil {
		t.Fatalf("write stage: %v", err)
	}

	result := stage.Publish(context.Background())
	requireResult(t, result, StatePublishedDurable, pcv3result.OutcomeSuccess, pcv3result.StageNone, CodePublishedDurable)
	requireAbsent(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName))
	requireFileBytes(t, filepath.Join(directory, "target.pcv"), payload)
	if err := stage.Cleanup(); err != nil {
		t.Fatalf("cleanup handles after durable publication: %v", err)
	}
	requireFileBytes(t, filepath.Join(directory, "target.pcv"), payload)
}

func TestStageCleanupJournalCommittedRollbackUsesTwoDurabilityBarriers(t *testing.T) {
	tests := []struct {
		name        string
		failSync    int
		wantJournal bool
	}{
		{name: "first barrier preserves journal", failSync: 3, wantJournal: true},
		{name: "second barrier remains incomplete", failSync: 4},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			directory := t.TempDir()
			stage := createTestStage(t, directory)
			if err := stage.PersistCleanupJournal(); err != nil {
				t.Fatalf("persist cleanup journal: %v", err)
			}
			if _, err := stage.File().Write([]byte("must not escape without capability")); err != nil {
				t.Fatalf("write stage: %v", err)
			}
			nativeRemove := stage.operations.removeStage
			journalRemoveCalls := 0
			stage.operations.removeStage = func(root *os.Root, name string) error {
				if name == cleanupJournalName {
					journalRemoveCalls++
					if journalRemoveCalls == 1 {
						return errors.New("TEST ONLY initial journal retirement failure")
					}
				}
				return nativeRemove(root, name)
			}
			nativeSync := stage.operations.syncDirectory
			syncCalls := 0
			stage.operations.syncDirectory = func(parent *os.File) error {
				syncCalls++
				if syncCalls == test.failSync {
					return errors.New("TEST ONLY committed rollback barrier failure")
				}
				return nativeSync(parent)
			}

			result, retained := stage.PublishRetained(context.Background())
			if retained != nil {
				t.Fatal("failed committed rollback returned a retained capability")
			}
			requireResult(
				t,
				result,
				StatePublicationIndeterminate,
				pcv3result.OutcomePublicationIndeterminate,
				pcv3result.StageOutputPublication,
				CodePublicationIndeterminate,
			)
			requireAbsent(t, filepath.Join(directory, "target.pcv"))
			requireExistence(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName), test.wantJournal)
		})
	}
}

func TestStageCleanupJournalRetirementSyncFailurePreservesTargetUntilStartupObservesJournal(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	journalPath := filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName)
	journalBytes, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatalf("read durable journal fixture: %v", err)
	}
	payload := []byte("exact published target")
	if _, err := stage.File().Write(payload); err != nil {
		t.Fatalf("write stage: %v", err)
	}
	foreignPath := filepath.Join(directory, "foreign-sentinel")
	foreign := []byte("must never be cleanup authority")
	if err := os.WriteFile(foreignPath, foreign, 0o600); err != nil {
		t.Fatalf("write foreign sentinel: %v", err)
	}
	nativeSync := stage.operations.syncDirectory
	syncCalls := 0
	stage.operations.syncDirectory = func(parent *os.File) error {
		syncCalls++
		if syncCalls == 3 {
			return errors.New("TEST ONLY journal retirement sync failure")
		}
		return nativeSync(parent)
	}

	result, retained := stage.PublishRetained(context.Background())
	if retained != nil {
		t.Fatal("unproven journal retirement returned a retained capability")
	}
	requireResult(
		t,
		result,
		StatePublicationIndeterminate,
		pcv3result.OutcomePublicationIndeterminate,
		pcv3result.StageOutputPublication,
		CodePublicationIndeterminate,
	)
	targetPath := filepath.Join(directory, "target.pcv")
	requireFileBytes(t, targetPath, payload)
	requireFileBytes(t, foreignPath, foreign)
	requireAbsent(t, journalPath)
	if cleanupErr := stage.Cleanup(); !errors.Is(cleanupErr, ErrCleanupIncomplete) {
		t.Fatalf("same-process cleanup = %v; want incomplete without target deletion", cleanupErr)
	}
	requireFileBytes(t, targetPath, payload)
	requireFileBytes(t, foreignPath, foreign)

	state, err := CleanupJournaledStage(directory)
	if !errors.Is(err, ErrCleanupIncomplete) || state != CleanupJournalIncomplete {
		t.Fatalf("startup with currently absent journal = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, targetPath, payload)
	if err := os.WriteFile(journalPath, journalBytes, 0o600); err != nil {
		t.Fatalf("simulate journal reappearance after failed durability barrier: %v", err)
	}
	state, err = CleanupJournaledStage(directory)
	if err != nil || state != CleanupJournalCleaned {
		t.Fatalf("startup with reappeared journal = (%v, %v); want cleaned", state, err)
	}
	requireAbsent(t, targetPath)
	requireAbsent(t, journalPath)
	requireFileBytes(t, foreignPath, foreign)
}

func TestStageCleanupJournalIndeterminatePublishRetainsExactCleanupAuthority(t *testing.T) {
	directory := t.TempDir()
	stage := createTestStage(t, directory)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatalf("persist cleanup journal: %v", err)
	}
	if _, err := stage.File().Write([]byte("plaintext requiring exact cleanup")); err != nil {
		t.Fatalf("write stage: %v", err)
	}
	nativeRemove := stage.operations.removeStage
	stage.operations.removeStage = func(root *os.Root, name string) error {
		if name == cleanupJournalName {
			return errors.New("TEST ONLY persistent journal remove failure")
		}
		return nativeRemove(root, name)
	}

	result, retained := stage.PublishRetained(context.Background())
	if retained != nil {
		t.Fatal("indeterminate journal retirement returned a retained capability")
	}
	requireResult(
		t,
		result,
		StatePublicationIndeterminate,
		pcv3result.OutcomePublicationIndeterminate,
		pcv3result.StageOutputPublication,
		CodePublicationIndeterminate,
	)
	requireAbsent(t, filepath.Join(directory, "target.pcv"))
	if _, err := os.Lstat(filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName)); err != nil {
		t.Fatalf("failed retirement did not preserve exact journal: %v", err)
	}

	stage.operations.removeStage = nativeRemove
	if err := stage.Cleanup(); err != nil {
		t.Fatalf("exact cleanup after transient retirement failure: %v", err)
	}
	requireAbsent(t, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName))
}

func createTestStage(t *testing.T, directory string) *Stage {
	t.Helper()
	stage, err := Create(filepath.Join(directory, "target.pcv"), nil, PolicyNoReplace)
	if err != nil {
		t.Fatalf("create stage: %v", err)
	}
	return stage
}

func requireAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s = %v; want absent", filepath.Base(path), err)
	}
}

func requireExistence(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if want && err != nil {
		t.Fatalf("%s = %v; want present", filepath.Base(path), err)
	}
	if !want && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s = %v; want absent", filepath.Base(path), err)
	}
}

func requireNoJournalTemps(t *testing.T, directory string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatalf("read parent: %v", err)
	}
	for _, entry := range entries {
		if len(entry.Name()) >= len(cleanupJournalTempPrefix) && entry.Name()[:len(cleanupJournalTempPrefix)] == cleanupJournalTempPrefix {
			t.Fatalf("temporary journal residue remains: %s", entry.Name())
		}
	}
}

func closeStageHandlesWithoutCleanup(t *testing.T, stage *Stage) {
	if stage.lease != nil {
		_ = stage.lease.Close()
		stage.lease = nil
	}
	if stage.sourceParent != nil {
		_ = stage.sourceParent.Close()
		stage.sourceParent = nil
	}
	if stage.sourceRoot != nil {
		_ = stage.sourceRoot.Close()
		stage.sourceRoot = nil
	}
	t.Helper()
	if stage.file != nil {
		if err := stage.file.Close(); err != nil {
			t.Fatalf("close simulated prior-process stage: %v", err)
		}
		stage.file = nil
	}
	if stage.identityPin != nil {
		if err := stage.identityPin.Close(); err != nil {
			t.Fatalf("close simulated prior-process identity pin: %v", err)
		}
		stage.identityPin = nil
	}
	if stage.parent != nil {
		if err := stage.parent.Close(); err != nil {
			t.Fatalf("close simulated prior-process parent: %v", err)
		}
		stage.parent = nil
	}
	if stage.root != nil {
		if err := stage.root.Close(); err != nil {
			t.Fatalf("close simulated prior-process root: %v", err)
		}
		stage.root = nil
	}
}

func TestJournalVersionTwoIsPrivateAndLegacyRecoveryRequiresTrustedParent(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{false: "private v2", true: "legacy v1"}[legacy], func(t *testing.T) {
			parent := t.TempDir()
			stage := createTestStage(t, parent)
			if err := stage.PersistCleanupJournal(); err != nil {
				t.Fatal(err)
			}
			if _, err := stage.File().Write([]byte("recover exact stage")); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(filepath.Join(parent, cleanupJournalName)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("authoritative journal exposed in parent: %v", err)
			}
			if legacy {
				// Frozen schema migration: v1 means the stage and journal are direct
				// children of the trusted parent, never a reinterpretation of v2 fields.
				info, err := stage.parent.Stat()
				if err != nil {
					t.Fatal(err)
				}
				identity, err := makeJournalParentIdentity(info)
				if err != nil {
					t.Fatal(err)
				}
				record := cleanupJournal{Version: 1, Stage: stage.stageName, Parent: identity, File: stage.journalStageIdentity}
				encoded, err := json.Marshal(record)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(parent, cleanupJournalName), append(encoded, '\n'), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(stage.stagePath, filepath.Join(parent, stage.stageName)); err != nil {
					t.Fatal(err)
				}
				private := filepath.Dir(stage.stagePath)
				if err := os.Remove(filepath.Join(private, cleanupJournalName)); err != nil {
					t.Fatal(err)
				}
				closeStageHandlesWithoutCleanup(t, stage)
				if err := os.Remove(private); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(parent, 0o777); err != nil {
					t.Fatal(err)
				}
				state, err := CleanupJournaledStage(parent)
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("legacy public journal gained deletion authority: %v %v", state, err)
				}
				requireFileBytes(t, filepath.Join(parent, stage.stageName), []byte("recover exact stage"))
				if err := os.Chmod(parent, info.Mode().Perm()); err != nil {
					t.Fatal(err)
				}
			} else {
				closeStageHandlesWithoutCleanup(t, stage)
			}
			state, err := CleanupJournaledStage(parent)
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("recovery: %v %v", state, err)
			}
			requireNoStageEntries(t, parent)
		})
	}
}
