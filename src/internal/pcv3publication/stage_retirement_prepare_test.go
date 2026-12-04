//go:build linux || android

package pcv3publication

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRetirementPreparationFailurePreservesRetryableStage(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		version := "private v2"
		if legacy {
			version = "legacy v1"
		}
		t.Run(version, func(t *testing.T) {
			for _, fault := range []string{"write", "sync"} {
				t.Run(fault, func(t *testing.T) {
					parent := t.TempDir()
					stagePath, journalPath, initialEntries := retirementPreparationFixture(t, parent, legacy)
					stageBytes, err := os.ReadFile(stagePath)
					if err != nil {
						t.Fatal(err)
					}
					journalBytes, err := os.ReadFile(journalPath)
					if err != nil {
						t.Fatal(err)
					}
					operations := nativeJournalCleanupOperations()
					operations.writeReceipt = func(file *os.File, data []byte) error {
						if fault == "sync" {
							if err := writeFull(file, data); err != nil {
								return err
							}
						}
						return errors.New("retirement preparation " + fault + " refused")
					}
					state, err := cleanupJournaledStageWithOperations(parent, operations)
					if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
						t.Fatalf("interrupted preparation = (%v, %v); want incomplete", state, err)
					}
					requireFileBytes(t, stagePath, stageBytes)
					requireFileBytes(t, journalPath, journalBytes)
					entries, err := os.ReadDir(parent)
					if err != nil || len(entries) != initialEntries {
						t.Fatalf("preparation left an extra entry: count %d, error %v", len(entries), err)
					}

					state, err = CleanupJournaledStage(parent)
					if state != CleanupJournalCleaned || err != nil {
						t.Fatalf("recovery after preparation failure = (%v, %v); want cleaned", state, err)
					}
					requireNoStageEntries(t, parent)
				})
			}
		})
	}
}

func TestRetirementPreparationRechecksCustodyBeforeRemoval(t *testing.T) {
	parent := t.TempDir()
	stagePath, journalPath, initialEntries := retirementPreparationFixture(t, parent, false)
	operations := nativeJournalCleanupOperations()
	nativeWrite := operations.writeReceipt
	operations.writeReceipt = func(file *os.File, data []byte) error {
		if err := nativeWrite(file, data); err != nil {
			return err
		}
		return os.Chmod(filepath.Dir(stagePath), 0o750)
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("recovery with lost stage custody = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, stagePath, []byte("recoverable temporary fixture"))
	requireExistence(t, journalPath, true)
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != initialEntries {
		t.Fatalf("preparation left an extra entry: count %d, error %v", len(entries), err)
	}
	if err := os.Chmod(filepath.Dir(stagePath), 0o700); err != nil {
		t.Fatal(err)
	}
	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalCleaned || err != nil {
		t.Fatalf("recovery after custody restoration = (%v, %v); want cleaned", state, err)
	}
	requireNoStageEntries(t, parent)
}

func TestRetirementRecoveryPreservesUnpromotedMetadata(t *testing.T) {
	parent := t.TempDir()
	stagePath, journalPath, _ := retirementPreparationFixture(t, parent, true)
	prepared := filepath.Join(parent, ".picocrypt-retirement-preparation-ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	if err := os.Mkdir(prepared, 0o700); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(prepared, preparedRetirementFileName)
	data := []byte("unpromoted metadata fixture")
	if err := os.WriteFile(metadata, data, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := CleanupJournaledStage(parent)
	if state != CleanupJournalCleaned || err != nil {
		t.Fatalf("recovery with unrelated preparation = (%v, %v); want cleaned", state, err)
	}
	requireAbsent(t, stagePath)
	requireAbsent(t, journalPath)
	requireFileBytes(t, metadata, data)
}

func retirementPreparationFixture(t *testing.T, parent string, legacy bool) (stagePath, journalPath string, parentEntries int) {
	t.Helper()
	if legacy {
		stagePath, _ := newLegacyRecoveryJournal(t, parent)
		return stagePath, filepath.Join(parent, cleanupJournalName), 2
	}
	stage := createTestStage(t, parent)
	if err := stage.PersistCleanupJournal(); err != nil {
		t.Fatal(err)
	}
	if _, err := stage.File().Write([]byte("recoverable temporary fixture")); err != nil {
		t.Fatal(err)
	}
	closeStageHandlesWithoutCleanup(t, stage)
	return stage.stagePath, filepath.Join(filepath.Dir(stage.stagePath), cleanupJournalName), 1
}
