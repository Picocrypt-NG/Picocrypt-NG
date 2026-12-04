//go:build linux || android

package pcv3publication

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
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

func TestRetirementRecoveryRetriesFailedReceiptInstallation(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		version := "private v2"
		if legacy {
			version = "legacy v1"
		}
		t.Run(version, func(t *testing.T) {
			parent := t.TempDir()
			untouched := filepath.Join(parent, "preserve")
			contents := []byte("unrelated file")
			if err := os.WriteFile(untouched, contents, 0o600); err != nil {
				t.Fatal(err)
			}
			stagePath, journalPath, _ := retirementPreparationFixture(t, parent, legacy)
			journal, err := os.ReadFile(journalPath)
			if err != nil {
				t.Fatal(err)
			}
			receiptName := legacyRetirementReceiptName
			if !legacy {
				receiptName = privateRetirementName(filepath.Base(filepath.Dir(stagePath)))
			}
			receiptPath := filepath.Join(parent, receiptName)

			nativeRename := unixRenameat2NoReplace
			t.Cleanup(func() { unixRenameat2NoReplace = nativeRename })
			attempts := 0
			unixRenameat2NoReplace = func(sourceFD int, oldName string, targetFD int, newName string) error {
				if newName != receiptName {
					return nativeRename(sourceFD, oldName, targetFD, newName)
				}
				attempts++
				if attempts <= 2 {
					return unix.EIO
				}
				return unix.ENOSYS
			}

			for want := 1; want <= 2; want++ {
				state, err := CleanupJournaledStage(parent)
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) || attempts != want {
					t.Fatalf("interrupted install = (%v, %v), attempts %d; want incomplete after attempt %d", state, err, attempts, want)
				}
				requireAbsent(t, stagePath)
				requireAbsent(t, receiptPath)
				requireFileBytes(t, journalPath, journal)
				requireFileBytes(t, untouched, contents)
			}
			state, err := CleanupJournaledStage(parent)
			if state != CleanupJournalCleaned || err != nil || attempts != 3 {
				t.Fatalf("recovery after install resumes = (%v, %v), attempts %d; want cleaned after attempt 3", state, err, attempts)
			}
			entries, err := os.ReadDir(parent)
			if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(untouched) {
				t.Fatalf("retirement left entries %v, error %v", entries, err)
			}
			requireFileBytes(t, untouched, contents)
		})
	}
}

func TestRetirementRecoveryResyncsSealedProof(t *testing.T) {
	parent := t.TempDir()
	stagePath, journalPath, _ := retirementPreparationFixture(t, parent, true)
	operations := nativeJournalCleanupOperations()
	nativeSync := operations.syncDirectory
	interrupted := false
	resynced := false
	operations.syncDirectory = func(directory *os.File) error {
		var ready unix.Stat_t
		err := unix.Fstatat(int(directory.Fd()), readyRetirementFileName, &ready, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, os.ErrNotExist) {
			return nativeSync(directory)
		}
		if err != nil {
			return err
		}
		if !interrupted {
			interrupted = true
			return errors.New("sealed receipt directory sync interrupted")
		}
		if err := nativeSync(directory); err != nil {
			return err
		}
		resynced = true
		return nil
	}
	nativeInstall := operations.installRetirement
	installed := false
	operations.installRetirement = func(source, destination *os.File, oldName, newName string) error {
		if !resynced {
			t.Fatal("attempted receipt installation before its preparation directory was synced on retry")
		}
		installed = true
		return nativeInstall(source, destination, oldName, newName)
	}

	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if !interrupted || state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("interrupted seal = (%v, %v); want failed seal barrier", state, err)
	}
	requireAbsent(t, stagePath)
	requireAbsent(t, filepath.Join(parent, legacyRetirementReceiptName))
	requireExistence(t, journalPath, true)

	state, err = cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalCleaned || err != nil || !installed {
		t.Fatalf("recovery after seal barrier returns = (%v, %v), installed %v; want installed and cleaned", state, err, installed)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("retirement left entries %v, error %v", entries, err)
	}
}

func TestRetirementRecoveryPreservesConflictingTerminalFile(t *testing.T) {
	parent := t.TempDir()
	collision := filepath.Join(parent, "preserve")
	contents := []byte("unrelated file")
	if err := os.WriteFile(collision, contents, 0o600); err != nil {
		t.Fatal(err)
	}
	stagePath, journalPath, _ := retirementPreparationFixture(t, parent, true)
	receiptPath := filepath.Join(parent, legacyRetirementReceiptName)
	operations := nativeJournalCleanupOperations()
	operations.installRetirement = func(_, _ *os.File, _, name string) error {
		if name != legacyRetirementReceiptName {
			return errors.New("unexpected terminal name")
		}
		if err := os.Rename(collision, receiptPath); err != nil {
			return err
		}
		return os.ErrExist
	}

	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("receipt collision = (%v, %v); want incomplete", state, err)
	}
	requireAbsent(t, stagePath)
	requireExistence(t, journalPath, true)
	requireFileBytes(t, receiptPath, contents)

	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("retry with conflicting receipt = (%v, %v); want incomplete", state, err)
	}
	requireExistence(t, journalPath, true)
	requireFileBytes(t, receiptPath, contents)
	if err := os.Remove(receiptPath); err != nil {
		t.Fatal(err)
	}
	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalCleaned || err != nil {
		t.Fatalf("retry after conflict clears = (%v, %v); want cleaned", state, err)
	}
}

func TestRetirementRecoveryPreservesUnsealedProofAfterStageDisappears(t *testing.T) {
	parent := t.TempDir()
	receiptName, prepName, journalPath := retirementAliasFixture(t, parent, true)
	if err := os.Remove(filepath.Join(parent, receiptName)); err != nil {
		t.Fatal(err)
	}
	prepared := filepath.Join(parent, prepName, preparedRetirementFileName)
	proof, err := os.ReadFile(prepared)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}

	state, err := CleanupJournaledStage(parent)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("recovery without a sealed proof = (%v, %v); want incomplete", state, err)
	}
	requireAbsent(t, filepath.Join(parent, receiptName))
	requireFileBytes(t, prepared, proof)
	requireFileBytes(t, journalPath, journal)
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
