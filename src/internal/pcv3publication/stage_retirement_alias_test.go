//go:build linux || android

package pcv3publication

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

type retirementAliasReceiptFixture struct {
	Workspace   string              `json:"workspace,omitempty"`
	Journal     cleanupJournal      `json:"journal"`
	JournalFile journalFileIdentity `json:"journal_file"`
	Preparation *struct {
		Name      string                `json:"name"`
		Directory journalParentIdentity `json:"directory"`
	} `json:"preparation,omitempty"`
}

// retirementAliasFixture records the durable state after a completed stage
// removal and terminal link, before the prepared receipt name was unlinked.
func retirementAliasFixture(t *testing.T, parent string, legacy bool) (receiptName, prepName, journalPath string) {
	t.Helper()
	stagePath, journalPath, _ := retirementPreparationFixture(t, parent, legacy)
	journalData, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeCleanupJournal(journalData)
	if err != nil {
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

	prepName = preparedRetirementDirPrefix + "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	prepPath := filepath.Join(parent, prepName)
	if err := os.Mkdir(prepPath, 0o700); err != nil {
		t.Fatal(err)
	}
	prepInfo, err := os.Stat(prepPath)
	if err != nil {
		t.Fatal(err)
	}
	prepIdentity, err := makeJournalParentIdentity(prepInfo)
	if err != nil {
		t.Fatal(err)
	}
	receipt := retirementAliasReceiptFixture{Journal: record, JournalFile: journalIdentity}
	receipt.Preparation = &struct {
		Name      string                `json:"name"`
		Directory journalParentIdentity `json:"directory"`
	}{Name: prepName, Directory: prepIdentity}
	receiptName = legacyRetirementReceiptName
	if !legacy {
		receipt.Workspace = filepath.Base(filepath.Dir(stagePath))
		receiptName = privateRetirementName(receipt.Workspace)
	}
	preparedFile := filepath.Join(prepPath, preparedRetirementFileName)
	writeRetirementAliasFixture(t, preparedFile, receipt)
	if err := os.Remove(stagePath); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(preparedFile, filepath.Join(parent, receiptName)); err != nil {
		t.Fatal(err)
	}
	return receiptName, prepName, journalPath
}

func writeRetirementAliasFixture(t *testing.T, path string, receipt retirementAliasReceiptFixture) {
	t.Helper()
	data, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRetirementRecoveryCompletesBoundPreparationAlias(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "private v2"
		if legacy {
			name = "legacy v1"
		}
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			// Allocate the unrelated file before the stage is retired so the
			// two files cannot share an inode through filesystem reuse.
			unrelated := filepath.Join(parent, "preserve")
			contents := []byte("unrelated file")
			if err := os.WriteFile(unrelated, contents, 0o600); err != nil {
				t.Fatal(err)
			}
			receiptName, prepName, journalPath := retirementAliasFixture(t, parent, legacy)

			state, err := CleanupJournaledStage(parent)
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("recovery = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, filepath.Join(parent, receiptName))
			requireAbsent(t, filepath.Join(parent, prepName))
			requireAbsent(t, journalPath)
			requireFileBytes(t, unrelated, contents)
		})
	}
}

func TestRetirementRecoveryAfterLinkingReadyReceipt(t *testing.T) {
	for _, version := range []string{"legacy v1", "private v2"} {
		t.Run(version, func(t *testing.T) {
			parent := t.TempDir()
			unrelated := filepath.Join(parent, "preserve")
			contents := []byte("unrelated file")
			if err := os.WriteFile(unrelated, contents, 0o600); err != nil {
				t.Fatal(err)
			}
			stage, journal, _ := retirementPreparationFixture(t, parent, version == "legacy v1")
			var terminal string
			operations := nativeJournalCleanupOperations()
			operations.installRetirement = func(source, destination *os.File, oldName, newName string) error {
				if oldName != "ready-receipt" {
					t.Fatalf("installing %q; want sealed ready-receipt", oldName)
				}
				if err := unix.Linkat(int(source.Fd()), oldName, int(destination.Fd()), newName, 0); err != nil {
					t.Fatal(err)
				}
				terminal = filepath.Join(parent, newName)
				return errors.New("receipt installation interrupted after linking")
			}
			state, err := cleanupJournaledStageWithOperations(parent, operations)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("interrupted installation = (%v, %v); want incomplete", state, err)
			}
			var receipt unix.Stat_t
			if err := unix.Lstat(terminal, &receipt); err != nil || receipt.Nlink != 2 {
				t.Fatalf("terminal receipt has %d links, error %v; want two links", receipt.Nlink, err)
			}
			requireAbsent(t, stage)
			requireExistence(t, journal, true)

			state, err = CleanupJournaledStage(parent)
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("recovery after linking = (%v, %v); want cleaned", state, err)
			}
			entries, err := os.ReadDir(parent)
			if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(unrelated) {
				t.Fatalf("recovery left entries %v, error %v; want only the unrelated file", entries, err)
			}
			requireFileBytes(t, unrelated, contents)
		})
	}
}

func TestRetirementRecoveryPreservesUnprovenAliases(t *testing.T) {
	for _, scenario := range []string{"unbound", "extra link", "wrong alias", "replaced directory"} {
		t.Run(scenario, func(t *testing.T) {
			parent := t.TempDir()
			receiptName, prepName, journalPath := retirementAliasFixture(t, parent, true)
			receiptPath := filepath.Join(parent, receiptName)
			prepPath := filepath.Join(parent, prepName)
			alias := filepath.Join(prepPath, preparedRetirementFileName)
			other := filepath.Join(parent, "preserve")
			switch scenario {
			case "unbound":
				data, err := os.ReadFile(receiptPath)
				if err != nil {
					t.Fatal(err)
				}
				var receipt retirementAliasReceiptFixture
				if err := json.Unmarshal(data, &receipt); err != nil {
					t.Fatal(err)
				}
				receipt.Preparation = nil
				writeRetirementAliasFixture(t, receiptPath, receipt)
			case "extra link":
				if err := os.Link(receiptPath, other); err != nil {
					t.Fatal(err)
				}
			case "wrong alias":
				if err := os.Rename(alias, other); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(alias, []byte("different file"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "replaced directory":
				if err := os.Rename(prepPath, other); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(prepPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(alias, []byte("different file"), 0o600); err != nil {
					t.Fatal(err)
				}
				other = filepath.Join(other, preparedRetirementFileName)
			}
			receiptData, err := os.ReadFile(receiptPath)
			if err != nil {
				t.Fatal(err)
			}
			aliasData, err := os.ReadFile(alias)
			if err != nil {
				t.Fatal(err)
			}

			state, err := CleanupJournaledStage(parent)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("recovery = (%v, %v); want incomplete", state, err)
			}
			requireFileBytes(t, receiptPath, receiptData)
			requireFileBytes(t, alias, aliasData)
			requireExistence(t, journalPath, true)
			if scenario != "unbound" {
				requireFileBytes(t, other, receiptData)
			}
		})
	}
}

func TestRetirementRecoveryPreservesMultiLinkedOriginalJournal(t *testing.T) {
	parent := t.TempDir()
	receiptName, _, journalPath := retirementAliasFixture(t, parent, true)
	journalAlias := filepath.Join(parent, "preserve-journal")
	if err := os.Link(journalPath, journalAlias); err != nil {
		t.Fatal(err)
	}
	journalData, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatal(err)
	}

	state, err := CleanupJournaledStage(parent)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("recovery = (%v, %v); want incomplete", state, err)
	}
	requireExistence(t, filepath.Join(parent, receiptName), true)
	requireFileBytes(t, journalPath, journalData)
	requireFileBytes(t, journalAlias, journalData)
}

func TestRetirementRecoveryRestartsAfterAliasSyncFailure(t *testing.T) {
	for _, syncPrep := range []bool{false, true} {
		name := "terminal barrier"
		if syncPrep {
			name = "preparation barrier"
		}
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			receiptName, prepName, journalPath := retirementAliasFixture(t, parent, true)
			receiptPath := filepath.Join(parent, receiptName)
			prepPath := filepath.Join(parent, prepName)
			alias := filepath.Join(prepPath, preparedRetirementFileName)
			faultDirectory := parent
			if syncPrep {
				faultDirectory = prepPath
			}
			info, err := os.Stat(faultDirectory)
			if err != nil {
				t.Fatal(err)
			}
			operations := nativeJournalCleanupOperations()
			nativeSync := operations.syncDirectory
			operations.syncDirectory = func(directory *os.File) error {
				actual, err := directory.Stat()
				if err != nil {
					return err
				}
				if os.SameFile(info, actual) {
					return errors.New("retirement barrier interrupted")
				}
				return nativeSync(directory)
			}

			for range 2 {
				state, err := cleanupJournaledStageWithOperations(parent, operations)
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("interrupted recovery = (%v, %v); want incomplete", state, err)
				}
				requireExistence(t, receiptPath, true)
				requireExistence(t, alias, !syncPrep)
				requireExistence(t, journalPath, true)
			}
			state, err := CleanupJournaledStage(parent)
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("recovery after sync returns = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, receiptPath)
			requireAbsent(t, prepPath)
			requireAbsent(t, journalPath)
		})
	}
}
