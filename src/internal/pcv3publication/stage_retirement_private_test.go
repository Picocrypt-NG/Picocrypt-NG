//go:build linux || android

package pcv3publication

import (
	"Picocrypt-NG/internal/dircustody/dircustodytest"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateRetirementRetainsStageUntilSealIsDurable(t *testing.T) {
	for _, test := range []struct {
		name      string
		published bool
		journal   string
	}{
		{name: "private stage"},
		{name: "already published", published: true},
		{name: "original journal missing", journal: "missing"},
		{name: "original journal replaced", journal: "replaced"},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := dircustodytest.TempDir(t)
			parent := filepath.Join(fixture, "recovery")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			stage, journal, _ := retirementPreparationFixture(t, parent, false)
			data, err := os.ReadFile(journal)
			if err != nil {
				t.Fatal(err)
			}
			record, err := decodeCleanupJournal(data)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(parent, record.Target)
			if test.published {
				if err := os.Rename(stage, target); err != nil {
					t.Fatal(err)
				}
				// Exercise recovery on kernels without renameat2 support.
				native := unixRenameat2NoReplace
				t.Cleanup(func() { unixRenameat2NoReplace = native })
				unixRenameat2NoReplace = func(int, string, int, string) error { return unix.ENOSYS }
			}
			operations := nativeJournalCleanupOperations()
			syncDirectory := operations.syncDirectory
			interrupted := false
			operations.syncDirectory = func(dir *os.File) error {
				var info unix.Stat_t
				err := unix.Fstatat(int(dir.Fd()), readyRetirementFileName, &info, unix.AT_SYMLINK_NOFOLLOW)
				if errors.Is(err, os.ErrNotExist) {
					return syncDirectory(dir)
				}
				if err != nil {
					return err
				}
				interrupted = true
				return unix.EIO
			}
			state, err := cleanupJournaledStageWithOperations(parent, operations)
			if !interrupted || state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("interrupted seal = (%v, %v); want failed directory sync and incomplete cleanup", state, err)
			}
			requireAbsent(t, target)
			requireFileBytes(t, stage, []byte("recoverable temporary fixture"))
			requireFileBytes(t, journal, data)
			if test.journal != "" {
				// Keep the original inode allocated so restoration of the same
				// journal bytes under a new inode is deterministic.
				if err := os.Rename(journal, filepath.Join(fixture, "original")); err != nil {
					t.Fatal(err)
				}
				if test.journal == "replaced" {
					if err := os.WriteFile(journal, data, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				state, err = CleanupJournaledStage(parent)
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("recovery without original journal = (%v, %v); want incomplete", state, err)
				}
				requireFileBytes(t, stage, []byte("recoverable temporary fixture"))
				if test.journal == "replaced" {
					requireFileBytes(t, journal, data)
				}
				return
			}
			state, err = CleanupJournaledStage(parent)
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("recovery after seal sync resumes = (%v, %v); want cleaned", state, err)
			}
			entries, err := os.ReadDir(parent)
			if err != nil || len(entries) != 0 {
				t.Fatalf("remaining private operation files = %v, error %v", entries, err)
			}
		})
	}
}

func TestPrivateRetirementUnsealedPreparationPreventsTargetFallback(t *testing.T) {
	parent := dircustodytest.TempDir(t)
	stage, journal, _ := retirementPreparationFixture(t, parent, false)
	data, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeCleanupJournal(data)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(parent, record.Target)
	// A genuine rename gives the target exactly the recorded identity.
	// Old unsealed retirement metadata cannot establish how it got there.
	if err := os.Rename(stage, target); err != nil {
		t.Fatal(err)
	}
	prep := ".picocrypt-retirement-preparation-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	if err := os.Mkdir(filepath.Join(parent, prep), 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(parent, prep))
	if err != nil {
		t.Fatal(err)
	}
	directoryID, err := makeJournalParentIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(journal)
	if err != nil {
		t.Fatal(err)
	}
	journalID, err := makeJournalFileIdentity(info)
	if err != nil {
		t.Fatal(err)
	}
	// Freeze the unsealed receipt written before v2 stages were retained
	// through the seal. The old writer did not record a pending private stage.
	preparation, err := json.Marshal(struct {
		Workspace   string                `json:"workspace"`
		Journal     json.RawMessage       `json:"journal"`
		JournalFile journalFileIdentity   `json:"journal_file"`
		Preparation retirementPreparation `json:"preparation"`
	}{
		Workspace: filepath.Base(filepath.Dir(stage)), Journal: data, JournalFile: journalID,
		Preparation: retirementPreparation{Name: prep, Directory: directoryID, Alias: "ready-receipt"},
	})
	if err != nil {
		t.Fatal(err)
	}
	preparation = append(preparation, '\n')
	preparedFile := filepath.Join(parent, prep, "prepared-receipt")
	if err := os.WriteFile(preparedFile, preparation, 0o600); err != nil {
		t.Fatal(err)
	}
	otherTarget := filepath.Join(parent, "other-target.pcv")
	other, err := Create(otherTarget, nil, PolicyNoReplace)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.PersistCleanupJournal(); err != nil {
		t.Fatal(err)
	}
	closeStageHandlesWithoutCleanup(t, other)
	if err := os.Rename(other.stagePath, otherTarget); err != nil {
		t.Fatal(err)
	}
	operations := nativeJournalCleanupOperations()
	remove := operations.remove
	operations.remove = func(root *os.Root, name string) error {
		if name == record.Target {
			t.Error("attempted to retire target with unsealed preparation")
			return os.ErrPermission
		}
		return remove(root, name)
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("recovery with interrupted preparation = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, target, []byte("recoverable temporary fixture"))
	requireFileBytes(t, journal, data)
	requireFileBytes(t, preparedFile, preparation)
	requireAbsent(t, filepath.Dir(other.stagePath))
	requireAbsent(t, otherTarget)
}

func TestUnclassifiedPreparationPreservesPublishedTarget(t *testing.T) {
	for _, name := range []string{"empty holder", "unreadable record format"} {
		t.Run(name, func(t *testing.T) {
			parent := dircustodytest.TempDir(t)
			published, journal, _ := retirementPreparationFixture(t, parent, false)
			target := filepath.Join(parent, "target.pcv")
			if err := os.Rename(published, target); err != nil {
				t.Fatal(err)
			}
			other, err := Create(filepath.Join(parent, "independent.pcv"), nil, PolicyNoReplace)
			if err != nil {
				t.Fatal(err)
			}
			if err := other.PersistCleanupJournal(); err != nil {
				t.Fatal(err)
			}
			closeStageHandlesWithoutCleanup(t, other)
			holder := filepath.Join(parent, preparedRetirementDirPrefix+"ABCDEFGHIJKLMNOPQRSTUVWXYZ")
			if err := os.Mkdir(holder, 0o700); err != nil {
				t.Fatal(err)
			}
			if name == "unreadable record format" {
				if err := os.WriteFile(filepath.Join(holder, preparedRetirementFileName), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			state, err := CleanupJournaledStage(parent)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("recovery = (%v, %v); want incomplete", state, err)
			}
			requireFileBytes(t, target, []byte("recoverable temporary fixture"))
			requireExistence(t, journal, true)
			requireExistence(t, holder, true)
			requireAbsent(t, filepath.Dir(other.stagePath))
		})
	}
}

func TestPrivateRetirementRetriesPreparedStageAfterStorageRecovers(t *testing.T) {
	parent := dircustodytest.TempDir(t)
	stage, journal, _ := retirementPreparationFixture(t, parent, false)
	operations := nativeJournalCleanupOperations()
	syncDirectory := operations.syncDirectory
	var prepared string
	operations.syncDirectory = func(dir *os.File) error {
		var info unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), preparedRetirementFileName, &info, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, os.ErrNotExist) {
			return syncDirectory(dir)
		}
		if err != nil {
			return err
		}
		if err := syncDirectory(dir); err != nil {
			return err
		}
		prepared = filepath.Join(dir.Name(), preparedRetirementFileName)
		return unix.EIO
	}
	// The same storage fault prevents discarding the prepared record on the
	// failed pass. The original stage and the valid unsealed record survive.
	remove := operations.remove
	operations.remove = func(root *os.Root, name string) error {
		if prepared != "" {
			return unix.EIO
		}
		return remove(root, name)
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if prepared == "" || state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("interrupted before sealing = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, stage, []byte("recoverable temporary fixture"))
	requireExistence(t, journal, true)
	requireExistence(t, prepared, true)
	requireAbsent(t, filepath.Join(filepath.Dir(prepared), readyRetirementFileName))

	state, err = CleanupJournaledStage(parent)
	if state != CleanupJournalCleaned || err != nil {
		t.Fatalf("recovery after storage becomes writable = (%v, %v); want cleaned", state, err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatalf("remaining private operation files = %v, error %v", entries, err)
	}
}
