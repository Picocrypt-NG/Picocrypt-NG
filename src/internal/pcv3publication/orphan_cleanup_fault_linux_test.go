//go:build linux && !android

package pcv3publication

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopRecoveryPreservesForeignReplacementsAndAliases(t *testing.T) {
	for _, replacement := range []string{"stage", "stage symlink", "stage hardlink", "journal", "journal symlink", "journal hardlink", "private directory", "destination", "extra keyfile"} {
		t.Run(replacement, func(t *testing.T) {
			base := t.TempDir()
			parent := filepath.Join(base, "destination")
			if err := os.Mkdir(parent, 0o700); err != nil {
				t.Fatal(err)
			}
			child, kill := startDesktopCleanupChild(t, parent, "private stage", false)
			kill()
			private := filepath.Dir(child.Stage)
			journal := filepath.Join(private, cleanupJournalName)
			foreign := filepath.Join(base, "foreign-sentinel")
			if err := os.WriteFile(foreign, []byte("foreign bytes must survive"), 0o600); err != nil {
				t.Fatal(err)
			}
			expectedOwned := child.Stage
			switch replacement {
			case "stage", "stage symlink":
				expectedOwned = filepath.Join(base, "original-stage")
				if err := os.Rename(child.Stage, expectedOwned); err != nil {
					t.Fatal(err)
				}
				if replacement == "stage symlink" {
					if err := os.Symlink(foreign, child.Stage); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(child.Stage, []byte("replacement stage"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "stage hardlink":
				if err := os.Link(child.Stage, filepath.Join(base, "stage-alias")); err != nil {
					t.Fatal(err)
				}
			case "journal", "journal symlink":
				if err := os.Rename(journal, filepath.Join(base, "original-journal")); err != nil {
					t.Fatal(err)
				}
				if replacement == "journal symlink" {
					if err := os.Symlink(foreign, journal); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(journal, []byte("replacement journal"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "journal hardlink":
				if err := os.Link(journal, filepath.Join(base, "journal-alias")); err != nil {
					t.Fatal(err)
				}
			case "private directory":
				moved := filepath.Join(base, "original-private-directory")
				if err := os.Rename(private, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(private, 0o700); err != nil {
					t.Fatal(err)
				}
				expectedOwned = filepath.Join(moved, filepath.Base(child.Stage))
				if err := os.WriteFile(filepath.Join(private, "foreign"), []byte("replacement directory contents"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "destination":
				moved := filepath.Join(base, "original-destination")
				if err := os.Rename(parent, moved); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(parent, 0o700); err != nil {
					t.Fatal(err)
				}
				// Move the original operation under a replacement selected parent;
				// its recorded destination identity must not authorize this namespace.
				if err := os.Rename(filepath.Join(moved, filepath.Base(private)), private); err != nil {
					t.Fatal(err)
				}
			case "extra keyfile":
				if err := os.WriteFile(filepath.Join(private, "selected-keyfile"), []byte("keyfile bytes"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			state, err := CleanupOrphanedStages(parent, nil)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("unproven replacement recovery = %v, %v", state, err)
			}
			requireFileBytes(t, foreign, []byte("foreign bytes must survive"))
			requireFileBytes(t, expectedOwned, []byte("complete owned output"))
			switch replacement {
			case "stage":
				requireFileBytes(t, child.Stage, []byte("replacement stage"))
			case "journal":
				requireFileBytes(t, journal, []byte("replacement journal"))
			case "private directory":
				requireFileBytes(t, filepath.Join(private, "foreign"), []byte("replacement directory contents"))
			case "extra keyfile":
				requireFileBytes(t, filepath.Join(private, "selected-keyfile"), []byte("keyfile bytes"))
			}
		})
	}
}

func TestDesktopRecoveryPreservesLegacyAndUnjournaledStages(t *testing.T) {
	for _, journal := range []bool{false, true} {
		t.Run(map[bool]string{false: "unjournaled", true: "legacy v2"}[journal], func(t *testing.T) {
			parent := t.TempDir()
			stage := createTestStage(t, parent)
			if journal {
				if err := stage.PersistCleanupJournal(); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := stage.File().Write([]byte("unproven private bytes")); err != nil {
				t.Fatal(err)
			}
			path := stage.stagePath
			// A lock alone does not establish the desktop journal protocol.
			state, err := CleanupOrphanedStages(parent, nil)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("live but unproven protocol recovery = %v, %v", state, err)
			}
			closeStageHandlesWithoutCleanup(t, stage)
			state, err = CleanupOrphanedStages(parent, nil)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("legacy recovery = %v, %v", state, err)
			}
			requireFileBytes(t, path, []byte("unproven private bytes"))
		})
	}
}

func TestDesktopRecoveryResumesOwnedLegacyRetirement(t *testing.T) {
	for _, test := range []struct {
		name      string
		interrupt string
		protected string
	}{
		{name: "receipt only", interrupt: legacyRetirementReceiptName},
		{name: "receipt and journal", interrupt: cleanupJournalName},
		{name: "protected receipt", interrupt: cleanupJournalName, protected: legacyRetirementReceiptName},
		{name: "protected journal", interrupt: cleanupJournalName, protected: cleanupJournalName},
		{name: "protected destination", interrupt: cleanupJournalName, protected: "."},
	} {
		t.Run(test.name, func(t *testing.T) {
			parent := t.TempDir()
			interruptLegacyRetirementForDesktop(t, parent, test.interrupt)

			var selected []*os.File
			if test.protected != "" {
				file, err := os.Open(filepath.Join(parent, test.protected))
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				selected = append(selected, file)
			}
			state, err := CleanupOrphanedStages(parent, selected)
			receipt := filepath.Join(parent, legacyRetirementReceiptName)
			journal := filepath.Join(parent, cleanupJournalName)
			if test.protected != "" {
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("protected recovery = (%v, %v); want incomplete", state, err)
				}
				requireExistence(t, receipt, true)
				requireExistence(t, journal, true)
				return
			}
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("desktop legacy retirement = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, receipt)
			requireAbsent(t, journal)

			stage, err := createRetainedTestStage(t, filepath.Join(parent, "next-output"), []byte("next stage"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := stage.Cleanup(); err != nil {
					t.Error(err)
				}
			}()
			persistLeasedTestJournal(t, stage)
		})
	}
}

func TestDesktopRecoveryRetiresOnlyTerminalPrivateReceipt(t *testing.T) {
	for _, test := range []struct {
		name      string
		workspace bool
		protected bool
		invalid   bool
	}{
		{name: "workspace already absent"},
		{name: "workspace still present", workspace: true},
		{name: "receipt is selected", protected: true},
		{name: "receipt is invalid", invalid: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			parent := t.TempDir()
			sentinel := filepath.Join(parent, "preserved-output")
			content := []byte("unrelated final output")
			if err := os.WriteFile(sentinel, content, 0o600); err != nil {
				t.Fatal(err)
			}
			stage := createTestStage(t, parent)
			if err := stage.PersistCleanupJournal(); err != nil {
				t.Fatal(err)
			}
			closeStageHandlesWithoutCleanup(t, stage)
			workspace := filepath.Dir(stage.stagePath)
			receiptName := privateRetirementName(stage.sourceName)
			receipt := filepath.Join(parent, receiptName)
			stop := receiptName
			if test.workspace {
				stop = stage.sourceName
			}
			operations := nativeJournalCleanupOperations()
			interrupted := false
			operations.remove = func(root *os.Root, name string) error {
				if name == stop {
					interrupted = true
					return errors.New("private retirement interrupted")
				}
				return root.Remove(name)
			}
			state, err := cleanupJournaledStageWithOperations(parent, operations)
			if !interrupted || state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
				t.Fatalf("preparing terminal v2 receipt = (%v, %v), interrupted=%v", state, err, interrupted)
			}
			requireExistence(t, workspace, test.workspace)
			requireExistence(t, receipt, true)
			target := filepath.Join(parent, stage.targetName)
			if err := os.Rename(sentinel, target); err != nil {
				t.Fatal(err)
			}
			if test.invalid {
				if err := os.WriteFile(receipt, []byte("unrecognized receipt"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var selected []*os.File
			if test.protected {
				file, err := os.Open(receipt)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				selected = append(selected, file)
			}

			state, err = CleanupOrphanedStages(parent, selected)
			requireFileBytes(t, target, content)
			requireExistence(t, workspace, test.workspace)
			if test.workspace || test.protected || test.invalid {
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("restricted v2 retirement = (%v, %v); want incomplete", state, err)
				}
				requireExistence(t, receipt, true)
				return
			}
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("desktop terminal v2 retirement = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, receipt)
		})
	}
}

func TestDesktopRecoveryRetiresBoundReceiptAliases(t *testing.T) {
	for _, test := range []struct {
		name      string
		legacy    bool
		workspace bool
		protected string
	}{
		{name: "legacy receipt", legacy: true},
		{name: "legacy preparation selected", legacy: true, protected: "directory"},
		{name: "legacy alias selected", legacy: true, protected: "alias"},
		{name: "v2 workspace absent"},
		{name: "v2 workspace present", workspace: true},
		{name: "v2 preparation selected", protected: "directory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			parent := t.TempDir()
			receiptName, prepName, journal := retirementAliasFixture(t, parent, test.legacy)
			receipt := filepath.Join(parent, receiptName)
			preparation := filepath.Join(parent, prepName)
			alias := filepath.Join(preparation, preparedRetirementFileName)
			if !test.legacy && !test.workspace {
				if err := os.Remove(journal); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Dir(journal)); err != nil {
					t.Fatal(err)
				}
			}

			var selected []*os.File
			if test.protected != "" {
				path := preparation
				if test.protected == "alias" {
					path = alias
				}
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				selected = append(selected, file)
			}

			state, err := CleanupOrphanedStages(parent, selected)
			if test.protected != "" || test.workspace {
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("restricted alias cleanup = (%v, %v); want incomplete", state, err)
				}
				requireExistence(t, receipt, true)
				requireExistence(t, alias, true)
				requireExistence(t, journal, test.legacy || test.workspace)
				return
			}
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("terminal alias cleanup = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, receipt)
			requireAbsent(t, preparation)
			requireAbsent(t, journal)
		})
	}
}

func TestDesktopRecoveryPromotesVerifiedReadyRetirement(t *testing.T) {
	for _, test := range []struct {
		name      string
		legacy    bool
		workspace bool
		protected string
	}{
		{name: "legacy receipt", legacy: true},
		{name: "legacy ready file selected", legacy: true, protected: "file"},
		{name: "legacy preparation selected", legacy: true, protected: "directory"},
		{name: "v2 workspace absent"},
		{name: "v2 workspace present", workspace: true},
		{name: "v2 preparation selected", protected: "directory"},
	} {
		t.Run(test.name, func(t *testing.T) {
			parent := t.TempDir()
			stage, journal, _ := retirementPreparationFixture(t, parent, test.legacy)
			operations := nativeJournalCleanupOperations()
			nativeInstall := operations.installRetirement
			var receiptName string
			operations.installRetirement = func(source, destination *os.File, oldName, newName string) error {
				if oldName == readyRetirementFileName {
					receiptName = newName
					return errors.New("terminal receipt installation interrupted")
				}
				return nativeInstall(source, destination, oldName, newName)
			}
			state, err := cleanupJournaledStageWithOperations(parent, operations)
			if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) || receiptName == "" {
				t.Fatalf("preparing ready receipt = (%v, %v); want interrupted terminal installation", state, err)
			}
			requireAbsent(t, stage)
			receipt := filepath.Join(parent, receiptName)
			requireAbsent(t, receipt)
			entries, err := os.ReadDir(parent)
			if err != nil {
				t.Fatal(err)
			}
			var preparation string
			for _, entry := range entries {
				if validRetirementPreparationName(entry.Name()) {
					if preparation != "" {
						t.Fatal("expected a single prepared receipt")
					}
					preparation = filepath.Join(parent, entry.Name())
				}
			}
			if preparation == "" {
				t.Fatal("sealed preparation directory was lost")
			}
			ready := filepath.Join(preparation, readyRetirementFileName)
			requireExistence(t, ready, true)
			if !test.legacy && !test.workspace {
				if err := os.Remove(journal); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(filepath.Dir(journal)); err != nil {
					t.Fatal(err)
				}
			}

			var selected []*os.File
			if test.protected != "" {
				path := preparation
				if test.protected == "file" {
					path = ready
				}
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				selected = append(selected, file)
			}
			state, err = CleanupOrphanedStages(parent, selected)
			if test.protected != "" || test.workspace {
				if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
					t.Fatalf("restricted ready retirement = (%v, %v); want incomplete", state, err)
				}
				requireExistence(t, ready, true)
				requireAbsent(t, receipt)
				requireExistence(t, journal, test.legacy || test.workspace)
				return
			}
			if state != CleanupJournalCleaned || err != nil {
				t.Fatalf("desktop ready retirement = (%v, %v); want cleaned", state, err)
			}
			requireAbsent(t, receipt)
			requireAbsent(t, preparation)
			requireAbsent(t, journal)
		})
	}
}

func TestDesktopRecoveryRechecksDurabilityOfAbsentLegacyReceipt(t *testing.T) {
	parent := t.TempDir()
	interruptLegacyRetirementForDesktop(t, parent, legacyRetirementReceiptName)
	operations := nativeJournalCleanupOperations()
	nativeSync := operations.syncDirectory
	receiptRemoved := false
	operations.remove = func(root *os.Root, name string) error {
		err := root.Remove(name)
		if err == nil && name == legacyRetirementReceiptName {
			receiptRemoved = true
		}
		return err
	}
	operations.syncDirectory = func(directory *os.File) error {
		if receiptRemoved {
			return errors.New("retirement barrier failed")
		}
		return nativeSync(directory)
	}
	for _, attempt := range []string{"receipt removal", "absent receipt retry"} {
		state, err := cleanupOrphanedStagesWithOperations(parent, nil, operations)
		if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
			t.Fatalf("%s = (%v, %v); want incomplete", attempt, state, err)
		}
		requireAbsent(t, filepath.Join(parent, legacyRetirementReceiptName))
	}
	state, err := CleanupOrphanedStages(parent, nil)
	if state != CleanupJournalAbsent || err != nil {
		t.Fatalf("retry after successful barrier = (%v, %v); want absent", state, err)
	}
}

func TestDesktopRecoveryPreservesUnknownLegacyRetirement(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, legacyRetirementReceiptName)
	content := []byte("unrecognized retirement receipt")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := CleanupOrphanedStages(parent, nil)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("unknown receipt cleanup = (%v, %v); want incomplete", state, err)
	}
	requireFileBytes(t, path, content)
}

func interruptLegacyRetirementForDesktop(t *testing.T, parent, name string) {
	t.Helper()
	stage, _ := newLegacyRecoveryJournal(t, parent)
	operations := nativeJournalCleanupOperations()
	interrupted := false
	operations.remove = func(root *os.Root, candidate string) error {
		if candidate == name {
			interrupted = true
			return errors.New("legacy retirement interrupted")
		}
		return root.Remove(candidate)
	}
	state, err := cleanupJournaledStageWithOperations(parent, operations)
	if !interrupted || state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("preparing retired stage = (%v, %v), interrupted=%v", state, err, interrupted)
	}
	requireAbsent(t, stage)
	requireExistence(t, filepath.Join(parent, legacyRetirementReceiptName), true)
}

func TestDesktopRecoveryPartialCleanupFailureRemainsIncomplete(t *testing.T) {
	parent := t.TempDir()
	child, kill := startDesktopCleanupChild(t, parent, "private stage", false)
	kill()
	foreign := filepath.Join(parent, "source-and-keyfile-sentinel")
	if err := os.WriteFile(foreign, []byte("selected source and keyfile bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	operations := nativeJournalCleanupOperations()
	operations.syncDirectory = func(*os.File) error { return errors.New("directory barrier failed after stage removal") }
	state, err := cleanupOrphanedStagesWithOperations(parent, nil, operations)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("partial recovery = %v, %v", state, err)
	}
	requireAbsent(t, child.Stage)
	journal := filepath.Join(filepath.Dir(child.Stage), cleanupJournalName)
	if _, err := os.Stat(journal); err != nil {
		t.Fatal("partial cleanup discarded its uncertain identity evidence")
	}
	state, err = CleanupOrphanedStages(parent, nil)
	if state != CleanupJournalIncomplete || !errors.Is(err, ErrCleanupIncomplete) {
		t.Fatalf("unknown missing stage must remain incomplete: %v, %v", state, err)
	}
	requireFileBytes(t, foreign, []byte("selected source and keyfile bytes"))
	requireAbsent(t, child.Target)
}

func TestDesktopRecoveryRequiresNoAncestorDirectoryListingPermission(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the ancestor directory permission boundary")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "destination")
	if err := os.Mkdir(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	child, kill := startDesktopCleanupChild(t, parent, "private stage", false)
	kill()
	selected, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer selected.Close()
	if err := os.Chmod(base, 0o111); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(base, 0o700)
	state, err := CleanupOrphanedStages(parent, []*os.File{selected})
	if err != nil || state != CleanupJournalCleaned {
		t.Fatalf("metadata-only ancestor protection required listing permission: %v, %v", state, err)
	}
	requireAbsent(t, child.Stage)
}
