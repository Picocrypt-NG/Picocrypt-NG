package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
)

func TestRecursiveGroupRetainsPublishedWarningAndCancelledMember(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "current")
	if err := os.WriteFile(path, []byte("public fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	published := executePublicationTestEncryption(t, context.Background(),
		operationInput{mode: "encrypt", inputFile: path, outputFile: path + ".pcv"}, nil).pcv3
	if !nativeUIDirectorySyncSupported(t, dir) {
		t.Skip("filesystem does not offer a durable publication")
	}
	published.WithCleanupWarning()
	paths := []string{"first", path, "last"}
	report := newRecursiveReport(app.Snapshot{InputFiles: paths}, app.RecursiveSnapshot{RecursiveGroup: true})
	operation := report.recordGroup(pcv3operation.NormalGroupResult{Saved: 1, FailedAt: 1, Result: published}, true)
	report.finish(operation)
	if report.summary.Args.OK != 2 || report.summary.Args.Failed != 0 || report.summary.Args.Count != 1 ||
		report.retry || !strings.Contains(report.items[1].description(), "File saved.") {
		t.Fatalf("published with warning: summary %+v, report %+v", report.summary, report.items[1])
	}

	identity, err := fileops.CaptureZIPInput(path, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cancelled := pcv3operation.RunNormalGroup(ctx, &pcv3operation.NormalGroupRequest{
		Files: []string{path}, Identities: []fileops.ZIPInputIdentity{identity}, Suite: pcv3operation.SuiteStandard,
		Factors: pcv3operation.NewSelectedFactorRequest([]byte("public fixture"), false, false),
	})
	if !errors.Is(cancelled.Result, context.Canceled) {
		t.Fatalf("fixture cancellation: %v", cancelled.Result)
	}
	report = newRecursiveReport(app.Snapshot{InputFiles: paths}, app.RecursiveSnapshot{RecursiveGroup: true})
	operation = report.recordGroup(pcv3operation.NormalGroupResult{Saved: 1, FailedAt: 1, Result: cancelled.Result}, true)
	report.finish(operation)
	if report.summary.Args.OK != 1 || report.summary.Args.Failed != 0 || report.summary.Args.Count != 2 ||
		report.items[1].status != recursiveCancelled || report.items[2].status != recursiveNotStarted {
		t.Fatalf("cancelled member was not counted: summary %+v, items %+v", report.summary, report.items)
	}
}

func TestRecursiveGroupRequiresExplicitCompatibleSelection(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.OnlyFolders = []string{"folder"}
		a.State.AllFiles = []string{"one", "two"}
		a.State.Password = "test password"
		a.refreshAdvanced()
		a.updateUIState()
		if a.State.SetRecursiveGroup(true) {
			t.Fatal("group enabled without an explicit recursive selection")
		}
		a.recursivelyCheck.SetChecked(true)
		if a.recursiveGroupCheck == nil || !a.recursiveGroupCheck.Visible() || a.recursiveGroupCheck.Checked || a.recursiveGroupCheck.Disabled() {
			t.Fatal("independent volumes must remain the default and grouping selectable")
		}
		a.deleteCheck.SetChecked(true)
		if !a.recursiveGroupCheck.Disabled() || a.State.SetRecursiveGroup(true) {
			t.Fatal("group and source deletion were both enabled")
		}
		a.deleteCheck.SetChecked(false)
		a.recursiveGroupCheck.SetChecked(true)
		if !a.State.RecursiveSnapshot().RecursiveGroup || !a.startButton.Disabled() ||
			!a.recursiveD1Check.Disabled() || !a.deleteCheck.Disabled() || !a.splitCheck.Disabled() || !a.deniabilityCheck.Disabled() ||
			a.State.SetRecursiveD1(true) {
			t.Fatal("group admitted a conflicting operation or skipped password confirmation")
		}
		if err := a.SwitchLanguage("ru"); err != nil {
			t.Fatal(err)
		}
		if !a.recursiveGroupCheck.Checked || !strings.Contains(pcv3RenderedText(a.advancedContainer), "Общая соль") {
			t.Fatal("switching languages lost the group selection or linkage warning")
		}
		a.recursivelyCheck.SetChecked(false)
		if a.State.UISnapshot().RecursiveGroup {
			t.Fatal("leaving recursion retained group authority")
		}
		a.recursivelyCheck.SetChecked(true)
		a.deniabilityCheck.SetChecked(true)
		if !a.recursiveGroupCheck.Disabled() || a.State.SetRecursiveGroup(true) {
			t.Fatal("D1 creation enabled grouping")
		}
		a.deniabilityCheck.SetChecked(false)
		a.splitCheck.SetChecked(true)
		if !a.recursiveGroupCheck.Disabled() || a.State.SetRecursiveGroup(true) {
			t.Fatal("split enabled grouping")
		}
		a.splitCheck.SetChecked(false)
		a.recursiveGroupCheck.SetChecked(true)
		a.resetUI()
		if a.State.UISnapshot().RecursiveGroup {
			t.Fatal("a new selection retained prior group intent")
		}
	})
}

func TestRecursiveGroupWritesSeparateFilesAndStopsAtOccupiedMember(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	names := []string{"a", "b", "c", "d"}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fyne.DoAndWait(func() { a.onDrop([]string{dir}) })
	waitForDropProcessing(t, a)
	if err := os.WriteFile(filepath.Join(dir, "c.pcv"), []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		a.recursiveGroupCheck.SetChecked(true)
		a.State.Password = "synthetic input"
		a.State.CPassword = a.State.Password
		a.updateUIState()
		test.Tap(a.startButton)
	})
	drainOperationFinalizer(t, a)
	for _, name := range names {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || string(got) != name {
			t.Fatalf("changed source %s: %v", name, err)
		}
	}
	first, err := os.ReadFile(filepath.Join(dir, "a.pcv"))
	if err != nil || len(first) < 264 || first[243] != 4 {
		t.Fatalf("missing first grouped volume: %v", err)
	}
	if !nativeUIDirectorySyncSupported(t, dir) {
		if _, err := os.Stat(filepath.Join(dir, "b.pcv")); !os.IsNotExist(err) {
			t.Fatal("group continued after uncertain durability")
		}
		return
	}
	second, err := os.ReadFile(filepath.Join(dir, "b.pcv"))
	if err != nil || len(second) < 264 || second[243] != 4 || !bytes.Equal(first[248:264], second[248:264]) {
		t.Fatalf("GUI did not create one group: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "c.pcv")); err != nil || string(got) != "occupied" {
		t.Fatal("existing ciphertext was replaced")
	}
	if _, err := os.Stat(filepath.Join(dir, "d.pcv")); !os.IsNotExist(err) {
		t.Fatal("group continued after occupied output")
	}
	fyne.DoAndWait(func() {
		report := a.recursiveReport
		if report == nil || report.summary.Kind != app.StatusRecursiveGroupStopped ||
			report.summary.Args.OK != 2 || report.summary.Args.Failed != 1 || report.summary.Args.Count != 1 {
			t.Fatalf("group counts are missing or combine failures with unstarted files: %+v", report)
		}
		text := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(text, "Output already exists") || !strings.Contains(text, "Not processed") ||
			strings.Contains(text, dir) || strings.Contains(text, "synthetic input") {
			t.Fatal("group result lost the stopped item or exposed private state")
		}
		if a.State.RecursiveSnapshot().Password != "" || a.State.UISnapshot().RecursiveGroup {
			t.Fatal("group completion retained credentials or creation authority")
		}
		retry := findPCV3Button(a.buildRecursiveReport(report), "Select failed and unfinished files")
		if retry == nil {
			t.Fatal("safe group retry was not offered")
		}
		test.Tap(retry)
		want := []string{filepath.Join(dir, "c"), filepath.Join(dir, "d")}
		if got := a.State.Snapshot().InputFiles; !slices.Equal(got, want) ||
			a.State.UISnapshot().RecursiveGroup || a.State.RecursiveSnapshot().Password != "" ||
			len(a.State.RecursiveSnapshot().Keyfiles) != 0 {
			t.Fatalf("group retry changed the intended selection or carried authority: %v", got)
		}
	})
}

func TestRecursiveGroupReportsMissingKeyfileWithoutStartingMembers(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	path := filepath.Join(dir, "plain")
	if err := os.WriteFile(path, []byte("public sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() { a.onDrop([]string{dir}) })
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		a.recursiveGroupCheck.SetChecked(true)
		a.State.Keyfiles = []string{filepath.Join(dir, "missing-keyfile")}
		a.updateUIState()
		test.Tap(a.startButton)
	})
	drainOperationFinalizer(t, a)
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(text, "Cannot read keyfile") || !strings.Contains(text, "Not processed") || strings.Contains(text, "missing-keyfile") {
			t.Fatal("group failure lost the keyfile cause or disclosed its path")
		}
	})
	if _, err := os.Stat(path + ".pcv"); !os.IsNotExist(err) {
		t.Fatal("a missing group keyfile allowed output")
	}
}

func TestRecursiveGroupReportsKeyfileLimitBeforeOpeningInputs(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	path := filepath.Join(dir, "plain")
	if err := os.WriteFile(path, []byte("public sample"), 0o600); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, pcv3operation.MaxKeyfiles+1)
	keyDir := t.TempDir()
	for index := range keys {
		keys[index] = filepath.Join(keyDir, strconv.Itoa(index)+".key")
		if err := os.WriteFile(keys[index], []byte("keyfile fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fyne.DoAndWait(func() { a.onDrop([]string{dir}) })
	waitForDropProcessing(t, a)
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		a.recursiveGroupCheck.SetChecked(true)
		a.State.Keyfiles = keys
		a.updateUIState()
		test.Tap(a.startButton)
	})
	drainOperationFinalizer(t, a)
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(text, "You can use up to 64 keyfiles.") ||
			strings.Contains(text, "Cannot read keyfile") || strings.Contains(text, keyDir) {
			t.Fatalf("group limit was not reported safely: %q", text)
		}
	})
	if _, err := os.Stat(path + ".pcv"); !os.IsNotExist(err) {
		t.Fatal("group keyfile limit allowed publication")
	}
}
