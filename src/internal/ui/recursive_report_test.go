package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/log"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"Picocrypt-NG/internal/volume"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/test"
	"fyne.io/fyne/v2/widget"
)

func TestRecursiveReportDistinguishesFailedSplitAfterPublication(t *testing.T) {
	resetLocalizationForTest(t)
	detail, err := pcv3operation.NewPresentation(pcv3operation.PresentationSpec{
		Outcome: pcv3operation.OutcomeOperationFailed, Stage: pcv3operation.StageOutputPublication,
		Code: pcv3operation.CodeOperationFailed, Diagnostic: pcv3operation.DiagnosticCoreFailure,
		PublicationAttempted: true, PublicationState: pcv3publication.StatePublishedDurable,
		PublicationCode: pcv3publication.CodePublishedDurable,
	})
	if err != nil {
		t.Fatal(err)
	}
	item := recursiveFile{status: recursiveFailed, detail: &detail}
	if text := item.description(); !strings.Contains(text, "Operation failed") || !strings.Contains(text, "File saved.") {
		t.Fatalf("the failed follow-up and the saved file must both be visible: %q", text)
	}
	uncertain, err := pcv3operation.NewPresentation(pcv3operation.PresentationSpec{
		Outcome: pcv3operation.OutcomeOperationFailed, Stage: pcv3operation.StageOutputPublication,
		Code: pcv3operation.CodeOperationFailed, Diagnostic: pcv3operation.DiagnosticCoreFailure,
		PublicationAttempted: true, PublicationState: pcv3publication.StatePublishedDurabilityUncertain,
		PublicationStage: pcv3operation.StageDirectorySync, PublicationCode: pcv3publication.CodeDurabilityUncertain,
		Warnings: []pcv3operation.Warning{pcv3operation.WarningDurabilityUncertain},
	})
	if err != nil {
		t.Fatal(err)
	}
	item.detail = &uncertain
	if text := item.description(); !strings.Contains(text, "Operation failed") || !strings.Contains(text, "Output durability not confirmed") {
		t.Fatalf("the failed follow-up must not be hidden by uncertainty: %q", text)
	}
}

func TestRecursiveReportRetriesOnlyOccupiedTargets(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	var logs bytes.Buffer
	previous := log.GetLogger()
	log.SetLogger(log.NewSimpleLogger(&logs, log.LevelDebug))
	t.Cleanup(func() { log.SetLogger(previous) })
	root := t.TempDir()
	done := []string{filepath.Join(root, "first.txt"), filepath.Join(root, "z-last.txt")}
	failed := []string{filepath.Join(root, "left", "report.txt"), filepath.Join(root, "right", "report.txt")}
	for _, path := range slices.Concat(done, failed) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("batch contents"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(key, []byte("batch keyfile"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() { a.onDrop([]string{root}) })
	waitForDropProcessing(t, a)
	// Conflicts arose after selection. Neither may be overwritten or added to the batch.
	for _, path := range failed {
		if err := os.WriteFile(path+".pcv", []byte("occupied"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := func() {
		fyne.DoAndWait(func() {
			a.State.Keyfiles = []string{key}
			a.updateUIState()
			test.Tap(a.startButton)
		})
		drainOperationFinalizer(t, a)
	}
	fyne.DoAndWait(func() { a.recursivelyCheck.SetChecked(true) })
	start()
	var saved [][]byte
	for _, path := range done {
		body, err := os.ReadFile(path + ".pcv")
		if err != nil || pcv3operation.DetectPrefix(body) != pcv3operation.RouteNormalPCV {
			t.Fatalf("missing first-pass ciphertext for %s: %v", filepath.Base(path), err)
		}
		saved = append(saved, body)
	}
	for _, path := range failed {
		if body, err := os.ReadFile(path + ".pcv"); err != nil || string(body) != "occupied" {
			t.Fatalf("occupied output changed: %v", err)
		}
	}

	durable := nativeUIDirectorySyncSupported(t, root)
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.pcv3Container)
		if strings.Contains(text, root) || strings.Contains(text, "private.key") ||
			strings.Count(text, "Output already exists") != 2 ||
			!strings.Contains(text, "left/report.txt") || !strings.Contains(text, "right/report.txt") {
			t.Errorf("report must distinguish both conflicts without exposing absolute paths or factors: %q", text)
		}
		if !durable {
			if !strings.Contains(text, nativePCV3UncertainBody) || findPCV3Button(a.pcv3Container, "Retry failed files") != nil {
				t.Error("uncertain publication must block retry and keep its warning")
			}
			return
		}
		if !strings.Contains(text, "Completed (2 ok, 2 failed)") || !strings.Contains(text, "first.txt") ||
			!strings.Contains(text, "z-last.txt") || strings.Count(text, "File saved.") != 2 {
			t.Errorf("batch summary or per-file success missing: %q", text)
		}
	})
	if !durable {
		return
	}
	for _, path := range failed {
		if err := os.Remove(path + ".pcv"); err != nil {
			t.Fatal(err)
		}
	}
	fyne.DoAndWait(func() {
		if err := a.SwitchLanguage("ru"); err != nil {
			t.Error(err)
		}
		if text := pcv3RenderedText(a.pcv3Container); strings.Count(text, "Выходной файл уже существует") != 2 {
			t.Errorf("localized reasons lost on language switch: %q", text)
		}
		retry := findPCV3Button(a.pcv3Container, "Повторить для файлов с ошибками")
		if retry == nil || !retry.Visible() || retry.Disabled() {
			t.Error("no visible retry for safe failures")
			return
		}
		test.Tap(retry)
	})
	drainOperationFinalizer(t, a)
	if t.Failed() {
		return
	}
	selected := a.State.Snapshot()
	if !slices.Equal(selected.InputFiles, failed) || len(selected.InputIdentities) != 2 ||
		!a.State.UISnapshot().Recursively || selected.Password != "" || len(selected.Keyfiles) != 0 ||
		selected.Delete || selected.Keep || a.State.CanStart() {
		t.Fatal("retry must prepare just the failed inputs and require fresh credentials")
	}
	start()
	if status := a.State.UISnapshot().Status; status.Kind != app.StatusRecursiveCompleted || status.Args.Count != 2 {
		t.Fatalf("retry must process exactly two items: %+v", status)
	}
	for _, path := range failed {
		body, err := os.ReadFile(path + ".pcv")
		if err != nil || pcv3operation.DetectPrefix(body) != pcv3operation.RouteNormalPCV {
			t.Fatalf("resolved conflict not published: %v", err)
		}
	}
	for i, path := range done {
		if body, err := os.ReadFile(path + ".pcv"); err != nil || !bytes.Equal(body, saved[i]) {
			t.Errorf("retry changed an earlier successful output: %v", err)
		}
	}
	if strings.Contains(logs.String(), root) || strings.Contains(logs.String(), "report.txt") || strings.Contains(logs.String(), key) {
		t.Error("batch processing leaked a selected path to the application log")
	}
}

func TestRecursiveReportPCV3ReadIdentifiesOccupiedPlaintextTarget(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	root := t.TempDir()
	path := filepath.Join(root, "message.txt")
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireNativePCV3EncryptionError(t, volume.Encrypt(t.Context(), &volume.EncryptRequest{
		InputFile: source, OutputFile: path + ".pcv", Password: []byte("read batch"), PCV3: true,
	}))
	fyne.DoAndWait(func() { a.onDrop([]string{root}) })
	waitForDropProcessing(t, a)
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		a.passwordEntry.SetText("read batch")
		a.cPasswordEntry.SetText("read batch")
		test.Tap(a.startButton)
	})
	drainOperationFinalizer(t, a)
	if got, err := os.ReadFile(path); err != nil || string(got) != "existing" {
		t.Fatalf("read damaged an occupied target: %v", err)
	}
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(text, "message.txt.pcv") || !strings.Contains(text, "Output already exists") {
			t.Errorf("conflicting read lacks an actionable reason: %q", text)
		}
	})
}

func failedRecursiveEncryption(t *testing.T) (*App, string, *widget.Button) {
	t.Helper()
	resetLocalizationForTest(t)
	fyneApp := newTestFyneApp(t)
	fyneApp.Settings().SetTheme(NewCompactTheme())
	a := createUIReadyDropTestApp(t, fyneApp)
	root := t.TempDir()
	path := filepath.Join(root, "first.pcv")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() { a.selectDroppedInput([]string{root}, StartupEncrypt) })
	waitForDropProcessing(t, a)
	if err := os.WriteFile(path+".pcv", []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() {
		a.recursivelyCheck.SetChecked(true)
		a.passwordEntry.SetText("first pass")
		a.cPasswordEntry.SetText("first pass")
		a.State.Delete = true
		test.Tap(a.startButton)
	})
	drainOperationFinalizer(t, a)
	var retry *widget.Button
	fyne.DoAndWait(func() {
		retry = findPCV3Button(a.pcv3Container, "Retry failed files")
		if a.passwordEntry.Text != "" || a.cPasswordEntry.Text != "" || a.State.CanStart() {
			t.Error("failed batch left credentials or an executable last input behind")
		}
	})
	if retry == nil {
		t.Fatal("single failed file in a recursive folder has no retry action")
	}
	return a, path, retry
}

func TestRecursiveReportAllFailedRerendersAtDesktopWidth(t *testing.T) {
	a, _, _ := failedRecursiveEncryption(t)
	fyne.DoAndWait(func() {
		for _, option := range bundledLanguageOptions() {
			if err := a.SwitchLanguage(option.Code); err != nil {
				t.Error(err)
			}
			if width := a.Window.Content().MinSize().Width; width > windowWidth {
				t.Errorf("%s report needs %.1f px, wider than the desktop window", option.Code, width)
			}
			text := pcv3RenderedText(a.pcv3Container)
			if option.Code == "ru" && (strings.Contains(text, "Operation failed") || strings.Contains(text, "Failed (all") ||
				!strings.Contains(text, "Выходной файл уже существует")) {
				t.Errorf("all-failed report retained stale translated text: %q", text)
			}
		}
	})
}

func TestRecursiveReportRetryCannotExpandAReplacementFolder(t *testing.T) {
	a, path, retry := failedRecursiveEncryption(t)
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "unselected"), []byte("unrelated"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() {
		test.Tap(retry)
		if err := a.SwitchLanguage("ru"); err != nil {
			t.Error(err)
		}
		if hasSelectedInput(a.State.UISnapshot()) || a.State.IsScanning() ||
			!strings.Contains(a.statusLabel.text, "Выбранный файл изменился") {
			t.Errorf("replacement must stop reselection with a localized status: %q", a.statusLabel.text)
		}
	})
}

func TestRecursiveReportRetryRejectsReplacedInputAndStaleAction(t *testing.T) {
	a, path, retry := failedRecursiveEncryption(t)
	fyne.DoAndWait(func() { test.Tap(retry) })
	drainOperationFinalizer(t, a)
	if snap := a.State.UISnapshot(); !snap.Recursively || !snap.EncryptSelectionOnly || a.State.Snapshot().Delete || snap.CanStart() {
		t.Fatal("single retry lost encryption-only intent or inherited deletion/credential authority")
	}
	if err := os.Remove(path + ".pcv"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	fyne.DoAndWait(func() {
		a.passwordEntry.SetText("second pass")
		a.cPasswordEntry.SetText("second pass")
		test.Tap(a.startButton)
	})
	drainOperationFinalizer(t, a)
	if snap := a.State.UISnapshot(); snap.Status.Kind != app.StatusRecursiveFailedAll {
		t.Fatalf("replacement must fail selection: %+v", snap.Status)
	}
	if _, err := os.Lstat(path + ".pcv"); !os.IsNotExist(err) {
		t.Fatalf("retry processed a replacement: %v", err)
	}
	fyne.DoAndWait(func() {
		a.resetUI()
		test.Tap(retry)
	})
	if hasSelectedInput(a.State.UISnapshot()) {
		t.Error("stale retry restored retired inputs")
	}
}

func TestRecursiveReportPagesRemovedInputsWithoutExposingPaths(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	root := t.TempDir()
	names := make([]string, 1024)
	for i := range names {
		names[i] = filepath.Join(root, fmt.Sprintf("missing-%04d.txt", i))
	}
	fyne.DoAndWait(func() {
		a.State.Mode = "encrypt"
		a.State.Recursively = true
		a.State.AllFiles = names
		a.State.Password = "private test credential"
		a.startWork()
	})
	drainOperationFinalizer(t, a)
	fyne.DoAndWait(func() {
		first := pcv3RenderedText(a.pcv3Container)
		if !strings.Contains(first, "missing-0000.txt") || !strings.Contains(first, "1024") ||
			strings.Contains(first, root) || strings.Contains(first, "private test credential") ||
			strings.Contains(first, "missing-1023.txt") {
			t.Error("large report did not render a bounded first page with aggregate status")
		}
		next := findPCV3Button(a.pcv3Container, "Next")
		if next == nil {
			t.Error("later failures cannot be inspected")
			return
		}
		test.Tap(next)
		second := pcv3RenderedText(a.pcv3Container)
		if strings.Contains(second, "missing-0000.txt") || !strings.Contains(second, "missing-") {
			t.Error("next page did not replace the first page")
		}
		previous := findPCV3Button(a.pcv3Container, "Previous")
		if previous == nil {
			t.Error("cannot return to earlier failures")
			return
		}
		test.Tap(previous)
		if pcv3RenderedText(a.pcv3Container) != first {
			t.Error("previous page did not restore the affected filenames and reasons")
		}
	})
}

func TestRecursiveReportDistinguishesNamesAcrossUnrelatedRoots(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	root := string(filepath.Separator)
	paths := []string{
		filepath.Join(root, "tmp", "shared", "same.txt"),
		filepath.Join(root, "home", "shared", "same.txt"),
		filepath.Join(root, "tmp", "line\nFile saved."),
	}
	report := newRecursiveReport(app.Snapshot{InputFiles: paths}, app.RecursiveSnapshot{})
	fyne.DoAndWait(func() {
		text := pcv3RenderedText(a.buildRecursiveReport(report))
		if !strings.Contains(text, "tmp/shared/same.txt") || !strings.Contains(text, "home/shared/same.txt") ||
			strings.Contains(text, "/tmp/shared/") || strings.Contains(text, "/home/shared/") ||
			strings.Contains(text, "line\nFile saved.") {
			t.Errorf("report names must remain distinct and confined to their own row: %q", text)
		}
	})
}
