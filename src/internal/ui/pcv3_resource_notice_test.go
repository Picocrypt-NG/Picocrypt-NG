package ui

import (
	"Picocrypt-NG/internal/pcv3operation"
	"strings"
	"testing"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/widget"
)

func TestPCV3FailedWorkspaceReleaseDoesNotSuggestInProcessRetry(t *testing.T) {
	resetLocalizationForTest(t)
	text := pcv3ResourceRecheckText(pcv3operation.DiagnosticResourceUnknown, pcv3operation.WorkspaceRestartRequired)
	if !strings.Contains(text, "Restart Picocrypt NG") || text == pcv3ResourceRecheckText(pcv3operation.DiagnosticNone, "") {
		t.Fatal("an unconfirmed release must require a restart")
	}
}

func TestPCV3ResourceNoticeOffersCheckAndCopiesOnlySupportMetadata(t *testing.T) {
	resetLocalizationForTest(t)
	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	a.Version = "test-version"
	const sample = "private password sentinel"
	var retry, copyButton *widget.Button
	var view fyne.CanvasObject
	fyne.DoAndWait(func() {
		a.passwordEntry.SetText(sample)
		a.State.InputFile = "/private/selected.pcv"
		a.State.OutputFile = "/private/destination"
		a.State.Keyfiles = []string{"/private/keyfile"}
		presentation := pcv3TerminalPresentation(pcv3operation.DiagnosticResourceUnknown)
		a.State.SetPCV3Result(presentation)
		view = a.buildPCV3ResultView(presentation, nil)
		retry = findPCV3Button(view, "Check again")
		copyButton = findPCV3Button(view, "Copy diagnostics")
		if retry == nil || copyButton == nil {
			t.Error("resource refusal needs a fresh check and a way to copy diagnostics")
			return
		}
		copyButton.OnTapped()
		copied := a.fyneApp.Clipboard().Content()
		if !strings.Contains(copied, "Picocrypt NG test-version") ||
			!strings.Contains(copied, "resource-unknown") || strings.Contains(copied, "Latest resource check:") ||
			strings.Contains(copied, "/private/") || strings.Contains(copied, sample) {
			t.Errorf("clipboard content is missing support metadata or includes operation data: %q", copied)
		}
		retry.OnTapped()
		if !retry.Disabled() {
			t.Error("resource button remains active while rechecking")
		}
		if a.State.UISnapshot().Working {
			t.Error("resource recheck started a file operation")
		}
	})
	a.workers.wait()
	fyne.DoAndWait(func() {
		if retry != nil && retry.Disabled() {
			t.Error("the resource button wasn't re-enabled after the check")
		}
		if a.State.UISnapshot().PCV3Result.Diagnostic() != pcv3operation.DiagnosticResourceUnknown {
			t.Error("recheck replaced the diagnostic from the finished operation")
		}
		if copyButton != nil {
			copyButton.OnTapped()
			copied := a.fyneApp.Clipboard().Content()
			if !strings.Contains(copied, "Original resource check: resource-unknown") ||
				!strings.Contains(copied, "Latest resource check: ") ||
				strings.Contains(copied, "/private/") || strings.Contains(copied, sample) {
				t.Errorf("resource report after recheck did not distinguish original and latest checks: %q", copied)
			}
			matched := false
			for diagnostic, code := range map[pcv3operation.Diagnostic]string{
				pcv3operation.DiagnosticNone:                 "passed",
				pcv3operation.DiagnosticResourceBusy:         "resource-busy",
				pcv3operation.DiagnosticResourceUnknown:      "resource-unknown",
				pcv3operation.DiagnosticResourceInsufficient: "resource-insufficient",
				pcv3operation.DiagnosticCancellation:         "cancelled",
			} {
				if canvasTreeContainsLabelWithText(view, pcv3ResourceRecheckText(diagnostic, "")) &&
					strings.Contains(copied, "Latest resource check: "+code) {
					matched = true
				}
			}
			if !matched {
				t.Error("copied diagnostic does not match the visible result of Check again")
			}
			a.State.SetPCV3Result(pcv3operation.Presentation{})
			a.fyneApp.Clipboard().SetContent("current clipboard")
			copyButton.OnTapped()
			if got := a.fyneApp.Clipboard().Content(); got != "current clipboard" {
				t.Error("a closed result could still change the clipboard")
			}
		}
	})
}
