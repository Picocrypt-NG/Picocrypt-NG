package ui

import (
	"Picocrypt-NG/internal/pcv3operation"
	"context"
	"fmt"
	"runtime"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

func (a *App) workspaceRestartRequired(cause string) bool {
	return cause == pcv3operation.WorkspaceRestartRequired || (a.recursiveReport != nil && a.recursiveReport.restart)
}

func (a *App) pcv3ResourceNotice(diagnostic pcv3operation.Diagnostic, cause string, result *pcv3operation.Result) fyne.CanvasObject {
	restart := a.workspaceRestartRequired(cause) || a.resourceRestartReport != ""
	if diagnostic != pcv3operation.DiagnosticResourceUnknown && diagnostic != pcv3operation.DiagnosticResourceInsufficient {
		// A cancellation or a saved archive with failed readback keeps its
		// own outcome. The process still cannot start another derivation.
		if restart {
			return wrappedPCV3Label(workspaceRestartText())
		}
		return nil
	}
	generation := a.operationGeneration.Load()
	current := func() bool {
		return !a.workers.isStopping() && generation == a.operationGeneration.Load() &&
			result == a.pcv3Result && a.State.UISnapshot().PCV3Result.Diagnostic() == diagnostic
	}

	status := wrappedPCV3Label("")
	status.Hide()
	latestReport := a.resourceRestartReport
	recheck := widget.NewButton(tr("pcv3.resource.recheck", "Check again"), nil)
	recheck.OnTapped = func() {
		if !current() || recheck.Disabled() || a.resourceRestartReport != "" {
			return
		}
		reservation, ok := a.workers.reserve()
		if !ok {
			return
		}
		recheck.Disable()
		status.SetText(pcv3ProgressText(pcv3operation.StatusCheckingResources))
		status.Show()
		reservation.launch(func(ctx context.Context) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			check := a.resourceCheck
			if check == nil {
				check = pcv3operation.CheckResources
			}
			checked, cause := check(ctx)
			if a.workers.isStopping() {
				return
			}
			fyne.Do(func() {
				if current() && a.resourceRestartReport == "" {
					status.SetText(pcv3ResourceRecheckText(checked, cause))
					latestReport = "\nLatest resource check: " + resourceCheckCode(checked)
					if cause != "" {
						latestReport += "\nLatest cause: " + cause
					}
					if cause == pcv3operation.WorkspaceRestartRequired {
						// Failed release blocks this process even after a language change.
						a.resourceRestartReport = latestReport
						recheck.Hide()
						a.updateUIState()
					} else {
						recheck.Enable()
					}
				}
			})
		})
	}
	copyButton := widget.NewButton(tr("pcv3.resource.copy_diagnostics", "Copy diagnostics"), func() {
		if !current() || a.fyneApp == nil {
			return
		}
		report := fmt.Sprintf("Picocrypt NG %s\nPlatform: %s/%s\nOriginal resource check: %s",
			a.Version, runtime.GOOS, runtime.GOARCH, resourceCheckCode(diagnostic))
		if version := resourceOSVersion(); version != "" {
			report += "\nOS release: " + version
		}
		if cause != "" {
			report += "\nOriginal cause: " + cause
		}
		a.fyneApp.Clipboard().SetContent(report + latestReport)
	})
	if restart {
		status.SetText(workspaceRestartText())
		status.Show()
		return container.NewVBox(status, copyButton)
	}
	return container.NewVBox(status, recheck, copyButton)
}

func resourceCheckCode(diagnostic pcv3operation.Diagnostic) string {
	switch diagnostic {
	case pcv3operation.DiagnosticNone:
		return "passed"
	case pcv3operation.DiagnosticResourceInsufficient:
		return "resource-insufficient"
	case pcv3operation.DiagnosticResourceBusy:
		return "resource-busy"
	case pcv3operation.DiagnosticCancellation:
		return "cancelled"
	default:
		return "resource-unknown"
	}
}

func workspaceRestartText() string {
	return tr("pcv3.resource.restart", "Memory release could not be confirmed. Restart Picocrypt NG before trying again.")
}

func pcv3ResourceRecheckText(diagnostic pcv3operation.Diagnostic, cause string) string {
	if cause == pcv3operation.WorkspaceRestartRequired {
		return workspaceRestartText()
	}
	switch diagnostic {
	case pcv3operation.DiagnosticNone:
		return tr("pcv3.resource.recheck_ready", "The current memory check passed. Close this result and start the operation again.")
	case pcv3operation.DiagnosticResourceInsufficient:
		return tr("pcv3.resource.recheck_insufficient", "There is still too little available memory. Close other apps and check again.")
	case pcv3operation.DiagnosticResourceBusy:
		return tr("pcv3.resource.recheck_busy", "Another operation is using the key derivation checks. Try again when it finishes.")
	default:
		return tr("pcv3.resource.recheck_unknown", "Available memory could not be verified. Copy the diagnostics to report the problem.")
	}
}

// Keep only the numeric release prefix. Kernel build labels can include
// local configuration names and are unnecessary in a support report.
func numericOSRelease(version string) string {
	for i := 0; i < len(version) && i < 32; i++ {
		b := version[i]
		if b != '.' && (b < '0' || b > '9') {
			return version[:i]
		}
	}
	return version[:min(len(version), 32)]
}
