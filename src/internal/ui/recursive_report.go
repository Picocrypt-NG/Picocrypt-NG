package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// Keep only file identities, closed outcomes and non-secret settings. Neither
// raw errors nor live operation results belong in the per-file report.
type recursiveReport struct {
	items    []recursiveFile
	settings app.RecursiveSnapshot
	summary  app.StatusMessage
	root     string
	failed   int
	retry    bool
	offset   int
	restart  bool
}

type recursiveFile struct {
	path     string
	identity fileops.ZIPInputIdentity
	status   recursiveFileStatus
	detail   *pcv3operation.Presentation
}

type recursiveFileStatus uint8

const (
	recursiveNotStarted recursiveFileStatus = iota
	recursiveInputFailed
	recursiveOutputExists
	recursiveFailed
	recursiveAuthFailed
	recursiveCancelled
	recursiveUnverified
	recursiveDeleteFailed
	recursiveSaved
	recursiveSavedWithWarning
)

func newRecursiveReport(selection app.Snapshot, saved app.RecursiveSnapshot) *recursiveReport {
	report := &recursiveReport{
		items: make([]recursiveFile, len(selection.InputFiles)),
		settings: app.RecursiveSnapshot{
			EncryptOnly: saved.EncryptOnly, RecursiveD1: saved.RecursiveD1, RecursiveGroup: saved.RecursiveGroup,
			AutoUnzip: saved.AutoUnzip, SameLevel: saved.SameLevel, VerifyRestored: saved.VerifyRestored,
			Paranoid: saved.Paranoid, ReedSolomon: saved.ReedSolomon, Deniability: saved.Deniability,
			Split: saved.Split, SplitSize: saved.SplitSize, SplitSelected: saved.SplitSelected,
		},
	}
	for i, path := range selection.InputFiles {
		if i == 0 {
			report.root = filepath.Dir(path)
		}
		for report.root != "" && !strings.HasPrefix(path, report.root+string(filepath.Separator)) {
			parent := filepath.Dir(report.root)
			if parent == report.root {
				report.root = ""
				break
			}
			report.root = parent
		}
		report.items[i].path = path
		if len(selection.InputIdentities) == len(selection.InputFiles) {
			report.items[i].identity = selection.InputIdentities[i]
		}
	}
	return report
}

func (item *recursiveFile) record(result operationResult) {
	var auth *header.AuthError
	switch {
	case result.completed && result.err == nil:
		item.status = recursiveSaved
		if result.kept {
			item.status = recursiveUnverified
		} else if result.deleteFailed {
			item.status = recursiveDeleteFailed
		}
	case errors.Is(result.err, errRecursiveOutputExists):
		item.status = recursiveOutputExists
	case result.pcv3 != nil:
		item.status = recursiveFailed
		presentation := result.pcv3.Presentation()
		item.detail = &presentation
	case result.cancelled:
		item.status = recursiveCancelled
	case errors.As(result.err, &auth):
		item.status = recursiveAuthFailed
	default:
		item.status = recursiveFailed
	}
}

// A restart applies to the whole process, even if a different member supplies
// the publication status or a plain refusal is discarded.
func (report *recursiveReport) observeResourceCause(cause string) {
	if cause == pcv3operation.WorkspaceRestartRequired {
		report.restart = true
	}
}

func (report *recursiveReport) finish(result operationResult) {
	report.observeResourceCause(result.pcv3.ResourceCause()) // Also covers grouped writes.
	report.summary = recursiveOperationStatus(result)
	report.failed = result.failed
	if result.cancelled || result.kept || result.deleteFailed || result.legacyOutputCleanupWarning || result.failed == 0 {
		return
	}
	// Put failures first so they remain visible even after thousands of successes.
	sort.SliceStable(report.items, func(i, j int) bool {
		return report.items[i].status != recursiveSaved && report.items[j].status == recursiveSaved
	})
	if report.restart {
		return
	}
	seen := make(map[string]bool, len(report.items))
	eligible := false
	for _, item := range report.items {
		if seen[item.path] {
			return // An overlapping selection may already have processed this file.
		}
		seen[item.path] = true
		if item.status == recursiveSaved {
			continue
		}
		if item.identity.ReadPath() == "" || (report.settings.RecursiveGroup && item.status == recursiveInputFailed) {
			return
		}
		if report.settings.RecursiveGroup && item.status == recursiveOutputExists {
			continue
		}
		eligible = true
		if item.status == recursiveOutputExists || (report.settings.RecursiveGroup && item.status == recursiveNotStarted) {
			continue
		}
		// Never infer a safe retry from a generic error. In particular a
		// legacy extraction can fail after publishing the archive.
		if item.detail == nil || len(item.detail.Warnings()) != 0 {
			return
		}
		switch item.detail.CompletionClass() {
		case pcv3operation.CompletionRefused, pcv3operation.CompletionNoOutput:
		default:
			return
		}
	}
	report.retry = eligible
}

// Rebuild the warning and totals together when the user changes languages.
func recursiveWarningTitle(title string, presentation pcv3operation.Presentation, summary app.StatusMessage, snap app.UISnapshot) string {
	switch presentation.CompletionClass() {
	case pcv3operation.CompletionDurabilityUncertain, pcv3operation.CompletionPublicationIndeterminate:
		title = pcv3PublicationCopy(presentation).Title
	case pcv3operation.CompletionWarning:
		if pcv3CleanupIncomplete(presentation) {
			title = tr("pcv3.warning.cleanup_title", "Cleanup could not be confirmed")
		} else if pcv3CleanupFromPresentation(presentation).durabilityUncertain {
			title = tr("pcv3.warning.cleanup_durability_title", "Cleanup may not persist after a power loss")
		}
	}
	return title + "\n" + renderStatus(summary, snap)
}

func (item recursiveFile) description() string {
	switch item.status {
	case recursiveNotStarted:
		return tr("batch.not_started", "Not processed")
	case recursiveInputFailed:
		return tr("batch.input_failed", "Could not open or identify this file")
	case recursiveSaved:
		return tr("pcv3.publication.durable.body", "File saved.")
	case recursiveDeleteFailed:
		return tr("batch.delete_failed", "File saved. Could not delete the original.")
	case recursiveUnverified:
		return tr("status.kept_output_unverified", "Integrity check failed; kept output is unverified and may be corrupted")
	case recursiveCancelled:
		return cancelledOperationStatus()
	case recursiveAuthFailed:
		return tr("pcv3.outcome.authentication_failed.title", "Authentication failed")
	}
	detail := item.detail
	title := ""
	switch {
	case item.status == recursiveOutputExists || (detail != nil && detail.PublicationCode() == pcv3publication.CodeDestinationExists):
		title = tr("batch.output_exists", "Output already exists")
	case detail != nil && detail.PublicationAttempted():
		publication := pcv3PublicationCopy(*detail)
		title = publication.Title
		if detail.PublicationState() == pcv3publication.StatePublishedDurable {
			title = publication.Body
		}
		if detail.Outcome() == pcv3operation.OutcomeOperationFailed &&
			(detail.PublicationState() == pcv3publication.StatePublishedDurable ||
				detail.PublicationState() == pcv3publication.StatePublishedDurabilityUncertain) {
			title += " " + pcv3OutcomeCopy(*detail).Title
		}
	case detail != nil:
		title = pcv3OutcomeCopy(*detail).Title
	}
	if title == "" {
		title = tr("pcv3.outcome.generic.title", "Operation failed")
	}
	messages := []string{title}
	if detail != nil {
		for _, warning := range detail.Warnings() {
			messages = append(messages, pcv3WarningText(warning))
		}
	}
	return strings.Join(messages, " ")
}

func (a *App) retryRecursiveFiles(report *recursiveReport) {
	snap := a.State.UISnapshot()
	if a.recursiveReport != report || !report.retry || a.workers.isStopping() || snap.Working || snap.Scanning ||
		snap.PCV3CleanupIncomplete || snap.PCV3CleanupDurabilityUncertain {
		return
	}
	var paths []string
	var identities []fileops.ZIPInputIdentity
	for _, item := range report.items {
		if item.status != recursiveSaved && (!report.settings.RecursiveGroup || item.status != recursiveOutputExists) {
			paths = append(paths, item.path)
			identities = append(identities, item.identity)
		}
	}
	intent := StartupAuto
	if report.settings.EncryptOnly {
		intent = StartupEncrypt
	}
	if !a.applyDropSelection(paths, intent, identities) {
		return
	}
	a.State.Recursively = true
	a.State.ApplyRecursiveSelection(report.settings)
	a.refreshAdvanced()
	a.refreshRecursiveCredentialUI()
}

func (a *App) buildRecursiveReport(report *recursiveReport) fyne.CanvasObject {
	const pageSize = 8
	content := container.NewVBox()
	if snap := a.State.UISnapshot(); report.retry && !snap.PCV3CleanupIncomplete && !snap.PCV3CleanupDurabilityUncertain {
		label := tr("batch.retry", "Retry failed files")
		if report.settings.RecursiveGroup {
			label = tr("batch.group_retry", "Select failed and unfinished files")
		}
		content.Add(widget.NewButton(label, func() {
			a.retryRecursiveFiles(report)
		}))
	} else if report.failed != 0 {
		content.Add(wrappedPCV3Label(tr("batch.retry_unavailable", "Retry unavailable. Some files cannot be retried safely. Review the results before continuing.")))
	}
	end := min(report.offset+pageSize, len(report.items))
	if len(report.items) > pageSize {
		move := func(offset int) {
			if a.recursiveReport == report && offset >= 0 && offset < len(report.items) {
				report.offset = offset
				a.updateUIState()
				a.mainScroll.ScrollToTop()
			}
		}
		back := widget.NewButton(tr("batch.previous", "Previous"), func() { move(report.offset - pageSize) })
		next := widget.NewButton(tr("batch.next", "Next"), func() { move(report.offset + pageSize) })
		setWidgetDisabled(back, report.offset == 0)
		setWidgetDisabled(next, end == len(report.items))
		count := widget.NewLabel(tr("batch.page", "{{.First}}–{{.Last}} of {{.Total}}", map[string]any{
			"First": report.offset + 1, "Last": end, "Total": len(report.items),
		}))
		content.Add(container.NewBorder(nil, nil, back, next, count))
	}
	for _, item := range report.items[report.offset:end] {
		var name string
		if report.root != "" {
			name = filepath.ToSlash(strings.TrimPrefix(item.path, report.root+string(filepath.Separator)))
		} else {
			// Different root directories can contain identical suffixes. Keep
			// the distinguishing components and label separate volumes.
			volume := filepath.VolumeName(item.path)
			name = strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(item.path, volume)), "/")
			if volume != "" {
				name = "[" + filepath.ToSlash(volume) + "] " + name
			}
		}
		// Quote control characters so filenames cannot add fake result rows.
		content.Add(wrappedPCV3Label(fmt.Sprintf("%q — %s", name, item.description())))
	}
	return content
}
