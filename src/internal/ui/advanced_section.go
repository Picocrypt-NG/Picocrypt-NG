// Package ui provides the Picocrypt NG graphical user interface using Fyne.
package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/pcv3operation"
	"path/filepath"
	"reflect"
	"strings"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	ttwidget "github.com/dweymouth/fyne-tooltip/widget"
)

// updateAdvancedSection updates the advanced options based on mode.
func (a *App) updateAdvancedSection() {
	// Use mobile-specific advanced section on mobile
	if isMobile() {
		a.updateMobileAdvancedSection()
		return
	}

	a.advancedContainer.RemoveAll()
	a.advancedToggleBtn = nil
	a.advancedDetail = nil
	a.pcv3FormatButton = nil
	a.recursiveD1Check = nil
	a.recursiveGroupCheck = nil

	snap := a.State.UISnapshot()
	if snap.PCV3Route != app.PCV3RouteNone && snap.PCV3Route != app.PCV3RouteReady {
		if a.advancedLabel != nil {
			a.advancedLabel.Hide()
		}
		a.advancedContainer.Refresh()
		return
	}
	if snap.PCV3Route == app.PCV3RouteReady {
		if a.advancedLabel != nil {
			a.advancedLabel.Show()
		}
		a.buildDesktopAdvancedDisclosure(a.buildPCV3Options(snap), snap.PCV3Action != app.PCV3ActionNone && snap.PCV3Action != app.PCV3ActionDecrypt)
		a.updateAdvancedDisableState()
		a.advancedContainer.Refresh()
		return
	}

	switch operationUISnapshot(snap).Mode {
	case "":
		// Initial state - no files selected, hide advanced section entirely
		if a.advancedLabel != nil {
			a.advancedLabel.Hide()
		}
	case "encrypt":
		if a.advancedLabel != nil {
			a.advancedLabel.Show()
		}
		a.buildDesktopAdvancedDisclosure(a.buildAdvancedDetailContent("encrypt"), a.advancedShouldAutoOpen())
	case "decrypt":
		if a.advancedLabel != nil {
			a.advancedLabel.Show()
		}
		a.buildDesktopAdvancedDisclosure(a.buildAdvancedDetailContent("decrypt"), a.advancedShouldAutoOpen())
	}

	// IMPORTANT: Newly rebuilt controls must immediately reflect the current
	// snapshot-driven disable state so a section refresh cannot leave stale
	// enabled/disabled widgets behind.
	a.updateAdvancedDisableState()

	a.advancedContainer.Refresh()
}

func (a *App) advancedShouldAutoOpen() bool {
	switch a.State.Mode {
	case "encrypt":
		return a.State.Paranoid || a.State.Compress || a.State.ReedSolomon ||
			a.State.Delete || a.State.Deniability || a.State.Recursively ||
			a.State.Split || a.State.SplitSize != ""
	case "decrypt":
		return a.State.Keep || a.State.VerifyFirst || a.State.Delete ||
			a.State.AutoUnzip || a.State.SameLevel
	default:
		return false
	}
}

func (a *App) buildAdvancedDetailContent(mode string) fyne.CanvasObject {
	options := container.NewVBox()
	snap := a.State.UISnapshot()
	if recursiveD1Selected(snap) {
		a.buildRecursiveControls()
		options.Add(a.recursivelyCheck)
		options.Add(a.recursiveD1Check)
		options.Add(a.buildArchiveOptions())
		return options
	}
	if snap.InputFile != "" && snap.OnlyFileCount == 1 && snap.OnlyFolderCount == 0 {
		d1 := widget.NewButton(tr("pcv3.format.d1_action", "Open as PCV3 D1"), a.selectPCV3D1)
		d1.Importance = widget.LowImportance
		options.Add(d1)
	}
	switch mode {
	case "decrypt":
		a.buildDecryptOptionsInto(options)
	default:
		a.buildEncryptOptionsInto(options)
	}

	return options
}

func (a *App) selectPCV3D1() {
	if a.State.SelectPCV3D1() {
		switch a.State.UISnapshot().Status.Kind {
		case app.StatusDropHeaderMayBeDeniable, app.StatusDropHeaderDamaged:
			a.State.SetReadyStatus()
		}
		a.State.SetPCV3Intent(app.PCV3ActionDecrypt, app.PCV3FactorPolicyUnset, app.PCV3KeyfileOrderUnset)
		a.advancedOverridden = false
		a.refreshAdvanced()
		a.updateUIState()
		if a.mainScroll != nil {
			a.mainScroll.ScrollToTop()
		}
	}
}

func (a *App) buildPCV3Options(snap app.UISnapshot) fyne.CanvasObject {
	format := tr("pcv3.format.normal", "Normal PCV3")
	if snap.PCV3Format == app.PCV3FormatD1 {
		format = tr("pcv3.format.d1", "PCV3 D1")
	}
	actions := []struct {
		label string
		value app.PCV3Action
	}{
		{tr("pcv3.action.decrypt", "Decrypt"), app.PCV3ActionDecrypt},
		{tr("pcv3.action.recovery", "Recover"), app.PCV3ActionRecovery},
		{tr("pcv3.action.force", "Force recovery"), app.PCV3ActionForce},
		{tr("pcv3.action.force_unverified", "Unverified recovery"), app.PCV3ActionForceUnverified},
	}
	labels := make([]string, len(actions))
	for index, action := range actions {
		labels[index] = action.label
	}
	a.pcv3ActionSelect = widget.NewSelect(labels, func(selected string) {
		for _, action := range actions {
			if action.label == selected {
				current := a.State.UISnapshot()
				a.State.SetPCV3Intent(action.value, current.PCV3Factor, current.PCV3Order)
				a.updateUIState()
				return
			}
		}
	})
	for _, action := range actions {
		if action.value == snap.PCV3Action {
			a.pcv3ActionSelect.Selected = action.label
		}
	}
	var formatControl fyne.CanvasObject = widget.NewLabel(format)
	if snap.PCV3Format == app.PCV3FormatNormal {
		a.pcv3FormatButton = widget.NewButtonWithIcon(format, theme.MenuDropDownIcon(), func() {
			ticket, _, ready := a.State.PCV3ReadyOutputSelection()
			if !ready {
				return
			}
			menu := fyne.NewMenu("", fyne.NewMenuItem(tr("pcv3.format.d1_action", "Open as PCV3 D1"), func() {
				if a.State.IsPCV3ReadyOutputSelection(ticket) {
					a.selectPCV3D1()
				}
			}))
			widget.ShowPopUpMenuAtRelativePosition(menu, a.Window.Canvas(), fyne.NewPos(0, a.pcv3FormatButton.Size().Height), a.pcv3FormatButton)
		})
		a.pcv3FormatButton.Importance = widget.LowImportance
		a.pcv3FormatButton.Alignment = widget.ButtonAlignLeading
		a.pcv3FormatButton.IconPlacement = widget.ButtonIconTrailingText
		formatControl = a.pcv3FormatButton
	}
	content := container.NewVBox(
		formatControl,
		widget.NewLabel(tr("pcv3.action.label", "Operation")),
		a.pcv3ActionSelect,
		a.buildArchiveOptions(),
	)
	profiles := []struct {
		label string
		value pcv3operation.Suite
	}{
		{tr("pcv3.d1_suite.auto", "Detect automatically"), 0},
		{tr("pcv3.d1_suite.standard", "Standard"), pcv3operation.SuiteStandard},
		{tr("advanced.paranoid.label", "Paranoid mode"), pcv3operation.SuiteParanoid},
	}
	profileLabels := make([]string, len(profiles))
	for index, profile := range profiles {
		profileLabels[index] = profile.label
	}
	a.pcv3D1SuiteSelect = widget.NewSelect(profileLabels, func(selected string) {
		for _, profile := range profiles {
			if profile.label == selected {
				a.State.SetPCV3D1SuiteHint(profile.value)
				return
			}
		}
	})
	a.pcv3D1SuiteSelect.Selected = profileLabels[0]
	for _, profile := range profiles {
		if profile.value == snap.PCV3D1SuiteHint {
			a.pcv3D1SuiteSelect.Selected = profile.label
		}
	}
	a.pcv3D1SuiteControl = container.NewVBox(
		widget.NewLabel(tr("pcv3.d1_suite.label", "D1 recovery profile")),
		a.pcv3D1SuiteSelect,
	)
	if snap.PCV3Format != app.PCV3FormatD1 || snap.PCV3Action != app.PCV3ActionForceUnverified {
		a.pcv3D1SuiteControl.Hide()
	}
	content.Add(a.pcv3D1SuiteControl)
	return content
}

func (a *App) buildDesktopAdvancedDisclosure(detail fyne.CanvasObject, autoOpen bool) {
	open := autoOpen
	if a.advancedOverridden {
		open = a.advancedOpen
	} else {
		a.advancedOpen = autoOpen
	}

	a.advancedDetail = detail
	a.advancedToggleBtn = widget.NewButtonWithIcon(tr("advanced.title", "Advanced"), advancedDisclosureIcon(open), func() {
		a.advancedOverridden = true
		a.setAdvancedDisclosureOpen(!a.advancedOpen)
	})
	a.advancedToggleBtn.Alignment = widget.ButtonAlignLeading
	a.advancedToggleBtn.IconPlacement = widget.ButtonIconLeadingText
	a.advancedToggleBtn.Importance = widget.LowImportance
	if !open {
		detail.Hide()
	}
	a.advancedContainer.Add(a.advancedToggleBtn)
	a.advancedContainer.Add(detail)
}

func advancedDisclosureIcon(open bool) fyne.Resource {
	if open {
		return theme.MenuDropUpIcon()
	}
	return theme.MenuDropDownIcon()
}

func (a *App) refreshAdvancedDisclosureButton() {
	if a.advancedToggleBtn == nil {
		return
	}
	a.advancedToggleBtn.SetText(tr("advanced.title", "Advanced"))
	a.advancedToggleBtn.SetIcon(advancedDisclosureIcon(a.advancedOpen))
}

func (a *App) setAdvancedDisclosureOpen(open bool) {
	a.advancedOpen = open
	if a.advancedDetail != nil {
		if open {
			a.advancedDetail.Show()
		} else {
			a.advancedDetail.Hide()
		}
	}
	a.refreshAdvancedDisclosureButton()
	if a.advancedContainer != nil {
		a.advancedContainer.Refresh()
	}
	if a.mainScroll != nil {
		a.mainScroll.Refresh()
	}
}

func adaptiveAdvancedOptionPair(left, right fyne.CanvasObject) fyne.CanvasObject {
	pair := container.NewGridWithColumns(2, left, right)
	if pair.MinSize().Width > desktopContentWidth() {
		return container.NewVBox(left, right)
	}
	return pair
}

func (a *App) buildEncryptOptionsInto(target *fyne.Container) {
	if target == nil {
		return
	}

	a.paranoidCheck = ttwidget.NewCheck(tr("advanced.paranoid.label", "Paranoid mode"), func(checked bool) {
		a.State.Paranoid = checked
	})
	a.paranoidCheck.SetToolTip(tr("advanced.paranoid.tooltip", "Adds Serpent encryption; uses HMAC-SHA3."))
	a.paranoidCheck.SetChecked(a.State.Paranoid)

	a.compressCheck = ttwidget.NewCheck(tr("advanced.compress.label", "Compress files"), func(checked bool) {
		a.State.Compress = checked
		// Auto-toggle .zip suffix in output filename
		a.updateOutputFileForCompress(checked)
	})
	a.compressCheck.SetToolTip(tr("advanced.compress.tooltip", "Compress before encrypting"))
	a.compressCheck.SetChecked(a.State.Compress)

	row1 := adaptiveAdvancedOptionPair(a.paranoidCheck, a.compressCheck)

	a.reedSolomonCheck = ttwidget.NewCheck(tr("advanced.reed_solomon.label", "Reed-Solomon"), func(checked bool) {
		a.State.ReedSolomon = checked
	})
	a.reedSolomonCheck.SetToolTip(tr("advanced.reed_solomon.tooltip", "Helps repair limited damage; increases file size."))
	a.reedSolomonCheck.SetChecked(a.State.ReedSolomon)

	a.deleteCheck = ttwidget.NewCheck(tr("advanced.delete_files.label", "Delete files"), func(checked bool) {
		a.State.Delete = checked
		a.updateAdvancedDisableState()
	})
	a.deleteCheck.SetToolTip(tr("advanced.delete_files.tooltip", "Delete source files after encryption"))
	a.deleteCheck.SetChecked(a.State.Delete)

	row2 := adaptiveAdvancedOptionPair(a.reedSolomonCheck, a.deleteCheck)

	a.deniabilityCheck = ttwidget.NewCheck(tr("advanced.deniability.label", "Deniability"), a.onDeniabilityChanged)
	a.deniabilityCheck.SetToolTip(tr("advanced.deniability.pcv3_tooltip", "Hides the format header. Container name and size remain visible."))
	a.deniabilityCheck.SetChecked(a.State.Deniability)

	a.buildRecursiveControls()

	row3 := adaptiveAdvancedOptionPair(a.deniabilityCheck, a.recursivelyCheck)

	a.splitCheck = ttwidget.NewCheck(tr("advanced.split.label", "Split:"), func(checked bool) {
		a.State.Split = checked
		a.updateUIState() // Update status to show increased disk space requirement
	})
	a.splitCheck.SetToolTip(tr("advanced.split.tooltip", "Split output into parts"))
	a.splitCheck.SetChecked(a.State.Split)

	a.splitSizeEntry = widget.NewEntry()
	a.splitSizeEntry.OnSubmitted = a.onDesktopEntrySubmitted
	a.splitSizeEntry.SetPlaceHolder(tr("advanced.split.size_placeholder", "Size"))
	a.splitSizeEntry.SetText(a.State.SplitSize)
	a.splitSizeEntry.OnChanged = func(text string) {
		a.State.SplitSize = text
		a.State.Split = text != ""
		if a.splitCheck != nil {
			a.splitCheck.SetChecked(a.State.Split)
		}
		a.updateUIState() // Update status to show increased disk space requirement
	}

	a.splitUnitSelect = widget.NewSelect(localizedSplitUnits(a.State.SplitUnits), func(selected string) {
		for i, unit := range a.State.SplitUnits {
			if localizedSplitUnit(unit) == selected {
				// #nosec G115 -- i is bounded by SplitUnits length (5 items: KiB, MiB, GiB, TiB, Total)
				a.State.SplitSelected = int32(i)
				break
			}
		}
	})
	a.splitUnitSelect.SetSelectedIndex(int(a.State.SplitSelected))

	splitRow := container.NewBorder(
		nil, nil,
		a.splitCheck,
		a.splitUnitSelect,
		a.scrollFormOver(a.splitSizeEntry),
	)

	target.Add(row1)
	target.Add(row2)
	target.Add(row3)
	target.Add(a.recursiveD1Check)
	a.recursiveGroupCheck = ttwidget.NewCheck(tr("advanced.recursive_group.label", "Encrypt as a Normal group"), func(checked bool) {
		if a.State.UISnapshot().RecursiveGroup == checked || !a.State.SetRecursiveGroup(checked) {
			return
		}
		a.refreshAdvanced()
		a.refreshRecursiveCredentialUI()
	})
	a.recursiveGroupCheck.SetChecked(a.State.UISnapshot().RecursiveGroup)
	target.Add(a.recursiveGroupCheck)
	if a.State.UISnapshot().RecursiveGroup {
		target.Add(wrappedPCV3Label(tr("advanced.recursive_group.notice", "Requires Picocrypt NG 3.1. One key derivation speeds up encryption. A shared salt links the files. Exposure of the group key affects every file. Each file opens separately and cannot prove the group is complete.")))
	}
	target.Add(splitRow)
}

func (a *App) buildRecursiveControls() {
	a.recursivelyCheck = ttwidget.NewCheck(tr("advanced.recursively.label", "Recursively"), func(checked bool) {
		snap := a.State.UISnapshot()
		if snap.Working || snap.Scanning || snap.Recursively == checked {
			return
		}
		a.State.Recursively = checked
		if checked {
			a.State.Compress = false
			if a.compressCheck != nil {
				a.compressCheck.SetChecked(false)
			}
		} else {
			a.State.SetRecursiveD1(false)
			a.State.SetRecursiveGroup(false)
		}
		if (snap.RecursiveD1 || snap.RecursiveGroup) && !checked {
			a.refreshAdvanced()
		}
		a.refreshRecursiveCredentialUI()
	})
	a.recursivelyCheck.SetToolTip(tr("advanced.recursively.tooltip", "Process each file separately"))
	a.recursivelyCheck.SetChecked(a.State.Recursively)
	a.recursiveD1Check = ttwidget.NewCheck(tr("advanced.recursive_d1.label", "All selected files are PCV3 D1"), func(checked bool) {
		if a.State.UISnapshot().RecursiveD1 == checked || !a.State.SetRecursiveD1(checked) {
			return
		}
		a.refreshAdvanced()
		a.refreshRecursiveCredentialUI()
	})
	a.recursiveD1Check.SetChecked(a.State.UISnapshot().RecursiveD1)
}

func (a *App) onDeniabilityChanged(checked bool) {
	if a.State.Deniability == checked {
		return
	}
	if !checked && a.State.Mode == "encrypt" {
		if a.State.Comments != "" {
			// Leave the writer in D1 until the user explicitly discards the note.
			a.deniabilityCheck.SetChecked(true)
			a.showD1CommentConfirmation()
			return
		}
		if a.commentsEntry != nil {
			// Clear undo history even when the user has already erased the text.
			a.commentsEntry.SetText("")
		}
	}
	a.State.SetDeniability(checked)
	if !isMobile() {
		a.refreshAdvanced()
	}
	a.updateUIState()
}

func (a *App) refreshRecursiveCredentialUI() {
	snap := operationUISnapshot(a.State.UISnapshot())
	if a.commentsEntry != nil && snap.Mode != "decrypt" {
		a.commentsEntry.SetText(snap.Comments)
	}
	a.updatePasswordStrength()
	a.updateValidation()
	a.updateUIState()
}

func localizedSplitUnits(units []string) []string {
	localized := make([]string, len(units))
	for i, unit := range units {
		localized[i] = localizedSplitUnit(unit)
	}
	return localized
}

func localizedSplitUnit(unit string) string {
	if unit == "Total" {
		return tr("advanced.split.unit.total", "Total")
	}
	return unit
}

func (a *App) buildDecryptOptionsInto(target *fyne.Container) {
	if target == nil {
		return
	}

	a.forceDecryptCheck = ttwidget.NewCheck(tr("advanced.force_decrypt.label", "Force decrypt"), func(checked bool) {
		a.State.Keep = checked
	})
	a.forceDecryptCheck.SetToolTip(tr("advanced.force_decrypt.tooltip", "Keep damaged or unverified output"))
	a.forceDecryptCheck.SetChecked(a.State.Keep)

	a.verifyFirstCheck = ttwidget.NewCheck(tr("advanced.verify_first.label", "Verify first"), func(checked bool) {
		a.State.VerifyFirst = checked
	})
	a.verifyFirstCheck.SetToolTip(tr("advanced.verify_first.tooltip", "Verify before decrypting"))
	a.verifyFirstCheck.SetChecked(a.State.VerifyFirst)

	row1 := container.NewGridWithColumns(2, a.forceDecryptCheck, a.verifyFirstCheck)

	row2 := a.buildArchiveOptions()

	target.Add(row1)
	target.Add(row2)

	// Disable auto unzip if not a zip file
	if !strings.HasSuffix(a.State.InputFile, ".zip.pcv") {
		a.autoUnzipCheck.Disable()
		a.sameLevelCheck.Disable()
	}

	// Disable same level if auto unzip is not checked
	if !a.State.AutoUnzip {
		a.sameLevelCheck.Disable()
	}

	// Disable force decrypt if deniability
	if a.State.Deniability {
		a.forceDecryptCheck.Disable()
	}
}

func (a *App) buildArchiveOptions() fyne.CanvasObject {
	snap := a.State.UISnapshot()
	a.autoUnzipCheck = ttwidget.NewCheck(tr("advanced.auto_unzip.label", "Auto unzip"), func(checked bool) {
		a.State.SetAutoUnzip(checked)
		if !checked && a.sameLevelCheck != nil {
			a.sameLevelCheck.SetChecked(false)
		}
		if !checked && a.verifyRestoredCheck != nil {
			a.verifyRestoredCheck.SetChecked(false)
		}
		a.updateUIState()
	})
	a.autoUnzipCheck.SetToolTip(tr("advanced.auto_unzip.tooltip", "Extract {{.Extension}} archives; keep existing files", map[string]any{
		"Extension": ".zip",
	}))
	a.autoUnzipCheck.SetChecked(snap.AutoUnzip)
	a.sameLevelCheck = ttwidget.NewCheck(tr("advanced.same_level.label", "Same level"), func(checked bool) {
		a.State.SetSameLevel(checked)
	})
	a.sameLevelCheck.SetToolTip(tr("advanced.same_level.tooltip", "Extract {{.Extension}} in the output directory, without a subfolder", map[string]any{
		"Extension": ".zip",
	}))
	a.sameLevelCheck.SetChecked(snap.SameLevel)
	row := adaptiveAdvancedOptionPair(a.autoUnzipCheck, a.sameLevelCheck)
	a.verifyRestoredCheck = nil
	if snap.PCV3Route != app.PCV3RouteReady && !recursiveD1Selected(snap) {
		return row
	}
	a.verifyRestoredCheck = ttwidget.NewCheck(tr("advanced.verify_restored.label", "Verify restored files"), a.State.SetVerifyRestored)
	a.verifyRestoredCheck.SetToolTip(tr("advanced.verify_restored.tooltip", "Read back saved files and compare them with the archive manifest. Requires a 3.1 archive."))
	a.verifyRestoredCheck.SetChecked(snap.VerifyRestored)
	return container.NewVBox(row, a.verifyRestoredCheck)
}

// updateAdvancedDisableState updates the disable state of advanced options.
func (a *App) updateAdvancedDisableState() {
	snap := a.State.UISnapshot()
	a.updateAdvancedDisableStateFromSnapshot(snap, snap.PCVUnavailable || snap.Scanning || !hasSelectedInput(snap))
}

func (a *App) updateAdvancedDisableStateFromSnapshot(snap app.UISnapshot, configureDisabled bool) {
	advancedDisabled := configureDisabled
	rawD1 := snap.PCV3Route == app.PCV3RouteReady && snap.PCV3Format == app.PCV3FormatD1 && snap.PCV3Action == app.PCV3ActionForceUnverified
	if a.pcv3D1SuiteControl != nil {
		if rawD1 {
			a.pcv3D1SuiteControl.Show()
		} else {
			a.pcv3D1SuiteControl.Hide()
		}
	}
	if a.pcv3D1SuiteSelect != nil {
		index := 0
		switch snap.PCV3D1SuiteHint {
		case pcv3operation.SuiteStandard:
			index = 1
		case pcv3operation.SuiteParanoid:
			index = 2
		}
		if index < len(a.pcv3D1SuiteSelect.Options) && a.pcv3D1SuiteSelect.Selected != a.pcv3D1SuiteSelect.Options[index] {
			a.pcv3D1SuiteSelect.Selected = a.pcv3D1SuiteSelect.Options[index]
			a.pcv3D1SuiteSelect.Refresh()
		}
	}
	setWidgetDisabled(a.pcv3D1SuiteSelect, advancedDisabled || snap.Working || !rawD1)
	setWidgetDisabled(a.recursiveD1Check, advancedDisabled || snap.Working || snap.Scanning || !snap.Recursively || snap.EncryptSelectionOnly || snap.RecursiveGroup)
	if a.recursiveGroupCheck != nil {
		if snap.Recursively {
			a.recursiveGroupCheck.Show()
		} else {
			a.recursiveGroupCheck.Hide()
		}
		setWidgetDisabled(a.recursiveGroupCheck, advancedDisabled || !snap.GroupAvailable)
	}
	if recursiveD1Selected(snap) {
		setWidgetDisabled(a.recursivelyCheck, advancedDisabled || snap.Working || snap.Scanning)
		setWidgetDisabled(a.verifyRestoredCheck, advancedDisabled || snap.Working || snap.Scanning || !snap.AutoUnzip)
		setWidgetDisabled(a.autoUnzipCheck, advancedDisabled || snap.Working || snap.Scanning)
		setWidgetDisabled(a.sameLevelCheck, advancedDisabled || snap.Working || snap.Scanning || !snap.AutoUnzip)
		return
	}
	if snap.PCV3Route == app.PCV3RouteReady {
		setWidgetDisabled(a.pcv3ActionSelect, advancedDisabled || snap.Working)
		setWidgetDisabled(a.pcv3FormatButton, advancedDisabled || snap.Working)
		archiveDisabled := advancedDisabled || snap.Working || snap.PCV3Action != app.PCV3ActionDecrypt
		if a.verifyRestoredCheck != nil && a.verifyRestoredCheck.Checked != snap.VerifyRestored {
			a.verifyRestoredCheck.SetChecked(snap.VerifyRestored)
		}
		setWidgetDisabled(a.verifyRestoredCheck, archiveDisabled || !snap.AutoUnzip)
		setWidgetDisabled(a.autoUnzipCheck, archiveDisabled)
		setWidgetDisabled(a.sameLevelCheck, archiveDisabled || !snap.AutoUnzip)
		return
	}
	if snap.PCVUnavailable {
		a.updateEncryptOptionsState(true, snap)
		a.updateDecryptOptionsState(true, snap)
		return
	}

	if snap.Mode != "decrypt" {
		a.updateEncryptOptionsState(advancedDisabled, snap)
	} else {
		a.updateDecryptOptionsState(advancedDisabled, snap)
	}
}

// setWidgetDisabled is a helper that enables/disables a widget and ensures refresh.
// Note: Uses reflect to handle nil interface values containing nil pointers.
func setWidgetDisabled(w fyne.Disableable, disabled bool) {
	// Check for nil interface or nil pointer inside interface
	if w == nil || reflect.ValueOf(w).IsNil() {
		return
	}
	if disabled {
		w.Disable()
	} else {
		w.Enable()
	}
}

// updateEncryptOptionsState updates encrypt mode option states.
func (a *App) updateEncryptOptionsState(advancedDisabled bool, snap app.UISnapshot) {
	// Advanced options stay configurable after input is selected; Start remains
	// disabled separately until credentials and required values are ready.

	notEnoughFiles := snap.AllFileCount <= 1 && snap.OnlyFolderCount == 0

	setWidgetDisabled(a.compressCheck, advancedDisabled || snap.Recursively)
	setWidgetDisabled(a.recursivelyCheck, advancedDisabled || notEnoughFiles)
	setWidgetDisabled(a.paranoidCheck, advancedDisabled)
	setWidgetDisabled(a.reedSolomonCheck, advancedDisabled)
	setWidgetDisabled(a.deleteCheck, advancedDisabled || snap.RecursiveGroup)
	setWidgetDisabled(a.deniabilityCheck, advancedDisabled || snap.RecursiveGroup)
	setWidgetDisabled(a.splitCheck, advancedDisabled || snap.RecursiveGroup)
	setWidgetDisabled(a.splitSizeEntry, advancedDisabled || snap.RecursiveGroup)
	setWidgetDisabled(a.splitUnitSelect, advancedDisabled || snap.RecursiveGroup)
}

// updateDecryptOptionsState updates decrypt mode option states.
func (a *App) updateDecryptOptionsState(advancedDisabled bool, snap app.UISnapshot) {
	setWidgetDisabled(a.forceDecryptCheck, advancedDisabled || snap.Deniability)
	setWidgetDisabled(a.verifyFirstCheck, advancedDisabled)
	setWidgetDisabled(a.autoUnzipCheck, advancedDisabled || !strings.HasSuffix(snap.InputFile, ".zip.pcv"))
	setWidgetDisabled(a.sameLevelCheck, advancedDisabled || !snap.AutoUnzip)
}

// updateOutputFileForCompress toggles .zip suffix in output filename based on compress state.
func (a *App) updateOutputFileForCompress(compress bool) {
	if a.State.Mode != "encrypt" {
		return
	}

	originalOutput := a.State.OutputFile
	multi := len(a.State.AllFiles) > 1 || len(a.State.OnlyFolders) > 0
	// A folder or multi-file selection always produces a ZIP. A single
	// source named *.zip already owns that extension regardless of Deflate.
	if a.encryptOutputChoice != "" {
		a.State.OutputFile = normalizeSelectedOutputPath(a.encryptOutputChoice, "encrypt", a.State.InputFile, multi, compress)
	} else if !multi && !strings.EqualFold(filepath.Ext(a.State.InputFile), ".zip") {
		if compress {
			// Add .zip suffix before .pcv if not already present
			if strings.HasSuffix(a.State.OutputFile, ".pcv") && !strings.HasSuffix(a.State.OutputFile, ".zip.pcv") {
				a.State.OutputFile = strings.TrimSuffix(a.State.OutputFile, ".pcv") + ".zip.pcv"
			}
		} else {
			// Remove .zip suffix if present
			if before, ok := strings.CutSuffix(a.State.OutputFile, ".zip.pcv"); ok {
				a.State.OutputFile = before + ".pcv"
			}
		}
	}

	if a.State.OutputFile != originalOutput {
		a.State.OutputChosenViaSaveDialog = false
	}

	// Refresh the output entry to show the updated filename
	a.refreshUI()
}
