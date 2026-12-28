// Package ui provides the Picocrypt NG graphical user interface using Fyne.
//
// Features include:
//
//   - Drag-and-drop file/folder selection
//   - Password strength indicator (using zxcvbn algorithm)
//   - Keyfile management (ordered and unordered modes)
//   - Advanced options: paranoid mode, Reed-Solomon, deniability, compression
//   - Real-time progress reporting with speed and ETA
//   - Automatic output file naming and format detection
//
// The UI state is managed by internal/app.State, which centralizes all application
// state in a thread-safe manner. Encryption/decryption operations run in goroutines
// with progress reported via the ProgressReporter interface.
//
// Code organization:
//   - app.go: Core UI setup, main layout, state updates
//   - password_section.go: Password input and strength indicator
//   - keyfile_section.go: Keyfile management
//   - advanced_section.go: Encrypt/decrypt options
//   - dialogs.go: Modal dialogs (passgen, progress, overwrite)
//   - operations.go: Encryption/decryption operations
//   - widgets.go: Custom Fyne widgets
//   - drop.go: Drag-and-drop handling
//   - mobile.go: Mobile-specific UI
//   - theme.go: Custom theme
package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/util"
	"context"
	_ "embed"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"fyne.io/fyne/v2"
	fyneApp "fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/data/binding"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"

	fynetooltip "github.com/dweymouth/fyne-tooltip"
	ttwidget "github.com/dweymouth/fyne-tooltip/widget"
)

//go:embed key.png
var appIconData []byte

// Initial desktop size; subsequent resizing belongs to the user.
const (
	windowWidth  = 480
	windowHeight = 640
	buttonWidth  = 54
)

func desktopContentWidth() float32 {
	return float32(windowWidth) - theme.Padding()*2
}

// App represents the main UI application.
type App struct {
	fyneApp fyne.App
	Window  fyne.Window
	Version string
	DPI     float32

	workers                *workerLifecycle
	workersDone            chan struct{}
	shutdownAnimation      *fyne.Animation
	shutdownOnce           sync.Once
	tooltipDestroyed       bool
	folderScanGeneration   uint64
	encryptOutputChoice    string // Path as entered in Change, before adding the current mode's suffix.
	mobileImportActive     bool
	mobileImportGeneration atomic.Uint64

	// Application state
	State *app.State

	// Reed-Solomon codecs
	rsCodecs *encoding.RSCodecs

	operationMu                sync.Mutex
	operationSession           *operationSession
	operationGeneration        atomic.Uint64
	operationExecutor          operationExecutor
	operationSourceRemover     operationSourceRemover
	pcv3OperationExecutor      pcv3OperationExecutor
	pcv3ResultDisposer         func(*pcv3operation.Result) bool
	pcv3Result                 *pcv3operation.Result
	resourceCheck              func(context.Context) (pcv3operation.Diagnostic, string)
	resourceRestartReport      string
	recursiveReport            *recursiveReport
	pcv3ResultFromEncryption   bool
	pcv3ResultGeneration       uint64
	passwordStrengthMu         sync.Mutex
	passwordStrengthGeneration uint64
	passwordStrengthRunning    bool
	passwordStrengthPending    string

	// macOS opened-path readiness session. It is used for Finder/Dock-opened
	// paths that may point at iCloud placeholders. It is separate from the global
	// AppleEvent buffer in macos_open.go.
	openReadinessMu            sync.Mutex
	openReadinessGeneration    uint64
	openReadinessCancel        context.CancelFunc
	openReadinessPaths         []string
	openReadinessCollectLate   bool
	openReadinessLastAppend    time.Time
	openReadinessSuppressUntil time.Time
	openReadinessAppliedPaths  []string
	openReadinessAppliedAt     time.Time
	openReadinessChoicePaths   []string
	openedPathChoice           dialog.Dialog

	// UI widgets that need to be updated
	inputLabel         *widget.Label
	clearButton        *widget.Button
	aboutButton        *widget.Button
	languageSelector   *languageSelector
	settingsSelector   *settingsSelector
	aboutVersionLabel  *widget.Label
	mainContent        *fyne.Container
	configurationForm  *fyne.Container
	operationFooter    *fyne.Container
	mainScroll         *container.Scroll
	passwordContainer  *fyne.Container
	passwordLabel      *widget.Label
	passwordEntry      *PasswordEntry
	cPasswordEntry     *PasswordEntry
	strengthIndicator  *PasswordStrengthIndicator
	validIndicator     *ValidationIndicator
	keyfilesTitleLabel *widget.Label
	keyfileLabel       *widget.Label
	commentsLabel      *ttwidget.Label
	commentsEntry      *widget.Entry
	advancedLabel      *widget.Label
	advancedContainer  *fyne.Container
	advancedToggleBtn  *widget.Button
	advancedDetail     fyne.CanvasObject
	advancedOpen       bool
	advancedOverridden bool
	outputLabel        *widget.Label
	outputEntry        interface{ SetText(string) }
	startButton        *widget.Button
	startHintLabel     *widget.Label
	statusLabel        *ColoredLabel
	pcv3Container      *fyne.Container
	pcv3ActionSelect   *widget.Select
	pcv3D1SuiteSelect  *widget.Select
	pcv3D1SuiteControl *fyne.Container
	pcv3FormatButton   *widget.Button
	pcv3CancelButton   *widget.Button
	pcv3ArchiveSummary *pcv3operation.ArchiveSummary

	commentsFactorHint  *widget.Label
	commentsResultLabel *ttwidget.Label

	// Confirm password section (hidden in decrypt mode)
	confirmLabel *widget.Label
	confirmRow   *fyne.Container

	// Advisory shown in encrypt mode when the password contains non-ASCII
	// characters (#19): normalized for cross-platform decryption, but the user
	// should be able to reproduce the same characters on other devices.
	nonASCIIHint *widget.Label

	// Password buttons
	showHideBtn *ttwidget.Button
	clearPwdBtn *ttwidget.Button
	copyBtn     *ttwidget.Button
	pasteBtn    *ttwidget.Button
	createBtn   *ttwidget.Button

	// Keyfile buttons
	keyfileEditBtn   *ttwidget.Button
	keyfileCreateBtn *ttwidget.Button

	// Output section
	changeBtn *widget.Button

	// Mobile file-selection controls
	mobileSelectFilesBtn  *widget.Button
	mobileSelectFolderBtn *widget.Button
	mobileAppStorageBtn   *widget.Button
	mobileAppStorageHelp  *widget.Label

	// Advanced options (encrypt mode)
	paranoidCheck       *ttwidget.Check
	compressCheck       *ttwidget.Check
	reedSolomonCheck    *ttwidget.Check
	deleteCheck         *ttwidget.Check
	deniabilityCheck    *ttwidget.Check
	recursivelyCheck    *ttwidget.Check
	recursiveD1Check    *ttwidget.Check
	recursiveGroupCheck *ttwidget.Check
	splitCheck          *ttwidget.Check
	splitSizeEntry      *widget.Entry
	splitUnitSelect     *widget.Select

	// Advanced options (decrypt mode)
	forceDecryptCheck   *ttwidget.Check
	verifyFirstCheck    *ttwidget.Check
	autoUnzipCheck      *ttwidget.Check
	sameLevelCheck      *ttwidget.Check
	verifyRestoredCheck *ttwidget.Check

	// Modals
	passgenModal           dialog.Dialog
	keyfileModal           dialog.Dialog
	overwriteModal         dialog.Dialog
	d1CommentModal         dialog.Dialog
	progressModal          dialog.Dialog
	aboutModal             dialog.Dialog
	pcv3ArchiveReviewModal dialog.Dialog

	// Keyfile modal widgets (moved from package-level to avoid global state)
	keyfileListContainer *fyne.Container
	keyfileListScroll    *container.Scroll
	keyfileSeparator     *widget.Separator
	keyfileOrderCheck    *widget.Check

	// Progress widgets
	progressBar    *widget.ProgressBar
	progressStatus *widget.Label
	cancelButton   *widget.Button

	// Data bindings for reactive UI updates
	boundProgress binding.Float  // Progress bar value (0.0-1.0)
	boundStatus   binding.String // Status text (e.g., "Encrypting at 100 MiB/s")
}

// NewApp creates a new UI application.
func NewApp(version string) (*App, error) {
	// NewState builds the Reed-Solomon codecs once and returns an error on
	// RS-init failure (APP-01). Reuse those codecs here instead of constructing
	// a second, redundant set.
	state, err := app.NewState()
	if err != nil {
		return nil, fmt.Errorf("init app state: %w", err)
	}
	if err := loadTranslations(); err != nil {
		return nil, fmt.Errorf("load translations: %w", err)
	}

	return &App{
		Version:                version,
		State:                  state,
		rsCodecs:               state.RSCodecs,
		DPI:                    1.0,
		workers:                newWorkerLifecycle(),
		operationExecutor:      executeVolumeOperation,
		operationSourceRemover: removeOperationSource,
		// Initialize data bindings
		boundProgress: binding.NewFloat(),
		boundStatus:   binding.NewString(),
	}, nil
}

func (a *App) loadPreferredLanguage(p fyne.Preferences) error {
	code := LanguageCode(p.StringWithFallback(languagePreferenceKey, string(activeLanguage())))
	// 3.1 writes "en" at startup when it cannot load a newer catalog.
	extended := LanguageCode(p.String(extendedLanguagePreferenceKey))
	if code == "en" && extended != "" && setActiveLanguage(extended) == nil {
		p.SetString(languagePreferenceKey, string(extended))
		return nil
	}
	if err := setActiveLanguage(code); err != nil {
		return err
	}
	if extended != "" && extended != code {
		p.RemoveValue(extendedLanguagePreferenceKey)
	}
	return nil
}

func (a *App) SwitchLanguage(code LanguageCode) error {
	if err := setActiveLanguage(code); err != nil {
		return err
	}
	if a.fyneApp != nil {
		p := a.fyneApp.Preferences()
		// Only back up tags absent from the 3.1 catalog set. A deliberate
		// return to a shared language must supersede the newer selection.
		switch code {
		case "", "en", "ru", "de", "fr", "es", "zh-Hans", "hi", "ko", "ar", "ca", "et":
			p.RemoveValue(extendedLanguagePreferenceKey)
		default:
			p.SetString(extendedLanguagePreferenceKey, string(code))
		}
		p.SetString(languagePreferenceKey, string(code))
	}
	a.refreshLocalizedText()
	if a.passwordContainer != nil {
		a.rebuildPasswordHeader()
	}
	if a.advancedContainer != nil {
		a.refreshAdvanced()
	}
	return nil
}

func (a *App) refreshLocalizedText() {
	if a.languageSelector != nil {
		a.languageSelector.refresh()
	}
	if a.clearButton != nil {
		a.clearButton.SetText(tr("action.clear", "Clear"))
	}
	if a.State != nil && a.showHideBtn != nil {
		configureToolbarButton(a.showHideBtn, passwordVisibilityLabel(a.State.PasswordMode), passwordVisibilityIcon(a.State.PasswordMode))
	}
	if a.clearPwdBtn != nil {
		configureToolbarButton(a.clearPwdBtn, tr("action.clear", "Clear"), theme.ContentClearIcon())
	}
	if a.copyBtn != nil {
		configureToolbarButton(a.copyBtn, tr("action.copy", "Copy"), theme.ContentCopyIcon())
	}
	if a.pasteBtn != nil {
		configureToolbarButton(a.pasteBtn, tr("action.paste", "Paste"), theme.ContentPasteIcon())
	}
	if a.createBtn != nil {
		configureToolbarButton(a.createBtn, tr("action.create", "Create"), theme.DocumentCreateIcon())
	}
	if a.keyfileEditBtn != nil {
		configureToolbarButton(a.keyfileEditBtn, tr("action.edit", "Edit"), theme.FolderOpenIcon())
	}
	if a.keyfileCreateBtn != nil {
		configureToolbarButton(a.keyfileCreateBtn, tr("action.create", "Create"), theme.DocumentCreateIcon())
	}
	if a.changeBtn != nil {
		a.changeBtn.SetText(tr("action.change", "Change"))
	}
	setLabelText(a.passwordLabel, tr("password.label", "Password:"))
	setEntryPlaceholder(a.passwordEntry, tr("password.placeholder", "Password"))
	setEntryPlaceholder(a.cPasswordEntry, tr("password.confirm_placeholder", "Confirm password"))
	setLabelText(a.confirmLabel, tr("password.confirm_label", "Confirm password:"))
	setLabelText(a.nonASCIIHint, tr("password.non_ascii_hint",
		"Non-ASCII password: it is normalized so the volume decrypts on any "+
			"platform, but make sure you can type the same characters on every "+
			"device where you'll decrypt it."))
	setLabelText(a.keyfilesTitleLabel, tr("keyfiles.label", "Keyfiles:"))
	if a.commentsLabel != nil {
		a.commentsLabel.SetText(tr("comments.label", "Comments:"))
	}
	setEntryPlaceholder(a.commentsEntry, tr("comments.placeholder", "Public note; not encrypted."))
	setLabelText(a.advancedLabel, tr("advanced.label", "Advanced:"))
	a.refreshAdvancedDisclosureButton()
	setLabelText(a.outputLabel, tr("output.label", "Save output as:"))
	setButtonText(a.mobileSelectFilesBtn, tr("mobile.select_files", "Select Files"))
	setButtonText(a.mobileSelectFolderBtn, tr("mobile.select_folder", "Select Folder"))
	setButtonText(a.mobileAppStorageBtn, tr("mobile.app_storage.button", "App Storage (large files)"))
	setLabelText(a.mobileAppStorageHelp, tr("mobile.app_storage.tip", "Tip: For large files, copy them to App Storage first"))
	a.refreshAdvancedLocalizedText()
	if a.State != nil {
		a.updateUIState()
	}
}

type localizedPlaceholder interface {
	SetPlaceHolder(string)
}

func setLabelText(label *widget.Label, text string) {
	if label != nil {
		label.SetText(text)
	}
}

func setButtonText(button *widget.Button, text string) {
	if button != nil {
		button.SetText(text)
	}
}

func setEntryPlaceholder(entry localizedPlaceholder, text string) {
	if entry == nil {
		return
	}
	if value := reflect.ValueOf(entry); value.Kind() == reflect.Pointer && value.IsNil() {
		return
	}
	entry.SetPlaceHolder(text)
}

func setCheckText(check *ttwidget.Check, text string) {
	if check != nil {
		check.SetText(text)
	}
}

func setCheckTooltip(check *ttwidget.Check, text string) {
	if check != nil {
		check.SetToolTip(text)
	}
}

func (a *App) refreshAdvancedLocalizedText() {
	setCheckText(a.paranoidCheck, tr("advanced.paranoid.label", "Paranoid mode"))
	setCheckTooltip(a.paranoidCheck, tr("advanced.paranoid.tooltip", "Adds Serpent encryption; uses HMAC-SHA3."))
	setCheckText(a.compressCheck, tr("advanced.compress.label", "Compress files"))
	setCheckTooltip(a.compressCheck, tr("advanced.compress.tooltip", "Compress before encrypting"))
	setCheckText(a.reedSolomonCheck, tr("advanced.reed_solomon.label", "Reed-Solomon"))
	setCheckTooltip(a.reedSolomonCheck, tr("advanced.reed_solomon.tooltip", "Helps repair limited damage; increases file size."))
	setCheckText(a.deleteCheck, tr("advanced.delete_files.label", "Delete files"))
	setCheckTooltip(a.deleteCheck, tr("advanced.delete_files.tooltip", "Delete source files after encryption"))
	setCheckText(a.deniabilityCheck, tr("advanced.deniability.label", "Deniability"))
	setCheckTooltip(a.deniabilityCheck, tr("advanced.deniability.pcv3_tooltip", "Hides the format header. Container name and size remain visible."))
	setCheckText(a.recursivelyCheck, tr("advanced.recursively.label", "Recursively"))
	setCheckText(a.recursiveD1Check, tr("advanced.recursive_d1.label", "All selected files are PCV3 D1"))
	setCheckText(a.recursiveGroupCheck, tr("advanced.recursive_group.label", "Encrypt as a Normal group"))
	setCheckTooltip(a.recursivelyCheck, tr("advanced.recursively.tooltip", "Process each file separately"))
	setCheckText(a.splitCheck, tr("advanced.split.label", "Split:"))
	setCheckTooltip(a.splitCheck, tr("advanced.split.tooltip", "Split output into parts"))
	setEntryPlaceholder(a.splitSizeEntry, tr("advanced.split.size_placeholder", "Size"))
	if a.splitUnitSelect != nil {
		a.splitUnitSelect.Options = localizedSplitUnits(a.State.SplitUnits)
		a.splitUnitSelect.SetSelectedIndex(int(a.State.SplitSelected))
	}
	setCheckText(a.forceDecryptCheck, tr("advanced.force_decrypt.label", "Force decrypt"))
	setCheckTooltip(a.forceDecryptCheck, tr("advanced.force_decrypt.tooltip", "Keep damaged or unverified output"))
	setCheckText(a.verifyFirstCheck, tr("advanced.verify_first.label", "Verify first"))
	setCheckTooltip(a.verifyFirstCheck, tr("advanced.verify_first.tooltip", "Verify before decrypting"))
	setCheckText(a.autoUnzipCheck, tr("advanced.auto_unzip.label", "Auto unzip"))
	setCheckTooltip(a.autoUnzipCheck, tr("advanced.auto_unzip.tooltip", "Extract {{.Extension}}; may overwrite files", map[string]any{
		"Extension": ".zip",
	}))
	setCheckText(a.sameLevelCheck, tr("advanced.same_level.label", "Same level"))
	setCheckText(a.verifyRestoredCheck, tr("advanced.verify_restored.label", "Verify restored files"))
	setCheckTooltip(a.verifyRestoredCheck, tr("advanced.verify_restored.tooltip", "Read back saved files and compare them with the archive manifest. Requires a 3.1 archive."))
	setCheckTooltip(a.sameLevelCheck, tr("advanced.same_level.tooltip", "Extract {{.Extension}} beside the volume", map[string]any{
		"Extension": ".zip",
	}))
}

type StartupIntent uint8

const (
	StartupAuto StartupIntent = iota
	StartupEncrypt
)

// Run starts the UI application and optionally loads files passed at startup.
func (a *App) Run(startupPaths []string, intent StartupIntent) {
	prepareOpenedPathsNotify()

	// Create Fyne app with unique ID for preferences API support
	a.fyneApp = fyneApp.NewWithID(runtimeAppID())
	if err := a.loadPreferredLanguage(a.fyneApp.Preferences()); err != nil {
		_ = setActiveLanguage("en")
	}

	// Clean up any leftover temp files from previous sessions (mobile only)
	// Must be called AFTER Fyne app is initialized (isMobile() requires it)
	if isMobile() {
		a.CleanupMobileTempFiles()
	}

	// Apply compact theme to match original Picocrypt look
	a.fyneApp.Settings().SetTheme(NewCompactTheme())

	// Set application icon (embedded PNG)
	appIcon := fyne.NewStaticResource("key.png", appIconData)
	a.fyneApp.SetIcon(appIcon)

	// Create main window. The title intentionally carries no version (#133):
	// taskbars/docks show the .desktop Name or WM_CLASS, and mixing in the
	// version made the user-visible name inconsistent across DEs. The version
	// stays available via the CLI and the packaged file metadata.
	a.Window = a.fyneApp.NewWindow("Picocrypt NG")
	// NewWindow initializes the GLFW driver; native window creation happens on Show.
	prepareWindowIdentity()
	a.Window.SetIcon(appIcon)

	// Set clipboard callback for the UI-owned password generator.
	a.State.SetClipboard = func(text string) {
		a.fyneApp.Clipboard().SetContent(text)
	}

	// Refuse to close during cryptographic work. Otherwise keep the driver alive
	// until every accepted application worker has stopped.
	a.Window.SetCloseIntercept(a.handleCloseRequest)
	a.fyneApp.Lifecycle().SetOnStopped(a.stopSourcesAndContexts)

	// Build UI - use mobile layout on mobile devices
	var content fyne.CanvasObject
	if isMobile() {
		content = a.buildMobileUI()
	} else {
		content = a.buildUI()

		// Set up drag and drop (desktop only)
		a.Window.SetOnDropped(func(pos fyne.Position, uris []fyne.URI) {
			paths := make([]string, len(uris))
			for i, uri := range uris {
				paths[i] = uri.Path()
			}
			a.cancelOpenedPathReadiness()
			a.onDrop(paths)
		})
	}

	// Set up Enter key handler
	if deskCanvas, ok := a.Window.Canvas().(desktop.Canvas); ok {
		deskCanvas.SetOnKeyDown(a.onDesktopKeyDown)
	}

	a.scheduleStartupPaths(startupPaths, intent)

	if !isMobile() {
		content = fynetooltip.AddWindowToolTipLayer(content, a.Window.Canvas())
	}
	a.Window.SetContent(content)
	a.initializeDesktopWindow()
	a.Window.ShowAndRun()

	// A platform stop can bypass CloseIntercept, and Fyne may drop a queued
	// OnStopped callback while draining. Repeat the non-visual teardown and join
	// all accepted work before returning to main.
	a.stopSourcesAndContexts()
	waitOpenedPathsNotifyIdle()
	a.workers.wait()
	if a.workersDone != nil {
		<-a.workersDone
	}
	stopOpenedPathsNotify()
}

func (a *App) onDesktopKeyDown(event *fyne.KeyEvent) {
	if (event.Name == fyne.KeyReturn || event.Name == fyne.KeyEnter) && a.Window.Canvas().Overlays().Top() == nil {
		a.onClickStart()
	}
}

func (a *App) onDesktopEntrySubmitted(_ string) {
	if !isMobile() {
		a.onDesktopKeyDown(&fyne.KeyEvent{Name: fyne.KeyReturn})
	}
}

func (a *App) handleCloseRequest() {
	snap := a.State.UISnapshot()
	if snap.Working || snap.ShowProgress {
		return
	}
	a.saveDesktopWindowPosition()
	a.saveDesktopWindowSize()
	a.beginOrderlyShutdown()
}

// stopSourcesAndContexts performs only non-visual, non-blocking teardown so it
// is safe to call from Fyne's OnStopped lifecycle callback.
func (a *App) stopSourcesAndContexts() {
	a.workers.beginStop()
	a.clearPendingPasswordStrength()
	stopOpenedPathsNotify()
	a.cancelOpenedPathReadiness()
	a.stopCurrentOperation()
	a.operationGeneration.Add(1)
	a.releasePCV3Result()
	a.State.ClosePCV3Source()
}

func (a *App) beginOrderlyShutdown() {
	a.shutdownOnce.Do(func() {
		if a.commentsLabel != nil {
			a.commentsLabel.MouseOut()
		}
		a.retirePCV3ResultView()
		a.stopSourcesAndContexts()

		workersDone := make(chan struct{})
		a.workersDone = workersDone
		a.shutdownAnimation = fyne.NewAnimation(100*time.Millisecond, func(float32) {
			a.shutdownSentinelTick()
		})
		a.shutdownAnimation.RepeatCount = fyne.AnimationRepeatForever

		go func() {
			waitOpenedPathsNotifyIdle()
			a.workers.wait()
			close(workersDone)
		}()

		a.shutdownAnimation.Start()
	})
}

func (a *App) shutdownSentinelTick() {
	if a.workersDone == nil {
		return
	}
	select {
	case <-a.workersDone:
	default:
		return
	}
	a.workersDone = nil

	if a.shutdownAnimation != nil {
		a.shutdownAnimation.Stop()
		a.shutdownAnimation = nil
	}
	if !isMobile() && !a.tooltipDestroyed {
		fynetooltip.DestroyWindowToolTipLayer(a.Window.Canvas())
		a.tooltipDestroyed = true
	}
	a.Window.Close()
}

func (a *App) scheduleStartupPaths(startupPaths []string, intent StartupIntent) {
	// applyOpened drains paths buffered by the macOS open-file bridge and feeds
	// them through the normal drop handler. It is the notify handler for cold and
	// warm openURLs events after the bridge debounce window goes idle.
	applyOpened := func() {
		if a.workers.isStopping() {
			return
		}
		fyne.Do(func() {
			if a.workers.isStopping() {
				return
			}
			opened := drainOpenedPaths()
			if len(opened) == 0 {
				return
			}
			a.applyOpenedPaths(opened)
		})
	}

	// Always wire SetOnStarted: even if startupPaths is empty, AppleEvent paths
	// from a Finder cold launch may have been buffered by the cgo handler before
	// Go's main() ran (drainOpenedPaths returns nothing on non-darwin).
	a.fyneApp.Lifecycle().SetOnStarted(func() {
		// Register the notify handler before checking for cold-launch AppleEvent
		// batches so Finder/Dock opens use the same debounce window as warm opens.
		setOpenedPathsNotify(applyOpened)
		if hasOpenedPaths() {
			flushOpenedPaths()
		}
		if len(startupPaths) > 0 {
			if intent == StartupEncrypt {
				a.selectDroppedInput(startupPaths, intent)
			} else {
				a.applyStartupPaths(startupPaths)
			}
		}
	})
}

// showFileDialogWithResize makes room for a file dialog without losing the
// user's window size when it closes.
func (a *App) showFileDialogWithResize(d dialog.Dialog, dialogSize fyne.Size) {
	// Skip resize handling on mobile - windows are flexible there
	if isMobile() {
		d.Show()
		return
	}

	originalSize := a.Window.Canvas().Size()
	originalFixed := a.Window.FixedSize()

	// Temporarily allow window resizing and make room for dialog
	a.Window.SetFixedSize(false)
	a.Window.Resize(originalSize.Max(dialogSize.Add(fyne.NewSquareSize(50))))

	d.SetOnClosed(func() {
		a.Window.Resize(originalSize)
		a.Window.SetFixedSize(originalFixed)
	})

	d.Show()
	d.Resize(dialogSize)
}

// buildUI creates the main UI layout.
func (a *App) buildUI() fyne.CanvasObject {
	snap := a.State.UISnapshot()

	// Input label with Clear button
	a.inputLabel = widget.NewLabel(renderInputSummary(snap.InputSummary))
	a.inputLabel.Wrapping = fyne.TextWrapWord
	a.clearButton = widget.NewButton(tr("action.clear", "Clear"), func() {
		a.cancelOpenedPathReadiness()
		a.resetUI()
	})
	// MediumImportance gives the button a visible border
	a.clearButton.Importance = widget.MediumImportance

	// Icon-only About button: keeps the fixed-size window unchanged while
	// giving the GUI a version indicator (the title carries none, #133).
	a.aboutButton = widget.NewButtonWithIcon("", theme.InfoIcon(), func() {
		a.showAboutModal()
	})
	a.aboutButton.Importance = widget.LowImportance

	a.languageSelector = newLanguageSelector(a)
	headerObjects := []fyne.CanvasObject{
		a.aboutButton,
	}
	if supportsWindowPositionPersistence() {
		a.settingsSelector = newSettingsSelector(a)
		headerObjects = append(headerObjects, a.settingsSelector.object())
	}
	headerObjects = append(headerObjects, a.languageSelector.object())
	headerLeft := container.NewHBox(headerObjects...)
	headerRow := container.NewBorder(nil, nil, headerLeft, a.clearButton, a.inputLabel)

	// Password section (from password_section.go)
	passwordSection := a.buildPasswordSection()
	a.pcv3Container = container.NewVBox()

	// Keyfiles section (from keyfile_section.go)
	keyfilesSection := a.buildKeyfilesSection()

	// Comments section
	commentsSection := a.buildCommentsSection()

	// Advanced section (from advanced_section.go)
	a.advancedContainer = container.NewVBox()
	a.advancedLabel = nil
	a.updateAdvancedSection()

	// Output section
	outputSection := a.buildOutputSection()

	// Start button and status
	a.startButton = widget.NewButton(renderStartActionForSnapshot(snap), a.onClickStart)
	a.startButton.Importance = widget.HighImportance
	a.startHintLabel = widget.NewLabel("")
	a.startHintLabel.Importance = widget.LowImportance
	a.startHintLabel.Wrapping = fyne.TextWrapWord
	a.startHintLabel.Hide()

	a.statusLabel = NewColoredLabel(renderStatus(snap.Status, snap), snap.Status.Color)
	a.statusLabel.SetOnTapped(a.showStatusDetails)

	a.configurationForm = container.NewVBox(
		passwordSection,
		keyfilesSection,
		widget.NewSeparator(),
		commentsSection,
		outputSection,
		a.advancedContainer,
	)
	a.mainContent = container.NewVBox(a.pcv3Container, a.configurationForm)

	a.operationFooter = container.NewVBox(widget.NewSeparator(), a.startButton, a.startHintLabel, a.statusLabel.object())
	a.mainScroll = container.NewVScroll(a.mainContent)
	fullLayout := container.NewBorder(
		container.NewVBox(headerRow, widget.NewSeparator()), a.operationFooter, nil, nil,
		a.mainScroll,
	)

	// Add padding
	padded := container.NewPadded(fullLayout)

	a.updateUIState()

	return padded
}

func (a *App) initializeDesktopWindow() {
	if isMobile() || a.Window == nil {
		return
	}

	initialSize := fyne.NewSize(windowWidth, windowHeight)
	if content := a.Window.Content(); content != nil {
		initialSize = initialSize.Max(content.MinSize())
	}

	a.Window.SetFixedSize(false)
	if !a.restoreDesktopWindowSize() {
		a.Window.Resize(initialSize)
	}

	// Restore the saved position only when the preference is enabled and a position exists.
	// Otherwise, leave initial placement to the normal Fyne/window-manager behavior.
	a.restoreDesktopWindowPosition()
}

func commentsLabelText(mode string, states ...app.CommentsPreviewState) string {
	if mode == "decrypt" && len(states) != 0 {
		switch states[0] {
		case app.CommentsPreviewUnverified:
			return tr("comments.unverified", "Comments (not verified):")
		case app.CommentsPreviewAuthenticated:
			return tr("comments.authenticated", "Comments (confirmed):")
		}
	}
	if mode == "decrypt" {
		return tr("comments.read_only", "Comments (read-only):")
	}
	return tr("comments.label", "Comments:")
}

func commentsDisplayText(mode, comments string, state app.CommentsPreviewState) string {
	if mode != "decrypt" {
		return comments
	}
	switch state {
	case app.CommentsPreviewCorrupted:
		return tr("comments.corrupted", "Comments are corrupted")
	case app.CommentsPreviewUnavailable:
		return ""
	default:
		return comments
	}
}

func renderInputSummary(input app.InputSummary) string {
	switch input.Kind {
	case app.InputSummaryScanning:
		return selectionScanningLabel(input.SizeBytes)
	case app.InputSummarySelection:
		label := selectionSummary(input.Files, input.Folders)
		if input.ShowSize {
			return selectionWithSize(label, input.SizeBytes)
		}
		return label
	case app.InputSummaryDecryptVolume:
		return tr("selection.volume_for_decryption", "Volume for decryption")
	default:
		return dropPromptLabel()
	}
}

func renderStartAction(action app.StartAction, recursively bool) string {
	if recursively {
		return tr("action.process", "Process")
	}
	switch action {
	case app.StartActionEncrypt:
		return tr("action.encrypt", "Encrypt")
	case app.StartActionZipAndEncrypt:
		return tr("action.zip_and_encrypt", "Zip and Encrypt")
	case app.StartActionDecrypt:
		return tr("action.decrypt", "Decrypt")
	default:
		return tr("action.start", "Start")
	}
}

func recursiveD1Selected(snap app.UISnapshot) bool {
	return snap.Recursively && snap.RecursiveD1
}

// A folder selection retains its original mode so leaving explicit D1 restores
// its options. Only the visible operation and readiness use decrypt semantics.
func operationUISnapshot(snap app.UISnapshot) app.UISnapshot {
	if recursiveD1Selected(snap) {
		snap.Mode = "decrypt"
		snap.Split = false
		snap.Deniability = false
		snap.Comments = ""
		snap.CommentsPreviewState = app.CommentsPreviewUnavailable
	}
	return snap
}

func renderStartActionForSnapshot(snap app.UISnapshot) string {
	if recursiveD1Selected(snap) {
		return tr("pcv3.action.decrypt", "Decrypt")
	}
	if snap.Recursively && snap.RecursiveGroup {
		return tr("action.encrypt", "Encrypt")
	}
	if snap.PCV3Route == app.PCV3RouteReady {
		switch snap.PCV3Action {
		case app.PCV3ActionDecrypt:
			return tr("pcv3.action.decrypt", "Decrypt")
		case app.PCV3ActionRecovery:
			return tr("pcv3.action.recovery", "Recover")
		case app.PCV3ActionForce:
			return tr("pcv3.action.force", "Force recovery")
		case app.PCV3ActionForceUnverified:
			return tr("pcv3.action.force_unverified", "Unverified recovery")
		}
	}
	return renderStartAction(snap.StartAction, snap.Recursively)
}

func hasSelectedInput(snap app.UISnapshot) bool {
	return snap.AllFileCount > 0 || snap.OnlyFileCount > 0 || snap.OnlyFolderCount > 0 || snap.InputFile != ""
}

func (a *App) startReadinessHint(snap app.UISnapshot) string {
	snap = operationUISnapshot(snap)
	if snap.PCV3Route != app.PCV3RouteNone {
		if snap.PCV3Route != app.PCV3RouteReady || snap.PCV3Action == app.PCV3ActionNone {
			return ""
		}
		if snap.PCV3Factor == app.PCV3FactorPolicyUnset {
			return tr("start.hint.enterPasswordOrKeyfiles", "Enter a password or add keyfiles.")
		}
		hasPassword := snap.Password != ""
		hasKeyfiles := snap.KeyfileCount != 0
		valid := false
		switch snap.PCV3Factor {
		case app.PCV3FactorPolicyPassword:
			valid = hasPassword && !hasKeyfiles && snap.PCV3Order == app.PCV3KeyfileOrderUnset
		case app.PCV3FactorPolicyKeyfiles:
			valid = !hasPassword && hasKeyfiles && snap.PCV3Order != app.PCV3KeyfileOrderUnset
		case app.PCV3FactorPolicyCombined:
			valid = hasPassword && hasKeyfiles && snap.PCV3Order != app.PCV3KeyfileOrderUnset
		}
		if !valid {
			return tr("pcv3.intent.factor_mismatch", "The visible credentials do not match the selected policy.")
		}
		if snap.OutputFile == "" {
			return tr("pcv3.intent.destination", "Choose a destination for this operation.")
		}
		return ""
	}
	if snap.PCVUnavailable {
		return ""
	}
	if !hasSelectedInput(snap) {
		return tr("start.hint.noFiles", "Add files or folders to continue.")
	}
	if snap.Scanning {
		return tr("start.hint.scanning", "Scanning files; wait before starting.")
	}
	if snap.KeyfileCount == 0 && snap.Password == "" {
		return tr("start.hint.enterPasswordOrKeyfiles", "Enter a password or add keyfiles.")
	}
	if snap.Mode == "encrypt" {
		if snap.Password != "" && snap.CPassword == "" {
			return tr("start.hint.repeatPassword", "Repeat the password to continue.")
		}
		if snap.Password != snap.CPassword {
			return tr("start.hint.passwordMismatch", "Passwords do not match.")
		}
	}
	if !splitSizeReady(snap) {
		return tr("start.hint.invalidSplitSize", "Choose a positive split size.")
	}
	return ""
}

func (a *App) startDisabled(snap app.UISnapshot) bool {
	snap = operationUISnapshot(snap)
	configureDisabled := snap.Scanning || !hasSelectedInput(snap)
	return snap.PCVUnavailable || configureDisabled || !snap.CanStart() || !splitSizeReady(snap)
}

func renderStatus(msg app.StatusMessage, snap app.UISnapshot) (text string) {
	defer func() {
		if msg.Args.AuthenticationBypassed {
			text += "\n" + tr("status.authentication_bypassed", "Authentication was bypassed; any retained output is unverified and may be corrupted")
		}
		if msg.Args.LegacyHeaderUnverified {
			text += "\n" + tr("legacy.warning.v1", "Legacy v1 does not authenticate the header. Re-encrypt the data as PCV3.")
		}
		if msg.Args.LegacyKeyfilePasswordOnly {
			text += "\n" + tr("legacy.warning.v2_keyfile", "The keyfile does not contribute to legacy v2 authentication. Re-encrypt the data as PCV3.")
		}
		if msg.Args.LegacyOutputCleanupWarning {
			text += "\n" + pcv3WarningText(pcv3operation.WarningCleanupIncomplete)
		}
		if msg.Args.LegacyWorkspaceRestart {
			text += "\n" + workspaceRestartText()
		}
		if msg.Args.LegacyFileCloseFailed {
			text += "\n" + tr("status.file_close_failed", "A file could not be closed.")
		}
	}()
	if msg.Kind == app.StatusCustom {
		return msg.Text
	}
	switch msg.Kind {
	case app.StatusCompleted:
		return tr("status.completed", "Completed")
	case app.StatusCancelledByUser:
		return tr("status.cancelled_by_user", "Operation cancelled by user")
	case app.StatusNoFilesToProcess:
		return tr("status.no_files_to_process", "No files to process")
	case app.StatusProcessingFile:
		return tr("status.processing_file", "Processing file {{.Index}}/{{.Total}}...", map[string]any{
			"Index": msg.Args.Index,
			"Total": msg.Args.Total,
		})
	case app.StatusRecursiveCompleted:
		return recursiveStatusCompleted(msg.Args.Count)
	case app.StatusRecursiveFailedAll:
		return recursiveStatusFailedAll(msg.Args.Count)
	case app.StatusRecursiveCompletedFailed:
		return recursiveStatusCompletedFailed(msg.Args.OK, msg.Args.Failed)
	case app.StatusRecursiveGroupStopped:
		text := tr("batch.group_stopped", "Group stopped ({{.OK}} saved, {{.Failed}} failed, {{.Pending}} unfinished)", map[string]any{
			"OK": msg.Args.OK, "Failed": msg.Args.Failed, "Pending": msg.Args.Count,
		})
		if msg.Args.Unverified > 0 {
			text += "\n" + tr("batch.group_check_destination", "Check the destination ({{.Count}} unverified).", map[string]any{"Count": msg.Args.Unverified})
		}
		if msg.Args.Cancelled {
			text += "\n" + tr("status.cancelled_by_user", "Operation cancelled by user")
		}
		return text
	case app.StatusRecursiveGroupKeyfileLimit:
		return tr("batch.group_keyfile_limit", "You can use up to {{.Count}} keyfiles.", map[string]any{"Count": msg.Args.Count})
	case app.StatusRecursiveUnverified:
		text := tr("status.recursive_unverified", "Results ({{.OK}} verified, {{.Unverified}} unverified, {{.Failed}} failed)", map[string]any{
			"OK": msg.Args.OK, "Unverified": msg.Args.Unverified, "Failed": msg.Args.Failed,
		}) + "\n" + tr("status.kept_output_unverified", "Integrity check failed; kept output is unverified and may be corrupted")
		if msg.Args.Cancelled {
			text += "\n" + tr("status.cancelled_by_user", "Operation cancelled by user")
		}
		if msg.Args.DeleteFailed {
			text += "\n" + tr("status.completed_some_delete_failed", "Completed (some files couldn't be deleted)")
		}
		return text
	case app.StatusInvalidSplitSize:
		return tr("status.invalid_split_size", "Invalid split size")
	case app.StatusCompletedSomeDeleteFailed:
		return tr("status.completed_some_delete_failed", "Completed (some files couldn't be deleted)")
	case app.StatusKeptOutputUnverified:
		text := tr("status.kept_output_unverified", "Integrity check failed; kept output is unverified and may be corrupted")
		if msg.Args.Cancelled {
			text += "\n" + tr("status.cancelled_by_user", "Operation cancelled by user")
		}
		return text
	case app.StatusPCVUnavailable:
		return tr("status.pcv_unavailable", "This PCV volume is not supported by this version. Keep the original file; no output was created.")
	case app.StatusStartupPathAccessFailed:
		return startupPathAccessStatus()
	case app.StatusStartupPathPartialAccessFailed:
		return startupPathPartialAccessStatus()
	case app.StatusOpenedPathsPreparing:
		return openedPathsPreparingStatus()
	case app.StatusOpenedPathsTimeout:
		return openedPathsTimeoutStatus()
	case app.StatusDropFailedWalk:
		return tr("drop.failed_walk", "Failed to walk through dropped items")
	case app.StatusDropFailedStatItem:
		return tr("drop.failed_stat_item", "Failed to stat dropped item")
	case app.StatusDropFailedStatItems:
		return tr("drop.failed_stat_items", "Failed to stat dropped items")
	case app.StatusDropReadAccessDenied:
		return tr("drop.read_access_denied", "Read access denied")
	case app.StatusRecursiveInputChanged:
		return tr("batch.input_changed", "A selected file changed. Select the files again.")
	case app.StatusDropHeaderMayBeDeniable:
		return tr("drop.header_may_be_deniable", "Cannot read header, volume may be deniable")
	case app.StatusDropHeaderDamaged:
		return tr("drop.header_damaged", "The volume header is damaged")
	case app.StatusDropFailedSplitPath:
		return tr("drop.failed_split_path", "Failed to derive split volume path")
	case app.StatusDropMissingSplitPart:
		return tr("drop.missing_split_part", "Part .{{.Index}} is missing from the selected folder.", map[string]any{"Index": msg.Args.Index})
	case app.StatusKeyfileReadAccessDenied:
		return tr("keyfiles.read_access_denied", "Cannot read keyfile")
	case app.StatusKeyfileGenerateFailed:
		return tr("keyfiles.generate_failed", "Failed to create keyfile")
	case app.StatusKeyfileWriteFailed:
		return tr("keyfiles.write_failed", "Failed to save keyfile")
	case app.StatusMobileAppStorageCreateFailed:
		return tr("mobile.app_storage.create_failed", "Failed to create app storage")
	case app.StatusMobileAppStorageReadFailed:
		return tr("mobile.app_storage.read_failed", "Failed to read app storage")
	case app.StatusMobileAppStoragePathCopied:
		return tr("mobile.app_storage.path_copied", "Path copied to clipboard")
	case app.StatusMobileAppStorageNoFiles:
		return tr("mobile.app_storage.no_files", "No files in app storage")
	case app.StatusMobileFileAccessFailed:
		return tr("mobile.file_access_failed", "Failed to access file: {{.Error}}", map[string]any{"Error": msg.Args.Error})
	case app.StatusMobileFileAccessUnsafeName:
		return tr("mobile.file_access_failed_unsafe_name", "Failed to access file: unsafe file name")
	default:
		statusText := tr("status.ready", "Ready")
		if snap.RequiredFreeSpace > 0 {
			multiplier := 1
			if snap.AllFileCount > 1 || snap.OnlyFolderCount > 0 || (snap.Mode == "encrypt" && snap.Compress) {
				multiplier++
			}
			if snap.Deniability {
				multiplier++
			}
			if snap.Split {
				multiplier++
			}
			if snap.Recombine {
				multiplier++
			}
			if snap.AutoUnzip {
				multiplier++
			}
			statusText = tr("status.ready_free_space", "Ready (estimated space needed: {{.Size}})", map[string]any{
				"Size": util.Sizeify(snap.RequiredFreeSpace * int64(multiplier)),
			})
		}
		return statusText
	}
}

// buildCommentsSection creates the comments input section.
func (a *App) buildCommentsSection() fyne.CanvasObject {
	a.commentsLabel = ttwidget.NewLabel(commentsLabelText(a.State.Mode))
	a.commentsLabel.TextStyle = fyne.TextStyle{Bold: true}
	a.commentsFactorHint = widget.NewLabel("")
	a.commentsFactorHint.Wrapping = fyne.TextWrapWord

	a.commentsEntry = widget.NewEntry()
	a.commentsEntry.OnSubmitted = a.onDesktopEntrySubmitted
	a.commentsEntry.SetPlaceHolder(tr("comments.placeholder", "Public note; not encrypted."))
	a.commentsEntry.OnChanged = func(text string) {
		// In decrypt mode, comments are read-only - revert any changes
		snap := operationUISnapshot(a.State.UISnapshot())
		if snap.Mode == "decrypt" {
			displayText := commentsDisplayText(snap.Mode, snap.Comments, snap.CommentsPreviewState)
			if text != displayText {
				a.commentsEntry.SetText(displayText)
			}
			return
		}
		a.State.Comments = text
	}

	return container.NewVBox(
		a.commentsLabel,
		a.commentsFactorHint,
		a.scrollFormOver(a.commentsEntry),
	)
}

// buildOutputSection creates the output file section.
func (a *App) buildOutputSection() fyne.CanvasObject {
	outputEntry := NewOutputDisplay()
	a.outputEntry = outputEntry

	a.changeBtn = widget.NewButton(tr("action.change", "Change"), func() {
		snap := a.State.UISnapshot()
		if snap.PCV3Route == app.PCV3RouteReady {
			a.changePCV3OutputFile()
			return
		}
		a.changeOutputFile()
	})

	row := container.NewBorder(nil, nil, nil, a.changeBtn, outputEntry)

	// Create bold label for better visual hierarchy
	a.outputLabel = widget.NewLabel(tr("output.label", "Save output as:"))
	a.outputLabel.TextStyle = fyne.TextStyle{Bold: true}

	return container.NewVBox(
		a.outputLabel,
		row,
	)
}

// refreshUI updates all UI elements to reflect current state.
// This is the main entry point for UI updates from the main thread.
func (a *App) refreshUI() {
	a.updateUIState()
}

// refreshAdvanced rebuilds the advanced section for the current mode.
func (a *App) refreshAdvanced() {
	a.updateAdvancedSection()
}

// updateUIState updates the enabled/disabled state of all UI elements.
// This mirrors the exact logic from the original giu implementation.
func (a *App) updateUIState() {
	a.syncPCV3CredentialIntent()
	snap := operationUISnapshot(a.State.UISnapshot())
	operationView := a.refreshPCV3Surface(snap)
	if operationView && a.configurationForm != nil && a.configurationForm.Visible() {
		if a.commentsLabel != nil {
			a.commentsLabel.MouseOut()
		}
		if a.mainScroll != nil {
			a.mainScroll.ScrollToTop()
		}
	}
	for _, section := range []*fyne.Container{a.configurationForm, a.operationFooter} {
		if section == nil {
			continue
		}
		if operationView {
			section.Hide()
		} else {
			section.Show()
		}
	}
	baseConfigureDisabled := a.mobileImportActive || snap.Scanning || !hasSelectedInput(snap)
	pcv3Terminal := snap.PCV3Route == app.PCV3RouteFailed || snap.PCV3Route == app.PCV3RouteTransferred
	configureDisabled := baseConfigureDisabled || snap.PCVUnavailable || pcv3Terminal
	credentialsDisabled := configureDisabled ||
		(snap.PCV3Route == app.PCV3RouteReady && snap.PCV3Action == app.PCV3ActionNone)
	startDisabled := a.mobileImportActive || a.startDisabled(snap)

	for _, button := range []*widget.Button{a.mobileSelectFilesBtn, a.mobileSelectFolderBtn, a.mobileAppStorageBtn} {
		if button == nil {
			continue
		}
		if a.mobileImportActive {
			button.Disable()
		} else {
			button.Enable()
		}
	}

	// Clear button
	if a.clearButton != nil {
		if baseConfigureDisabled || snap.PCV3Route == app.PCV3RouteTransferred {
			a.clearButton.Disable()
		} else {
			a.clearButton.Enable()
		}
	}

	// Password section state (from password_section.go)
	a.updatePasswordUIState(credentialsDisabled, snap)

	// Keyfile section state (from keyfile_section.go)
	a.updateKeyfileUIState(credentialsDisabled, snap)

	writingD1 := snap.Mode == "encrypt" && snap.Deniability
	commentsOuterDisabled := (snap.Mode != "decrypt" &&
		((snap.KeyfileCount == 0 && snap.Password == "") ||
			(snap.Password != snap.CPassword))) ||
		(snap.Mode == "decrypt" && snap.Deniability)
	commentsInnerDisabled := snap.Mode == "decrypt" &&
		!commentsPreviewReadable(snap.CommentsPreviewState)

	if a.commentsEntry != nil {
		placeholder := tr("comments.placeholder", "Public note; not encrypted.")
		if writingD1 || (snap.Mode == "decrypt" && snap.PCV3Format == app.PCV3FormatD1) {
			placeholder = tr("comments.d1_placeholder", "Encrypted comment; available after verification.")
		}
		a.commentsEntry.SetPlaceHolder(placeholder)
		if snap.Mode == "decrypt" {
			displayText := commentsDisplayText(snap.Mode, snap.Comments, snap.CommentsPreviewState)
			if a.commentsEntry.Text != displayText {
				a.commentsEntry.SetText(displayText)
			}
		}
		// In decrypt mode with valid comments, keep entry enabled but read-only
		// (OnChanged will prevent actual changes). This keeps text visible, not pale.
		if credentialsDisabled {
			a.commentsEntry.Disable()
		} else if snap.Mode == "decrypt" && commentsPreviewReadable(snap.CommentsPreviewState) && snap.Comments != "" {
			a.commentsEntry.Enable() // Keep text visible (not pale)
		} else if commentsOuterDisabled || commentsInnerDisabled {
			a.commentsEntry.Disable()
		} else {
			a.commentsEntry.Enable()
		}
	}

	// Update advanced section checkboxes/inputs (from advanced_section.go)
	a.updateAdvancedDisableStateFromSnapshot(snap, configureDisabled)

	if a.startButton != nil {
		a.startButton.SetText(renderStartActionForSnapshot(snap))
		if startDisabled {
			a.startButton.Disable()
		} else {
			a.startButton.Enable()
		}
	}
	if a.startHintLabel != nil {
		hint := a.startReadinessHint(snap)
		a.startHintLabel.SetText(hint)
		if hint == "" || (!isMobile() && !hasSelectedInput(snap) && !snap.Scanning) {
			a.startHintLabel.Hide()
		} else {
			a.startHintLabel.Show()
		}
	}

	// Update output display
	if a.outputEntry != nil {
		outputDisplay := ""
		if snap.OutputFile != "" {
			outputDisplay = filepath.Base(snap.OutputFile)
			if snap.Split {
				outputDisplay += ".*"
			}
			if snap.Recursively {
				outputDisplay = tr("output.multiple_values", "(multiple values)")
			}
		}
		a.outputEntry.SetText(outputDisplay)
	}

	// Change button - disabled when recursively
	if a.changeBtn != nil {
		if configureDisabled || snap.Recursively {
			a.changeBtn.Disable()
		} else {
			a.changeBtn.Enable()
		}
	}

	// Update status
	if a.statusLabel != nil {
		a.statusLabel.SetText(renderStatus(snap.Status, snap))
		a.statusLabel.SetColor(snap.Status.Color)
	}

	// Update labels
	if a.inputLabel != nil {
		a.inputLabel.SetText(renderInputSummary(snap.InputSummary))
	}

	if a.keyfileLabel != nil {
		a.keyfileLabel.SetText(keyfileDisplayLabel(
			snap.Keyfile,
			snap.KeyfileCount,
			keyfileApplicableForSnapshot(snap),
		))
	}

	if a.commentsLabel != nil {
		label := commentsLabelText(snap.Mode, snap.CommentsPreviewState)
		if writingD1 {
			label = tr("comments.d1_label", "Encrypted comments (D1)")
		}
		a.commentsLabel.SetText(label)
		setCommentLabelTooltip(a.commentsLabel, commentsToolTip(snap))
	}

	if a.commentsFactorHint != nil {
		if requirements, ok := snap.PCV3NormalPreview.Factors(); ok {
			a.commentsFactorHint.SetText(pcv3HeaderFactorHint(requirements))
			a.commentsFactorHint.Show()
		} else {
			a.commentsFactorHint.Hide()
		}
	}

	if a.mainScroll != nil {
		a.mainScroll.Refresh()
	}
}

// resetUI clears UI state but preserves progress flags.
func (a *App) resetUI() {
	if a.d1CommentModal != nil {
		a.d1CommentModal.Hide()
	}
	a.recursiveReport = nil
	a.stopCurrentOperation()
	a.operationGeneration.Add(1)
	a.hideOpenedPathSelectionChoice()
	a.retirePCV3ResultView()
	a.releasePCV3Result()
	a.State.ResetUI()
	a.encryptOutputChoice = ""
	hidden := a.State.IsPasswordHidden()
	if a.passwordEntry != nil {
		a.passwordEntry.SetHidden(hidden)
		a.passwordEntry.SetText("")
	}
	if a.cPasswordEntry != nil {
		a.cPasswordEntry.SetHidden(hidden)
		a.cPasswordEntry.SetText("")
	}
	if a.commentsEntry != nil {
		a.commentsEntry.SetText("")
	}
	a.updateAdvancedSection()
	a.updatePasswordStrength()
	a.updateValidation()
	a.updateUIState()
	if a.mainScroll != nil {
		a.mainScroll.ScrollToTop()
	}
}
