// Package ui provides the Picocrypt NG graphical user interface using Fyne.
package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/log"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"Picocrypt-NG/internal/secret"
	"Picocrypt-NG/internal/util"
	"Picocrypt-NG/internal/volume"
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	ttwidget "github.com/dweymouth/fyne-tooltip/widget"
)

type operationInput struct {
	mode       string
	pcv3Intent *app.PCV3OperationIntent

	zipBudget       *fileops.ZIPResourceBudget
	inputFile       string
	inputFiles      []string
	inputIdentities []fileops.ZIPInputIdentity
	emptyFolders    []app.EmptyArchiveDirectory
	recombineInputs []os.FileInfo
	onlyFiles       []string
	onlyFolders     []string
	outputFile      string

	password       []byte
	keyfiles       []string
	keyfileOrdered bool
	comments       string

	paranoid    bool
	reedSolomon bool
	deniability bool
	compress    bool

	split     bool
	chunkSize int
	chunkUnit fileops.SplitUnit

	forceDecrypt bool
	verifyFirst  bool
	autoUnzip    bool
	sameLevel    bool
	recombine    bool
	delete       bool

	rsCodecs *encoding.RSCodecs
}

type operationResult struct {
	pcv3                       *pcv3operation.Result
	resourceCause              string
	report                     *recursiveReport
	err                        error
	cancelled                  bool
	completed                  bool
	kept                       bool
	deleteFailed               bool
	succeeded                  int
	unverified                 int
	failed                     int
	legacyHeaderUnverified     bool
	legacyKeyfilePasswordOnly  bool
	legacyOutputCleanupWarning bool
}

type operationExecutor func(
	context.Context,
	operationInput,
	volume.ProgressReporter,
) operationResult

type pcv3OperationExecutor func(
	context.Context,
	*pcv3operation.Request,
) *pcv3operation.Result

type deletionSource struct {
	path string
	info os.FileInfo
}

type operationDeletionManifest struct {
	budget          *fileops.ZIPResourceBudget
	charged         uint64
	files           []deletionSource
	directories     []deletionSource
	inputIdentities []fileops.ZIPInputIdentity
	recombineInputs []os.FileInfo
	metadata        fileops.ZIPInputMetadataReservation
}

func captureDeletionSource(path string, wantDirectory bool) (deletionSource, error) {
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return deletionSource{}, fmt.Errorf("resolve deletion source %q: %w", path, err)
	}

	var info os.FileInfo
	if wantDirectory {
		root, err := os.OpenRoot(absolute + string(filepath.Separator) + ".")
		if err != nil {
			return deletionSource{}, fmt.Errorf("open deletion source directory %q: %w", absolute, err)
		}
		info, err = root.Stat(".")
		closeErr := root.Close()
		if err != nil {
			return deletionSource{}, errors.Join(
				fmt.Errorf("inspect deletion source directory %q: %w", absolute, err),
				closeErr,
			)
		}
		if closeErr != nil {
			return deletionSource{}, fmt.Errorf("close deletion source directory %q: %w", absolute, closeErr)
		}
		if !info.IsDir() {
			return deletionSource{}, fmt.Errorf("deletion source is no longer a directory: %s", absolute)
		}
	} else {
		file, err := fileops.OpenRegularReadNoSymlink(absolute)
		if err != nil {
			return deletionSource{}, fmt.Errorf("open deletion source file %q: %w", absolute, err)
		}
		info, err = file.Stat()
		closeErr := file.Close()
		if err != nil {
			return deletionSource{}, errors.Join(
				fmt.Errorf("inspect deletion source file %q: %w", absolute, err),
				closeErr,
			)
		}
		if closeErr != nil {
			return deletionSource{}, fmt.Errorf("close deletion source file %q: %w", absolute, closeErr)
		}
		if !info.Mode().IsRegular() {
			return deletionSource{}, fmt.Errorf("deletion source is no longer a regular file: %s", absolute)
		}
	}
	return deletionSource{path: absolute, info: info}, nil
}

func captureOperationDeletionManifest(input operationInput) (*operationDeletionManifest, error) {
	return captureOperationDeletionManifestWithBudget(context.Background(), input, fileops.NewZIPResourceBudget())
}

func captureOperationDeletionManifestWithBudget(ctx context.Context, input operationInput, budget *fileops.ZIPResourceBudget) (result *operationDeletionManifest, resultErr error) {
	if !input.delete {
		return nil, nil
	}
	if err := pcv3operation.AdmitZIPWorkingMemory(ctx, budget); err != nil {
		return nil, err
	}

	var charged uint64
	var metadata fileops.ZIPInputMetadataReservation
	defer func() {
		if resultErr != nil {
			metadata.Release()
			budget.Release(charged)
		}
	}()
	reservePath := func(path string) error {
		pathBytes := len(path)
		if !filepath.IsAbs(path) {
			cwd, err := os.Getwd()
			if err != nil {
				return err
			}
			pathBytes += len(cwd) + 1
		}
		cost, err := fileops.ReserveZIPInputPath(budget, pathBytes)
		if err == nil {
			charged += cost
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var filePaths []string
	var folderPaths []string
	switch {
	case input.mode == "encrypt" && (len(input.inputFiles) > 0 || len(input.onlyFolders) > 0):
		filePaths = input.inputFiles
		folderPaths = input.onlyFolders
	case input.mode == "encrypt":
		filePaths = append(filePaths, input.inputFile)
	case input.recombine:
		inputBase := input.inputFile
		if base, ok := fileops.SplitChunkBase(inputBase); ok {
			inputBase = base
		}
		numChunks, _, err := fileops.CountChunksWithCancel(inputBase, func() bool { return ctx.Err() != nil })
		if err != nil {
			return nil, fmt.Errorf("enumerate split sources: %w", err)
		}
		for i := range numChunks {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := reservePath(inputBase); err != nil {
				return nil, err
			}
			filePaths = append(filePaths, inputBase+"."+strconv.Itoa(i))
		}
	default:
		filePaths = append(filePaths, input.inputFile)
	}

	for _, path := range filePaths {
		if err := reservePath(path); err != nil {
			return nil, err
		}
	}
	manifest := &operationDeletionManifest{budget: budget}
	if input.mode == "encrypt" {
		var err error
		manifest.inputIdentities, err = metadata.CaptureInputs(budget, filePaths, input.inputIdentities)
		if err != nil {
			return nil, err
		}
	}
	seenFiles := make(map[string]struct{}, len(filePaths))
	for index, path := range filePaths {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		source, err := captureDeletionSource(path, false)
		if err != nil {
			return nil, err
		}
		if input.mode == "encrypt" {
			if err := manifest.inputIdentities[index].CheckInfo(source.info); err != nil {
				return nil, err
			}
		}
		if _, exists := seenFiles[source.path]; exists {
			continue
		}
		seenFiles[source.path] = struct{}{}
		manifest.files = append(manifest.files, source)
	}

	// A second walk may find new directories. Only ancestors of archived
	// files and the explicitly captured empty leaves can be removed.
	var archivePaths []string
	directoryPrefix := func(path string) string {
		return strings.TrimSuffix(path, string(filepath.Separator)) + string(filepath.Separator)
	}
	emptyLeafIdentities := make(map[string]fileops.ZIPInputIdentity)
	if len(folderPaths) > 0 {
		// The file path strings above are already reserved and absolute.
		archivePaths = make([]string, 0, len(manifest.files))
		for _, file := range manifest.files {
			archivePaths = append(archivePaths, file.path)
		}
		for _, directory := range input.emptyFolders {
			if err := reservePath(directory.Path); err != nil {
				return nil, err
			}
			path, err := filepath.Abs(directory.Path)
			if err != nil {
				return nil, err
			}
			emptyLeafIdentities[path] = directory.Identity
			archivePaths = append(archivePaths, directoryPrefix(path))
		}
		sort.Strings(archivePaths)
	}
	seenDirectories := make(map[string]deletionSource)
	for _, rootPath := range folderPaths {
		if err := reservePath(rootPath); err != nil {
			return nil, err
		}
		root, err := filepath.Abs(filepath.Clean(rootPath))
		if err != nil {
			return nil, fmt.Errorf("resolve source folder %q: %w", rootPath, err)
		}
		err = fileops.WalkZIPInputs(ctx, root, budget, func(path string, entry os.FileInfo, walkErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			represented := false
			if entry != nil && entry.IsDir() {
				prefix := directoryPrefix(path)
				index := sort.SearchStrings(archivePaths, prefix)
				represented = index < len(archivePaths) && strings.HasPrefix(archivePaths[index], prefix)
				if !represented && path != root {
					return filepath.SkipDir
				}
			}
			if walkErr != nil {
				return walkErr
			}
			if !entry.IsDir() {
				return nil
			}
			if err := reservePath(path); err != nil {
				return err
			}
			source, err := captureDeletionSource(path, true)
			if err != nil {
				return err
			}
			if !os.SameFile(entry, source.info) {
				return errSourceDeletionChanged
			}
			if !represented {
				// Validate the explicitly selected root even when it contains
				// no archived entry. It grants no removal authority.
				return filepath.SkipDir
			}
			if pinned, ok := emptyLeafIdentities[source.path]; ok {
				if err := pinned.CheckInfo(source.info); err != nil {
					return err
				}
			}
			if previous, ok := seenDirectories[source.path]; ok && !os.SameFile(previous.info, source.info) {
				return errSourceDeletionChanged
			}
			seenDirectories[source.path] = source
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("capture source folder %q: %w", root, err)
		}
	}
	for _, source := range seenDirectories {
		manifest.directories = append(manifest.directories, source)
	}
	sort.Slice(manifest.directories, func(i, j int) bool {
		left := strings.Count(filepath.Clean(manifest.directories[i].path), string(filepath.Separator))
		right := strings.Count(filepath.Clean(manifest.directories[j].path), string(filepath.Separator))
		if left == right {
			return manifest.directories[i].path > manifest.directories[j].path
		}
		return left > right
	})
	if input.mode == "decrypt" && input.recombine {
		count := uint64(len(manifest.files))
		if count > (math.MaxUint64-64)/32 {
			return nil, fileops.ErrZIPMetadataLimit
		}
		// Conservative allowance for the exact-capacity interface slice on
		// supported 32/64-bit targets; FileInfo objects are already captured.
		cost := 64 + 32*count
		if charged > math.MaxUint64-cost {
			return nil, fileops.ErrZIPMetadataLimit
		}
		if err := budget.Reserve(cost); err != nil {
			return nil, err
		}
		charged += cost
		manifest.recombineInputs = make([]os.FileInfo, len(manifest.files))
		for i, source := range manifest.files {
			manifest.recombineInputs[i] = source.info
		}
	}
	manifest.charged = charged
	manifest.metadata = metadata
	return manifest, nil
}

type deletionSourceState int

const (
	deletionSourceMissing deletionSourceState = iota
	deletionSourceUnchanged
	deletionSourceChanged
)

type operationReporterGate struct {
	mu         sync.Mutex
	open       bool
	ctx        context.Context
	generation uint64
	current    func() uint64
	stopping   func() bool
}

func newOperationReporterGate(
	ctx context.Context,
	generation uint64,
	current func() uint64,
	stopping func() bool,
) *operationReporterGate {
	return &operationReporterGate{
		open:       true,
		ctx:        ctx,
		generation: generation,
		current:    current,
		stopping:   stopping,
	}
}

func (g *operationReporterGate) validLocked() bool {
	return g.open && g.ctx.Err() == nil && !g.stopping() && g.current() == g.generation
}

func (g *operationReporterGate) accept(fn func()) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.validLocked() {
		return false
	}
	fn()
	return true
}

func (g *operationReporterGate) canApply() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.validLocked()
}

func (g *operationReporterGate) cancel(cancel context.CancelFunc) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open {
		return false
	}
	g.open = false
	cancel()
	return true
}

// finish closes callback acceptance and reports whether cancellation won the
// terminal race. The context is cancelled before releasing the gate lock so a
// concurrent cancel callback cannot be accepted after completion wins.
func (g *operationReporterGate) finish(cancel context.CancelFunc) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	cancelled := g.ctx.Err() != nil
	g.open = false
	cancel()
	return cancelled
}

type operationSession struct {
	ctx        context.Context
	cancel     context.CancelFunc
	generation uint64
	gate       *operationReporterGate
}

type recursiveSelectionOutcome int

const (
	recursiveSelectionUnapplied recursiveSelectionOutcome = iota
	recursiveSelectionFailed
	recursiveSelectionApplied
)

func showOverwriteModalForOutput(outputExists, recursively bool) bool {
	return outputExists && !recursively
}

func recursiveStatusCompleted(count int) string {
	fallback := "Completed ({{.Count}} files)"
	if count == 1 {
		fallback = "Completed ({{.Count}} file)"
	}
	return trn("status.recursive_completed", fallback, count, map[string]any{
		"Count": count,
	})
}

func recursiveStatusFailedAll(count int) string {
	fallback := "Failed (all {{.Count}} files)"
	if count == 1 {
		fallback = "Failed (all {{.Count}} file)"
	}
	return trn("status.recursive_failed_all", fallback, count, map[string]any{
		"Count": count,
	})
}

func recursiveStatusCompletedFailed(successCount, failedCount int) string {
	return tr("status.recursive_completed_failed", "Completed ({{.OK}} ok, {{.Failed}} failed)", map[string]any{
		"OK":     successCount,
		"Failed": failedCount,
	})
}

func recursiveProcessingStatus(index, total int) string {
	return tr("status.processing_file", "Processing file {{.Index}}/{{.Total}}...", map[string]any{
		"Index": index,
		"Total": total,
	})
}

func cancelledOperationStatus() string {
	return tr("status.cancelled_by_user", "Operation cancelled by user")
}

func splitSizeReady(snap app.UISnapshot) bool {
	_, err := parseSplitSize(snap.Split, snap.SplitSize)
	return err == nil
}

// onClickStart handles the Start button click.
func (a *App) onClickStart() {
	if a.mobileImportActive {
		return
	}
	a.cancelOpenedPathReadiness()
	a.hideOpenedPathSelectionChoice()

	uiSnap := a.State.UISnapshot()
	if uiSnap.Mode == "" || a.startDisabled(uiSnap) {
		return
	}
	pcv3Output := uiSnap.PCV3Route == app.PCV3RouteReady ||
		uiSnap.Mode == "encrypt"
	if pcv3Output && !uiSnap.Recursively {
		if _, err := os.Lstat(uiSnap.OutputFile); err == nil {
			a.State.SetStatus(
				tr("status.pcv3_output_exists", "PCV3 output already exists. Choose a different name."),
				util.RED,
			)
			a.updateUIState()
			return
		}
		if uiSnap.PCV3Route == app.PCV3RouteReady {
			a.startPCV3Work()
			return
		}
	}

	if !a.State.Recursively {
		input, err := a.captureOperationInput(a.State.Snapshot())
		if err != nil {
			a.State.SetStatusMessage(app.StatusInvalidSplitSize, util.RED, app.StatusArgs{})
			a.updateUIState()
			return
		}
		defer secret.SecureZero(input.password)
		if err := validateOperationInputSafety(input); err != nil {
			a.State.SetStatus(err.Error(), util.RED)
			a.updateUIState()
			return
		}
	}

	_, outputExists := os.Stat(a.State.OutputFile)
	if showOverwriteModalForOutput(outputExists == nil, a.State.Recursively) {
		a.showOverwriteModal()
		return
	}

	a.startWork()
}

func parseSplitSize(enabled bool, value string) (int, error) {
	if !enabled {
		return 1, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n <= 0 {
		return 0, errors.New("invalid split size")
	}
	return n, nil
}

func validateOperationInputSafety(input operationInput) error {
	var err error
	if input.mode == "encrypt" {
		archive := input.withArchiveDirectories()
		err = (&volume.EncryptRequest{
			InputFile:       input.inputFile,
			InputFiles:      archive.inputFiles,
			InputIdentities: archive.inputIdentities,
			OnlyFiles:       input.onlyFiles,
			OnlyFolders:     input.onlyFolders,
			OutputFile:      input.outputFile,
			Keyfiles:        input.keyfiles,
		}).ValidateOutputSafety()
	} else {
		err = (&volume.DecryptRequest{
			InputFile:  input.inputFile,
			OutputFile: input.outputFile,
			Keyfiles:   input.keyfiles,
			Recombine:  input.recombine,
		}).ValidateOutputSafety()
	}
	if err != nil {
		return err
	}
	return validateDeletionSafety(input)
}

func (input operationInput) withArchiveDirectories() operationInput {
	input.inputFiles = slices.Grow(input.inputFiles, len(input.emptyFolders))
	input.inputIdentities = slices.Grow(input.inputIdentities, len(input.emptyFolders))
	for _, directory := range input.emptyFolders {
		input.inputFiles = append(input.inputFiles, directory.Path)
		input.inputIdentities = append(input.inputIdentities, directory.Identity)
	}
	input.emptyFolders = nil
	return input
}

func validateDeletionSafety(input operationInput) error {
	if !input.delete {
		return nil
	}

	deleteFiles := make([]string, 0, len(input.inputFiles)+1)
	deleteFolders := make([]string, 0, len(input.onlyFolders))
	if input.mode == "encrypt" {
		if len(input.inputFiles) > 0 || len(input.onlyFolders) > 0 {
			deleteFiles = append(deleteFiles, input.inputFiles...)
			deleteFolders = append(deleteFolders, input.onlyFolders...)
		} else if input.inputFile != "" {
			deleteFiles = append(deleteFiles, input.inputFile)
		}

		for _, folder := range deleteFolders {
			inside, err := operationPathInside(folder, input.outputFile)
			if err != nil {
				return err
			}
			if inside {
				return fmt.Errorf("output %q is inside source folder %q scheduled for deletion", input.outputFile, folder)
			}
		}
	} else if input.recombine {
		inputBase := input.inputFile
		if base, ok := fileops.SplitChunkBase(inputBase); ok {
			inputBase = base
		}
		numChunks, _, err := fileops.CountChunks(inputBase)
		if err == nil {
			for i := range numChunks {
				deleteFiles = append(deleteFiles, fmt.Sprintf("%s.%d", inputBase, i))
			}
		}
	} else if input.inputFile != "" {
		deleteFiles = append(deleteFiles, input.inputFile)
	}

	for _, keyfile := range input.keyfiles {
		for _, source := range deleteFiles {
			same, err := fileops.SamePathOrFile(keyfile, source)
			if err != nil {
				return err
			}
			if same {
				return fmt.Errorf("keyfile %q aliases source %q scheduled for deletion", keyfile, source)
			}
		}
		for _, folder := range deleteFolders {
			inside, err := operationPathInside(folder, keyfile)
			if err != nil {
				return err
			}
			if inside {
				return fmt.Errorf("keyfile %q is inside source folder %q scheduled for deletion", keyfile, folder)
			}
		}
	}

	return nil
}

func operationPathInside(rootPath, candidatePath string) (bool, error) {
	root, err := resolveOperationPath(rootPath)
	if err != nil {
		return false, err
	}
	candidate, err := resolveOperationPath(candidatePath)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false, fmt.Errorf("compare %q with %q: %w", rootPath, candidatePath, err)
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))), nil
}

func resolveOperationPath(path string) (string, error) {
	absolute, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", path, err)
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		return filepath.Clean(resolved), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("resolve path %q: %w", path, err)
	}

	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err == nil {
		return filepath.Join(parent, filepath.Base(absolute)), nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return absolute, nil
	}
	return "", fmt.Errorf("resolve parent of %q: %w", path, err)
}

func (a *App) captureOperationInput(snap app.Snapshot) (operationInput, error) {
	chunkSize := 1
	if snap.Mode == "encrypt" {
		var err error
		chunkSize, err = parseSplitSize(snap.Split, snap.SplitSize)
		if err != nil {
			return operationInput{}, err
		}
	}

	return operationInput{
		mode:            snap.Mode,
		inputFile:       snap.InputFile,
		inputFiles:      append([]string(nil), snap.InputFiles...),
		inputIdentities: append([]fileops.ZIPInputIdentity(nil), snap.InputIdentities...),
		emptyFolders:    snap.EmptyFolders,
		onlyFiles:       append([]string(nil), snap.OnlyFiles...),
		onlyFolders:     append([]string(nil), snap.OnlyFolders...),
		outputFile:      snap.OutputFile,
		password:        []byte(snap.Password),
		keyfiles:        append([]string(nil), snap.Keyfiles...),
		keyfileOrdered:  snap.KeyfileOrdered,
		comments:        snap.Comments,
		paranoid:        snap.Paranoid,
		reedSolomon:     snap.ReedSolomon,
		deniability:     snap.Deniability,
		compress:        snap.Compress,
		split:           snap.Split,
		chunkSize:       chunkSize,
		chunkUnit:       splitUnitFromIndex(snap.SplitSelected),
		forceDecrypt:    snap.Keep,
		verifyFirst:     snap.VerifyFirst,
		autoUnzip:       snap.AutoUnzip,
		sameLevel:       snap.SameLevel,
		recombine:       snap.Recombine,
		delete:          snap.Mode == "encrypt" && snap.Delete,
		rsCodecs:        a.rsCodecs,
	}, nil
}

func (a *App) newOperationSession() *operationSession {
	generation := a.operationGeneration.Add(1)
	return a.newOperationSessionForGeneration(generation)
}

func (a *App) newOperationSessionForGeneration(generation uint64) *operationSession {
	ctx, cancel := context.WithCancel(a.workers.ctx)
	session := &operationSession{
		ctx:        ctx,
		cancel:     cancel,
		generation: generation,
	}
	session.gate = newOperationReporterGate(
		ctx,
		generation,
		a.operationGeneration.Load,
		a.workers.isStopping,
	)
	return session
}

func (a *App) setOperationSession(session *operationSession) {
	a.operationMu.Lock()
	a.operationSession = session
	a.operationMu.Unlock()
}

func (a *App) isCurrentOperation(session *operationSession) bool {
	a.operationMu.Lock()
	defer a.operationMu.Unlock()
	return a.operationSession == session && a.operationGeneration.Load() == session.generation
}

func (a *App) clearOperationSession(session *operationSession) {
	a.operationMu.Lock()
	if a.operationSession == session {
		a.operationSession = nil
	}
	a.operationMu.Unlock()
}

func (a *App) stopCurrentOperation() {
	a.operationMu.Lock()
	session := a.operationSession
	a.operationMu.Unlock()
	if session == nil {
		return
	}
	session.gate.cancel(session.cancel)
}

func (a *App) operationCanApply(session *operationSession) bool {
	return !a.workers.isStopping() && session.ctx.Err() == nil && a.isCurrentOperation(session)
}

// startWork begins the encryption/decryption operation. It is called only from
// Fyne callbacks and captures every worker input before launching the worker.
func (a *App) startWork() {
	if initial := a.State.UISnapshot(); initial.PCV3Route == app.PCV3RouteReady && !initial.Recursively {
		a.startPCV3Work()
		return
	}
	snap := a.State.Snapshot()
	uiSnap := a.State.UISnapshot()
	mobile := isMobile()

	if uiSnap.RecursiveGroup && (mobile || !uiSnap.CanStart()) {
		return
	}
	if uiSnap.Recursively && !uiSnap.RecursiveD1 && snap.Mode == "encrypt" {
		if _, err := parseSplitSize(snap.Split, snap.SplitSize); err != nil {
			a.State.SetStatusMessage(app.StatusInvalidSplitSize, util.RED, app.StatusArgs{})
			a.updateUIState()
			return
		}
	}

	var input operationInput
	var err error
	if !uiSnap.Recursively {
		input, err = a.captureOperationInput(snap)
		if err != nil {
			a.State.SetStatusMessage(app.StatusInvalidSplitSize, util.RED, app.StatusArgs{})
			a.updateUIState()
			return
		}
		if err := validateDeletionSafety(input); err != nil {
			secret.SecureZero(input.password)
			a.State.SetStatus(err.Error(), util.RED)
			a.updateUIState()
			return
		}
	} else if len(snap.InputFiles) == 0 {
		a.State.SetStatusMessage(app.StatusNoFilesToProcess, util.YELLOW, app.StatusArgs{})
		a.State.SetWorking(false)
		a.State.SetShowProgress(false)
		a.updateUIState()
		return
	}

	reservation, ok := a.workers.reserve()
	if !ok {
		secret.SecureZero(input.password)
		return
	}
	launched := false
	defer func() {
		if !launched {
			reservation.release()
		}
	}()

	session := a.newOperationSession()
	if a.workers.isStopping() || session.ctx.Err() != nil {
		session.gate.cancel(session.cancel)
		secret.SecureZero(input.password)
		return
	}
	a.setOperationSession(session)
	a.State.OutputChosenViaSaveDialog = false
	a.State.SetWorking(true)
	a.State.SetShowProgress(true)
	a.State.FastDecode = true
	a.State.SetCanCancel(true)
	a.State.ModalID++
	a.showProgressModal(session)

	executor := a.operationExecutor
	if executor == nil {
		executor = executeVolumeOperation
	}
	reporter := a.CreateReporter(session)

	launched = true
	if uiSnap.Recursively {
		saved := a.State.RecursiveSnapshot()
		selection := app.Snapshot{InputFiles: snap.InputFiles, InputIdentities: snap.InputIdentities}
		reservation.launch(func(context.Context) {
			lastInput, result := a.runRecursiveOperation(session, executor, reporter, selection, saved)
			if mobile {
				a.CleanupMobileTempFiles()
			}
			a.finishOperationWorker(session, lastInput, result, true)
		})
		return
	}

	reservation.launch(func(context.Context) {
		result := a.runCapturedOperation(session.ctx, executor, reporter, input)
		if mobile {
			a.CleanupMobileTempFiles()
		}
		a.finishOperationWorker(session, input, result, false)
	})
}

func pcv3ModeForIntent(intent app.PCV3OperationIntent) (pcv3operation.Mode, bool) {
	normal := intent.Format == app.PCV3FormatNormal
	switch intent.Action {
	case app.PCV3ActionDecrypt:
		if normal {
			return pcv3operation.ModeReadNormal, true
		}
		return pcv3operation.ModeReadD1, intent.Format == app.PCV3FormatD1
	case app.PCV3ActionRecovery:
		if normal {
			return pcv3operation.ModeRecoverNormal, true
		}
		return pcv3operation.ModeRecoverD1, intent.Format == app.PCV3FormatD1
	case app.PCV3ActionForce:
		if normal {
			return pcv3operation.ModeForceNormal, true
		}
		return pcv3operation.ModeForceD1, intent.Format == app.PCV3FormatD1
	case app.PCV3ActionForceUnverified:
		if normal {
			return pcv3operation.ModeForceUnverifiedNormal, true
		}
		return pcv3operation.ModeForceUnverifiedD1, intent.Format == app.PCV3FormatD1
	default:
		return 0, false
	}
}

var openPCV3Keyfile = openPCV3InputFile

func pcv3FactorsForIntent(intent *app.PCV3OperationIntent) (*pcv3operation.FactorRequest, error) {
	if intent == nil {
		return nil, errors.New("invalid PCV3 intent")
	}
	if len(intent.Keyfiles) > pcv3operation.MaxKeyfiles {
		return nil, fmt.Errorf("PCV3 supports at most %d keyfiles", pcv3operation.MaxKeyfiles)
	}
	password := intent.Password
	intent.Password = nil
	var policy pcv3operation.FactorPolicy
	switch intent.FactorPolicy {
	case app.PCV3FactorPolicyPassword:
		policy = pcv3operation.FactorPolicyPasswordOnly
	case app.PCV3FactorPolicyKeyfiles:
		policy = pcv3operation.FactorPolicyKeyfilesOnly
	case app.PCV3FactorPolicyCombined:
		policy = pcv3operation.FactorPolicyPasswordAndKeyfiles
	default:
		secret.SecureZero(password)
		return nil, errors.New("invalid PCV3 factor policy")
	}
	order := pcv3operation.KeyfileModeNone
	if intent.FactorPolicy != app.PCV3FactorPolicyPassword {
		switch intent.KeyfileOrder {
		case app.PCV3KeyfileOrderSelected:
			order = pcv3operation.KeyfileModeOrdered
		case app.PCV3KeyfileOrderAny:
			order = pcv3operation.KeyfileModeUnordered
		default:
			secret.SecureZero(password)
			return nil, errors.New("invalid PCV3 keyfile order")
		}
	}
	factors := pcv3operation.NewPinnedFactorRequest(policy, order, password)
	for _, path := range intent.Keyfiles {
		file, err := openPCV3Keyfile(path)
		if err != nil {
			_ = factors.Close()
			return nil, errors.New("PCV3 keyfile could not be opened safely")
		}
		info, statErr := file.Stat()
		if statErr != nil || info == nil || !info.Mode().IsRegular() || info.Size() < 0 {
			_ = file.Close()
			_ = factors.Close()
			return nil, errors.New("PCV3 keyfile must be a regular file")
		}
		factors.Keyfiles = append(factors.Keyfiles, pcv3operation.OwnKeyfileReader(file))
	}
	return factors, nil
}

func buildPCV3Request(intent *app.PCV3OperationIntent) (*pcv3operation.Request, error) {
	if intent == nil || intent.Source == nil || intent.Target == "" {
		return nil, errors.New("invalid PCV3 operation intent")
	}
	mode, ok := pcv3ModeForIntent(*intent)
	if !ok {
		return nil, errors.New("invalid PCV3 operation mode")
	}
	if intent.D1SuiteHint != 0 &&
		(mode != pcv3operation.ModeForceUnverifiedD1 ||
			(intent.D1SuiteHint != pcv3operation.SuiteStandard && intent.D1SuiteHint != pcv3operation.SuiteParanoid)) {
		return nil, errors.New("D1 recovery profile requires unverified D1 recovery")
	}
	factors, err := pcv3FactorsForIntent(intent)
	if err != nil {
		return nil, err
	}
	request := &pcv3operation.Request{
		Mode:        mode,
		D1SuiteHint: intent.D1SuiteHint,
		Source:      intent.Source,
		SplitBase:   intent.SplitBase,
		Factors:     factors,
		Target:      intent.Target,
		Protected:   append([]string(nil), intent.Keyfiles...),
	}
	intent.Source = nil
	intent.SplitBase = ""
	intent.D1SuiteHint = 0
	for index := range intent.Keyfiles {
		intent.Keyfiles[index] = ""
	}
	intent.Keyfiles = nil
	intent.Target = ""
	return request, nil
}

func closePCV3Intent(intent *app.PCV3OperationIntent) {
	if intent == nil {
		return
	}
	secret.SecureZero(intent.Password)
	intent.Password = nil
	if intent.Source != nil {
		_ = intent.Source.Close()
		intent.Source = nil
	}
	intent.SplitBase = ""
	intent.D1SuiteHint = 0
	for index := range intent.Keyfiles {
		intent.Keyfiles[index] = ""
	}
	intent.Keyfiles = nil
}

func pcv3TerminalPresentation(diagnostic pcv3operation.Diagnostic) pcv3operation.Presentation {
	stage := pcv3operation.StageCredentialPolicy
	if diagnostic == pcv3operation.DiagnosticCancellation {
		stage = pcv3operation.StageCancellation
	}
	presentation, _ := pcv3operation.NewPresentation(pcv3operation.PresentationSpec{
		Outcome:    pcv3operation.OutcomeOperationFailed,
		Stage:      stage,
		Code:       pcv3operation.CodeOperationFailed,
		Diagnostic: diagnostic,
	})
	return presentation
}

// syncPCV3CredentialIntent pins exactly the factors entered in the GUI. It does
// not consult volume metadata or try alternative credential combinations.
func (a *App) syncPCV3CredentialIntent() {
	snap := a.State.UISnapshot()
	if snap.PCV3Route != app.PCV3RouteReady || snap.Working || snap.Scanning {
		return
	}
	factor, order := app.PCV3FactorPolicyUnset, app.PCV3KeyfileOrderUnset
	if snap.KeyfileCount > 0 {
		factor, order = app.PCV3FactorPolicyKeyfiles, app.PCV3KeyfileOrderAny
		if snap.KeyfileOrdered {
			order = app.PCV3KeyfileOrderSelected
		}
		if snap.Password != "" {
			factor = app.PCV3FactorPolicyCombined
		}
	} else if snap.Password != "" {
		factor = app.PCV3FactorPolicyPassword
	}
	if factor != snap.PCV3Factor || order != snap.PCV3Order {
		a.State.SetPCV3Intent(snap.PCV3Action, factor, order)
	}
}

func (a *App) startPCV3Work() {
	a.syncPCV3CredentialIntent()
	reservation, ok := a.workers.reserve()
	if !ok {
		a.pcv3Result = nil
		a.pcv3ResultFromEncryption = false
		a.State.SetPCV3Result(pcv3TerminalPresentation(pcv3operation.DiagnosticResourceBusy))
		a.updateUIState()
		return
	}
	launched := false
	defer func() {
		if !launched {
			reservation.release()
		}
	}()

	intent, ok := a.State.TakePCV3OperationIntent()
	if !ok {
		return
	}
	session := a.newOperationSession()
	a.setOperationSession(session)
	a.retirePCV3ResultView()
	a.releasePCV3Result()
	a.State.SetWorking(true)
	a.State.SetCanCancel(true)
	reporter := a.pcv3Reporter(session)
	var consent pcv3operation.Consent
	if intent.Action == app.PCV3ActionForceUnverified {
		consent = a.pcv3Consent(session)
	}
	executor := a.pcv3OperationExecutor
	if executor == nil {
		options := pcv3operation.ExecutionOptions{LinuxDesktopCleanup: true}
		if intent.Action == app.PCV3ActionDecrypt {
			options.ArchiveAction = pcv3operation.ArchiveSave
			if intent.AutoUnzip {
				options.VerifyRestored = intent.VerifyRestored
				options.ArchiveAction = pcv3operation.ArchiveExtract
				options.ArchiveReview = a.pcv3ArchiveReview(session)
				if intent.SameLevel {
					options.ArchiveAction = pcv3operation.ArchiveExtractSameLevel
				}
			}
		}
		executor = func(ctx context.Context, request *pcv3operation.Request) *pcv3operation.Result {
			return pcv3operation.RunWithOptions(ctx, request, options)
		}
	}
	launched = true
	reservation.launch(func(context.Context) {
		// File admission may block on a slow filesystem. Keep it in the
		// tracked worker so cancellation and the GUI remain available.
		request, err := buildPCV3Request(&intent)
		closePCV3Intent(&intent)
		if err != nil {
			a.finishPCV3Worker(session, nil, pcv3operation.DiagnosticCredentialPolicy)
			return
		}
		if session.ctx.Err() != nil {
			_ = request.Source.Close()
			_ = request.Factors.Close()
			a.finishPCV3Worker(session, nil, pcv3operation.DiagnosticCancellation)
			return
		}
		request.Reporter = reporter
		request.Consent = consent
		result := executor(session.ctx, request)
		a.finishPCV3Worker(session, result, pcv3operation.DiagnosticCoreFailure)
	})
	a.clearCredentialEntries()
	a.refreshAdvanced()
	a.updateUIState()
}

func (a *App) pcv3Reporter(session *operationSession) pcv3operation.Reporter {
	return func(status pcv3operation.Status) error {
		if !session.gate.accept(func() { a.State.SetPCV3Progress(status.Code()) }) {
			return context.Canceled
		}
		fyne.Do(func() {
			if session.gate.canApply() {
				a.updateUIState()
			}
		})
		return nil
	}
}

func (a *App) pcv3Consent(session *operationSession) pcv3operation.Consent {
	return func(request pcv3operation.ConsentRequest, action pcv3operation.ConsentAction) error {
		if session == nil || action == nil || a.Window == nil || !session.gate.canApply() {
			return nil
		}
		type choice struct {
			role pcv3operation.PhysicalRole
			ok   bool
		}
		chosen := make(chan choice, 1)
		var once sync.Once
		send := func(value choice) { once.Do(func() { chosen <- value }) }
		var consentDialog dialog.Dialog
		valid := false
		fyne.DoAndWait(func() {
			view, ok := newPCV3ConsentView(
				request.Mode(), request.AllowedRoles(),
				func(role pcv3operation.PhysicalRole) {
					send(choice{role: role, ok: true})
					if consentDialog != nil {
						consentDialog.Hide()
					}
				},
				func() {
					send(choice{})
					if consentDialog != nil {
						consentDialog.Hide()
					}
				},
			)
			if !ok {
				return
			}
			valid = true
			consentDialog = dialog.NewCustomWithoutButtons(
				tr("pcv3.consent.title", "Recover unverified data?"), view.content, a.Window,
			)
			consentDialog.SetOnClosed(func() { send(choice{}) })
			consentDialog.Show()
			a.Window.Canvas().Focus(view.cancel)
		})
		if !valid {
			return nil
		}
		select {
		case selection := <-chosen:
			if !selection.ok || !session.gate.canApply() {
				return nil
			}
			return action(selection.role)
		case <-session.ctx.Done():
			fyne.Do(func() {
				if consentDialog != nil {
					consentDialog.Hide()
				}
			})
			return nil
		}
	}
}

func (a *App) finishPCV3Worker(session *operationSession, result *pcv3operation.Result, failure pcv3operation.Diagnostic) {
	cancelled := session.gate.finish(session.cancel)
	if a.workers.isStopping() || a.operationGeneration.Load() != session.generation {
		cleanup := a.disposePCV3Result(result)
		a.clearOperationSession(session)
		a.refreshPCV3CleanupWarningIfAlive(cleanup)
		return
	}
	fyne.Do(func() {
		if a.workers.isStopping() || !a.isCurrentOperation(session) {
			cleanup := a.disposePCV3Result(result)
			a.clearOperationSession(session)
			if cleanup.present() && !a.workers.isStopping() {
				a.updateUIState()
			}
			return
		}
		a.clearOperationSession(session)
		a.State.SetWorking(false)
		a.State.SetCanCancel(false)
		a.State.SetPCV3ResultComment(result)
		a.pcv3ResultFromEncryption = false
		if result != nil {
			a.pcv3Result = result
			a.pcv3ResultGeneration = session.generation
			a.State.SetPCV3Result(result.Presentation())
		} else if cancelled {
			a.pcv3Result = nil
			a.State.SetPCV3Result(pcv3TerminalPresentation(pcv3operation.DiagnosticCancellation))
		} else {
			a.pcv3Result = nil
			a.State.SetPCV3Result(pcv3TerminalPresentation(failure))
		}
		a.refreshAdvanced()
		a.updateUIState()
	})
}

type pcv3CleanupFacts struct {
	incomplete          bool
	durabilityUncertain bool
}

func (facts pcv3CleanupFacts) present() bool { return facts.incomplete || facts.durabilityUncertain }

func (facts pcv3CleanupFacts) merge(next pcv3CleanupFacts) pcv3CleanupFacts {
	return pcv3CleanupFacts{
		incomplete:          facts.incomplete || next.incomplete,
		durabilityUncertain: facts.durabilityUncertain || next.durabilityUncertain,
	}
}

func disposePCV3Result(result *pcv3operation.Result) (cleanup pcv3CleanupFacts) {
	if result == nil {
		return cleanup
	}
	cleanup = pcv3CleanupFromPresentation(result.Presentation())
	defer func() {
		if recover() != nil {
			cleanup.incomplete = true
		}
	}()
	followUp := result.ArchiveFollowUp()
	if followUp == nil {
		return cleanup
	}
	next := followUp.Close()
	if next == nil {
		cleanup.incomplete = true
		return cleanup
	}
	return cleanup.merge(pcv3CleanupFromPresentation(next.Presentation()))
}

func pcv3CleanupFromPresentation(presentation pcv3operation.Presentation) (cleanup pcv3CleanupFacts) {
	for _, warning := range presentation.Warnings() {
		switch warning {
		case pcv3operation.WarningCleanupIncomplete:
			cleanup.incomplete = true
		case pcv3operation.WarningCleanupDurabilityUncertain:
			cleanup.durabilityUncertain = true
		}
	}
	return cleanup
}

func pcv3CleanupIncomplete(presentation pcv3operation.Presentation) bool {
	return pcv3CleanupFromPresentation(presentation).incomplete
}

func (a *App) latchPCV3CleanupResult(result *pcv3operation.Result) pcv3CleanupFacts {
	cleanup := pcv3CleanupFacts{incomplete: true}
	if result != nil {
		cleanup = pcv3CleanupFromPresentation(result.Presentation())
	}
	a.State.LatchPCV3Cleanup(cleanup.incomplete, cleanup.durabilityUncertain)
	return cleanup
}

func (a *App) disposePCV3Result(result *pcv3operation.Result) pcv3CleanupFacts {
	var cleanup pcv3CleanupFacts
	if a.pcv3ResultDisposer == nil {
		cleanup = disposePCV3Result(result)
	} else {
		if result != nil {
			cleanup = pcv3CleanupFromPresentation(result.Presentation())
		}
		cleanup.incomplete = a.pcv3ResultDisposer(result) || cleanup.incomplete
	}
	a.State.LatchPCV3Cleanup(cleanup.incomplete, cleanup.durabilityUncertain)
	return cleanup
}

func (a *App) refreshPCV3CleanupWarningIfAlive(cleanup pcv3CleanupFacts) {
	if !cleanup.present() || a.workers.isStopping() {
		return
	}
	fyne.Do(func() {
		if !a.workers.isStopping() {
			a.updateUIState()
		}
	})
}

// retirePCV3ResultView runs only from the owning Fyne callback.
func (a *App) retirePCV3ResultView() {
	if a.commentsResultLabel != nil {
		a.commentsResultLabel.MouseOut()
		a.commentsResultLabel = nil
	}
	if a.pcv3ArchiveReviewModal != nil {
		a.pcv3ArchiveReviewModal.Hide()
		a.pcv3ArchiveReviewModal = nil
	}
}

// releasePCV3Result also runs after the event loop stops; it must remain nonvisual.
func (a *App) releasePCV3Result() {
	a.pcv3ArchiveSummary = nil
	a.commentsResultLabel = nil
	a.pcv3ArchiveReviewModal = nil
	result := a.pcv3Result
	a.pcv3Result = nil
	a.pcv3ResultFromEncryption = false
	a.pcv3ResultGeneration = 0
	a.disposePCV3Result(result)
}

// refreshPCV3Surface reports whether progress or a result replaces the form.
func (a *App) refreshPCV3Surface(snap app.UISnapshot) bool {
	if a.pcv3Container == nil {
		return false
	}
	if a.commentsResultLabel != nil {
		a.commentsResultLabel.MouseOut()
		a.commentsResultLabel = nil
	}
	a.pcv3Container.RemoveAll()
	if snap.PCV3CleanupIncomplete && !pcv3CleanupIncomplete(snap.PCV3Result) {
		a.pcv3Container.Add(wrappedPCV3Title(tr("pcv3.warning.cleanup_title", "Cleanup could not be confirmed")))
		a.pcv3Container.Add(wrappedPCV3Label(pcv3WarningText(pcv3operation.WarningCleanupIncomplete)))
	}
	if snap.PCV3CleanupDurabilityUncertain && !pcv3CleanupFromPresentation(snap.PCV3Result).durabilityUncertain {
		a.pcv3Container.Add(wrappedPCV3Title(tr("pcv3.warning.cleanup_durability_title", "Cleanup may not persist after a power loss")))
		a.pcv3Container.Add(wrappedPCV3Label(pcv3WarningText(pcv3operation.WarningCleanupDurabilityUncertain)))
	}
	switch snap.PCV3Route {
	case app.PCV3RouteChecking:
		a.pcv3Container.Show()
		a.pcv3Container.Add(wrappedPCV3Label(tr("pcv3.routing.checking", "Checking selected file…")))
		return false
	case app.PCV3RouteFailed:
		a.pcv3Container.Show()
		a.pcv3Container.Add(wrappedPCV3Label(tr("pcv3.routing.failed", "The selected file could not be classified safely. No operation was started.")))
		return false
	case app.PCV3RouteReady, app.PCV3RouteTransferred:
		a.pcv3Container.Show()
		if snap.Working {
			if a.pcv3ArchiveSummary != nil {
				a.pcv3Container.Add(wrappedPCV3Label(pcv3ArchiveSummaryText(*a.pcv3ArchiveSummary)))
			} else {
				a.pcv3Container.Add(wrappedPCV3Label(pcv3ProgressText(snap.PCV3Progress)))
			}
			if snap.CanCancel {
				label := tr("pcv3.progress.cancel_decryption", "Cancel decryption")
				if snap.PCV3Action != app.PCV3ActionDecrypt {
					label = tr("pcv3.progress.cancel_recovery", "Cancel recovery")
				}
				a.pcv3CancelButton = widget.NewButton(label, func() {
					a.operationMu.Lock()
					session := a.operationSession
					a.operationMu.Unlock()
					if session != nil {
						a.cancelOperation(session)
					}
				})
				a.pcv3CancelButton.Importance = widget.HighImportance
				a.pcv3Container.Add(a.pcv3CancelButton)
			} else {
				a.pcv3CancelButton = nil
			}
			return true
		}
		if snap.PCV3Result.CompletionClass() != pcv3operation.CompletionUnknown {
			a.pcv3Container.Add(a.buildPCV3ResultView(snap.PCV3Result, a.pcv3Result))
			return true
		}
		if len(a.pcv3Container.Objects) == 0 {
			a.pcv3Container.Hide()
		}
		return false
	}
	if a.recursiveReport != nil || (a.pcv3Result != nil && snap.PCV3Result.CompletionClass() != pcv3operation.CompletionUnknown) {
		a.pcv3Container.Show()
		a.pcv3Container.Add(a.buildPCV3ResultView(snap.PCV3Result, a.pcv3Result))
		return true
	}
	if snap.PCV3CleanupIncomplete || snap.PCV3CleanupDurabilityUncertain {
		a.pcv3Container.Show()
		return false
	}
	a.pcv3Container.Hide()
	return false
}

func (a *App) buildPCV3ResultView(
	presentation pcv3operation.Presentation,
	result *pcv3operation.Result,
) fyne.CanvasObject {
	if a.commentsResultLabel != nil {
		a.commentsResultLabel.MouseOut()
		a.commentsResultLabel = nil
	}
	outcome := a.pcv3ResultOutcomeCopy(presentation, result)
	if result != nil && result == a.pcv3Result {
		if requirements, supplied, ok := result.CredentialPolicyMismatch(); ok {
			outcome.Body = pcv3ExactFactorMismatchCopy(requirements, supplied)
		}
	}
	publication := pcv3PublicationCopy(presentation)
	// Cancellation and batch totals are finalized after the core result.
	// They describe the whole operation, not just its last published file.
	if a.State != nil && (a.recursiveReport != nil || (result != nil && result == a.pcv3Result)) {
		snap := a.State.UISnapshot()
		if snap.PCV3Route == app.PCV3RouteNone || snap.Recursively {
			switch snap.Status.Kind {
			case app.StatusCancelledByUser, app.StatusCompletedSomeDeleteFailed, app.StatusKeyfileReadAccessDenied, app.StatusRecursiveGroupKeyfileLimit:
				outcome.Title = renderStatus(snap.Status, snap)
				outcome.Body = ""
				publication.Title = ""
			case app.StatusRecursiveCompleted, app.StatusRecursiveCompletedFailed, app.StatusRecursiveFailedAll, app.StatusRecursiveUnverified, app.StatusRecursiveGroupStopped:
				outcome.Title = renderStatus(snap.Status, snap)
				outcome.Body = ""
				publication.Title = ""
				publication.Body = ""
			case app.StatusCustom:
				if (snap.Recursively || a.recursiveReport != nil) && presentation.CompletionClass() != pcv3operation.CompletionClean {
					if a.recursiveReport != nil {
						snap.Status.Text = recursiveWarningTitle(outcome.Title, presentation, a.recursiveReport.summary, snap)
					}
					outcome.Title = renderStatus(snap.Status, snap)
					outcome.Body = ""
					publication.Title = ""
				}
			}
		}
	}
	if result != nil && result == a.pcv3Result && result.SplitOutputUncertain() {
		publication.Body = tr("pcv3.publication.split_uncertain.body", "All parts were created. Write durability could not be confirmed, so the complete encrypted file and source files were kept.")
	}
	content := container.NewVBox()
	if outcome.Title != "" {
		content.Add(wrappedPCV3Title(outcome.Title))
	}
	if outcome.Body != "" {
		content.Add(wrappedPCV3Label(outcome.Body))
	}
	if a.recursiveReport == nil && result != nil && result == a.pcv3Result {
		if summary := result.ArchiveSummary(); summary.Files+summary.Directories > 0 {
			counts := map[string]any{
				"Files": summary.Files, "Folders": summary.Directories, "Empty": summary.EmptyDirectories, "Size": util.Sizeify(summary.UnpackedBytes),
			}
			if result.IsWriteOutput() {
				content.Add(wrappedPCV3Label(tr("pcv3.archive.created", "Archive created (files {{.Files}}, folders {{.Folders}}, empty {{.Empty}}, {{.Size}})", counts)))
			} else {
				content.Add(wrappedPCV3Label(tr("pcv3.archive.verified", "Archive checked (files {{.Files}}, folders {{.Folders}}, empty {{.Empty}}, {{.Size}})", counts)))
			}
			if summary.Extracted || summary.PublishedFiles > 0 {
				content.Add(wrappedPCV3Label(tr("pcv3.archive.restored", "Files restored {{.Count}}, metadata differences {{.Differences}}", map[string]any{"Count": summary.PublishedFiles, "Differences": summary.MetadataDifferences})))
			}
			if summary.Readback == fileops.ReadbackMatch {
				content.Add(wrappedPCV3Label(tr("pcv3.archive.matched", "All restored files were read back and matched the archive.")))
			}
		}
		if comment := result.AuthenticatedComment(); comment != "" {
			label := ttwidget.NewLabel(commentsLabelText("decrypt", app.CommentsPreviewAuthenticated))
			label.TextStyle = fyne.TextStyle{Bold: true}
			label.Wrapping = fyne.TextWrapWord
			label.SetToolTip(resultCommentsToolTip(a.State.UISnapshot()))
			a.commentsResultLabel = label
			content.Add(label)
			content.Add(wrappedPCV3Label(comment))
		}
	}
	if publication.Title != "" && publication.Title != outcome.Title {
		content.Add(wrappedPCV3Title(publication.Title))
	}
	if publication.Body != "" {
		content.Add(wrappedPCV3Label(publication.Body))
	}
	hasCleanupWarning := false
	hasCleanupDurabilityWarning := false
	for _, warning := range presentation.Warnings() {
		if warning == pcv3operation.WarningCleanupIncomplete {
			hasCleanupWarning = true
			content.Add(wrappedPCV3Title(tr("pcv3.warning.cleanup_title", "Cleanup could not be confirmed")))
		}
		if warning == pcv3operation.WarningCleanupDurabilityUncertain {
			hasCleanupDurabilityWarning = true
			content.Add(wrappedPCV3Title(tr("pcv3.warning.cleanup_durability_title", "Cleanup may not persist after a power loss")))
		}
		content.Add(wrappedPCV3Label(pcv3WarningText(warning)))
	}

	generation := a.pcv3ResultGeneration
	if presentation.ArchivePending() && result != nil && result == a.pcv3Result &&
		result.ArchiveFollowUp() != nil {
		extract := widget.NewButton(tr("pcv3.archive.extract", "Extract archive"), func() {
			if result != a.pcv3Result || generation != a.pcv3ResultGeneration {
				return
			}
			picker := dialog.NewFolderOpen(func(uri fyne.ListableURI, err error) {
				a.handlePCV3ArchiveFolderSelection(result, generation, uri, err)
			}, a.Window)
			picker.Show()
		})
		closeButton := widget.NewButton(tr("pcv3.archive.close", "Close without extracting"), func() {
			a.consumePCV3Archive(result, generation, nil)
		})
		closeButton.Importance = widget.HighImportance
		content.Add(container.NewGridWithColumns(2, closeButton, extract))
		return content
	}
	if presentation.ArchivePending() {
		return content
	}
	if notice := a.pcv3ResourceNotice(presentation.Diagnostic(), result.ResourceCause(), result); notice != nil {
		content.Add(notice)
	}
	if result != nil && result == a.pcv3Result {
		if inspection := result.ArtifactInspection(); inspection != nil {
			inspect := widget.NewButton(tr("pcv3.recovery.inspect", "Inspect recovery artifact"), func() {
				if result == a.pcv3Result && generation == a.pcv3ResultGeneration {
					a.showPCV3ArtifactInspection(inspection)
				}
			})
			content.Add(inspect)
		}
	}
	if a.recursiveReport != nil {
		content.Add(a.buildRecursiveReport(a.recursiveReport))
	}
	closeText := publication.Action
	if closeText == "" {
		closeText = outcome.Action
	}
	if hasCleanupWarning {
		closeText = tr("pcv3.warning.cleanup_close", "Close cleanup warning")
	} else if hasCleanupDurabilityWarning {
		closeText = tr("pcv3.warning.cleanup_durability_close", "Close cleanup durability warning")
	}
	if closeText == "" {
		switch presentation.Outcome() {
		case pcv3operation.OutcomeForcePartial, pcv3operation.OutcomeForceUnverified:
			closeText = tr("pcv3.result.close", "Close recovery result")
		default:
			closeText = tr("pcv3.publication.close", "Close")
		}
	}
	closeButton := widget.NewButton(closeText, func() { a.resetUI() })
	closeButton.Importance = widget.HighImportance
	content.Add(closeButton)
	return content
}

func (a *App) handlePCV3ArchiveFolderSelection(result *pcv3operation.Result, generation uint64, uri fyne.ListableURI, err error) {
	if result == nil || result != a.pcv3Result || generation != a.pcv3ResultGeneration || result.ArchiveFollowUp() == nil {
		return
	}
	if err != nil {
		dialog.NewInformation(
			tr("pcv3.archive.picker_failed.title", "Cannot select folder"),
			tr("pcv3.archive.destination_failed.body", "Choose another folder or try again."), a.Window,
		).Show()
		return
	}
	if uri == nil {
		return
	}
	if uri.Scheme() != "file" {
		dialog.NewInformation(
			tr("pcv3.archive.destination_failed.title", "Cannot open extraction folder"),
			tr("pcv3.archive.destination_failed.body", "Choose another folder or try again."), a.Window,
		).Show()
		return
	}
	root, openErr := fileops.OpenRootNoSymlink(uri.Path())
	if openErr != nil {
		dialog.NewInformation(
			tr("pcv3.archive.destination_failed.title", "Cannot open extraction folder"),
			tr("pcv3.archive.destination_failed.body", "Choose another folder or try again."), a.Window,
		).Show()
		return
	}
	a.consumePCV3Archive(result, generation, root)
}

func (a *App) consumePCV3Archive(
	result *pcv3operation.Result,
	generation uint64,
	root *os.Root,
) {
	if result == nil || result != a.pcv3Result || generation != a.pcv3ResultGeneration {
		if root != nil {
			_ = root.Close()
		}
		return
	}
	followUp := result.ArchiveFollowUp()
	if followUp == nil {
		if root != nil {
			_ = root.Close()
		}
		return
	}
	started := a.startPCV3ArchiveFollowUp(result, generation, root != nil, func(ctx context.Context) *pcv3operation.Result {
		if root == nil {
			return followUp.Close()
		}
		return followUp.Extract(ctx, root)
	})
	if !started && root != nil {
		_ = root.Close()
	}
}

func (a *App) startPCV3ArchiveFollowUp(
	result *pcv3operation.Result,
	generation uint64,
	cancellable bool,
	run func(context.Context) *pcv3operation.Result,
) bool {
	if run == nil {
		return false
	}
	reservation, ok := a.workers.reserve()
	if !ok {
		return false
	}
	var session *operationSession
	effectContext := a.workers.ctx
	if cancellable {
		session = a.newOperationSessionForGeneration(generation)
		if !session.gate.canApply() {
			session.gate.cancel(session.cancel)
			reservation.release()
			return false
		}
		effectContext = session.ctx
	}
	if !a.State.BeginPCV3ArchiveFollowUp() {
		if session != nil {
			session.gate.cancel(session.cancel)
		}
		reservation.release()
		return false
	}
	if session != nil {
		a.setOperationSession(session)
		a.State.SetCanCancel(true)
	}
	a.updateUIState()
	reservation.launch(func(context.Context) {
		next := run(effectContext)
		cleanup := a.latchPCV3CleanupResult(next)
		cancelled := false
		if session != nil {
			cancelled = session.gate.finish(session.cancel)
		}
		if a.workers.isStopping() || a.operationGeneration.Load() != generation {
			if session != nil {
				a.clearOperationSession(session)
			}
			a.refreshPCV3CleanupWarningIfAlive(cleanup)
			return
		}
		fyne.Do(func() {
			if a.workers.isStopping() || result != a.pcv3Result ||
				generation != a.pcv3ResultGeneration ||
				(session != nil && !a.isCurrentOperation(session)) {
				if session != nil {
					a.clearOperationSession(session)
				}
				if cleanup.present() && !a.workers.isStopping() {
					a.updateUIState()
				}
				return
			}
			if session != nil {
				a.clearOperationSession(session)
				a.State.SetCanCancel(false)
			}
			a.pcv3Result = next
			a.pcv3ResultFromEncryption = false
			a.State.SetPCV3ResultComment(next)
			a.State.SetWorking(false)
			switch {
			case next != nil:
				a.State.SetPCV3Result(next.Presentation())
			case cancelled:
				a.State.SetPCV3Result(pcv3TerminalPresentation(pcv3operation.DiagnosticCancellation))
			default:
				a.State.SetPCV3Result(pcv3TerminalPresentation(pcv3operation.DiagnosticCoreFailure))
			}
			a.updateUIState()
		})
	})
	return true
}

func (a *App) showPCV3ArtifactInspection(inspection *pcv3operation.ArtifactInspection) {
	if inspection == nil || a.Window == nil {
		return
	}
	surface := buildPCV3ArtifactSurface(pcv3ArtifactReady, inspection)
	dialog.NewCustom(
		tr("pcv3.recovery.inspect", "Inspect recovery artifact"),
		tr("pcv3.result.close", "Close recovery result"), surface, a.Window,
	).Show()
}

func (a *App) runCapturedOperation(
	ctx context.Context,
	executor operationExecutor,
	reporter volume.ProgressReporter,
	input operationInput,
) operationResult {
	defer secret.SecureZero(input.password)
	defer closePCV3Intent(input.pcv3Intent)

	if err := validateDeletionSafety(input); err != nil {
		return operationResult{
			err:    fmt.Errorf("prepare source deletion: %w", err),
			failed: 1,
		}
	}
	if input.zipBudget == nil {
		input.zipBudget = fileops.NewZIPResourceBudget()
	}
	deletionManifest, err := captureOperationDeletionManifestWithBudget(ctx, input, input.zipBudget)
	if err != nil {
		return operationResult{
			err:    fmt.Errorf("prepare source deletion: %w", err),
			failed: 1,
		}
	}
	input.recombineInputs = nil
	if deletionManifest != nil {
		input.recombineInputs = deletionManifest.recombineInputs
		if input.mode == "encrypt" {
			// Reading and deleting must use one snapshot, including direct
			// callers that had no earlier discovery snapshot.
			input.inputIdentities = deletionManifest.inputIdentities
		}
		defer func() {
			deletionManifest.files = nil
			deletionManifest.directories = nil
			deletionManifest.inputIdentities = nil
			deletionManifest.recombineInputs = nil
			input.recombineInputs = nil
			deletionManifest.metadata.Release()
			deletionManifest.budget.Release(deletionManifest.charged)
		}()
	}
	result := executor(ctx, input.withArchiveDirectories(), reporter)
	if result.completed && result.err == nil {
		if result.kept {
			result.unverified = 1
		} else {
			result.succeeded = 1
		}
	}
	if ctx.Err() != nil {
		result.cancelled = true
	}
	result = a.cleanupOperationSources(ctx, input, deletionManifest, result)
	if ctx.Err() != nil {
		result.cancelled = true
	}
	if result.cancelled {
		return result
	}
	if !result.completed || result.err != nil {
		result.failed = 1
	}
	return result
}

func executeVolumeOperation(
	ctx context.Context,
	input operationInput,
	reporter volume.ProgressReporter,
) operationResult {
	if input.mode == "encrypt" {
		req := &volume.EncryptRequest{
			VerifyBeforeRemoval: input.delete,
			InputFile:           input.inputFile,
			InputFiles:          input.inputFiles,
			InputIdentities:     input.inputIdentities,
			ZIPBudget:           input.zipBudget,
			OnlyFolders:         input.onlyFolders,
			OnlyFiles:           input.onlyFiles,
			OutputFile:          input.outputFile,
			Password:            input.password,
			Keyfiles:            input.keyfiles,
			KeyfileOrdered:      input.keyfileOrdered,
			Comments:            input.comments,
			Paranoid:            input.paranoid,
			ReedSolomon:         input.reedSolomon,
			Deniability:         input.deniability,
			Compress:            input.compress,
			PCV3:                true,
			Split:               input.split,
			ChunkSize:           input.chunkSize,
			ChunkUnit:           input.chunkUnit,
			Reporter:            reporter,
			RSCodecs:            input.rsCodecs,
		}
		result, err := volume.EncryptWithResult(ctx, req, pcv3operation.ExecutionOptions{LinuxDesktopCleanup: true})
		return operationResult{
			pcv3: result, resourceCause: result.ResourceCause(), err: err,
			completed: err == nil && result != nil && result.CompletionClass() == pcv3operation.CompletionClean,
			cancelled: errors.Is(err, context.Canceled),
		}
	}

	kept := false
	var legacyMetadata header.LegacyMetadata
	var outputCleanupWarning error
	req := &volume.DecryptRequest{
		InputFile:               input.inputFile,
		OutputFile:              input.outputFile,
		Password:                input.password,
		Keyfiles:                input.keyfiles,
		ForceDecrypt:            input.forceDecrypt,
		VerifyFirst:             input.verifyFirst,
		AutoUnzip:               input.autoUnzip,
		SameLevel:               input.sameLevel,
		Recombine:               input.recombine,
		RecombineExpectedInputs: input.recombineInputs,
		Deniability:             input.deniability,
		Reporter:                reporter,
		RSCodecs:                input.rsCodecs,
		Kept:                    &kept,
		LegacyMetadata:          &legacyMetadata,
		OutputCleanupWarning:    &outputCleanupWarning,
	}
	err := volume.Decrypt(ctx, req)
	return operationResult{
		err:                        err,
		completed:                  err == nil,
		kept:                       kept,
		cancelled:                  errors.Is(err, context.Canceled),
		legacyHeaderUnverified:     legacyMetadata.SecurityWarning == header.LegacyUnauthenticatedHeader,
		legacyKeyfilePasswordOnly:  legacyMetadata.SecurityWarning == header.LegacyPasswordOnlyAuthentication,
		legacyOutputCleanupWarning: err == nil && outputCleanupWarning != nil,
	}
}

func (a *App) cleanupOperationSources(
	ctx context.Context,
	input operationInput,
	manifest *operationDeletionManifest,
	result operationResult,
) operationResult {
	if result.err != nil || !result.completed || result.cancelled || !input.delete {
		return result
	}
	if input.mode != "encrypt" || !result.pcv3.SourceDeletionAllowed() {
		return result
	}
	return a.removeCapturedSources(ctx, manifest, result)
}

// removeCapturedSources executes the captured removals after source deletion is authorized.
func (a *App) removeCapturedSources(ctx context.Context, manifest *operationDeletionManifest, result operationResult) operationResult {
	if manifest == nil {
		result.deleteFailed = true
		return result
	}
	remove := func(source deletionSource, directory bool) bool {
		remover := a.operationSourceRemover
		if remover == nil {
			remover = removeOperationSource
		}
		err := remover(ctx, source, directory)
		if errors.Is(err, errSourceParentClose) {
			result.deleteFailed = true
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			result.cancelled = true
			return false
		}
		if err != nil {
			result.deleteFailed = true
		}
		return true
	}

	for _, source := range manifest.files {
		if !remove(source, false) {
			return result
		}
	}
	for _, source := range manifest.directories {
		if !remove(source, true) {
			return result
		}
	}
	return result
}

func (a *App) runRecursiveOperation(
	session *operationSession,
	executor operationExecutor,
	reporter volume.ProgressReporter,
	selection app.Snapshot,
	saved app.RecursiveSnapshot,
) (operationInput, operationResult) {
	report := newRecursiveReport(selection, saved)
	if saved.RecursiveGroup {
		return operationInput{mode: "encrypt"}, a.runRecursiveGroup(session, reporter, selection, saved, report)
	}
	aggregate := operationResult{report: report}
	var lastInput operationInput

	for i := range report.items {
		item := &report.items[i]
		input, outcome := a.captureRecursiveOperationInput(session, item, saved, i+1, len(report.items))
		if outcome == recursiveSelectionFailed {
			item.status = recursiveInputFailed
			aggregate.err = errors.Join(aggregate.err, errors.New("recursive selection failed"))
			aggregate.completed = false
			aggregate.failed++
			continue
		}
		if outcome != recursiveSelectionApplied || session.ctx.Err() != nil || a.operationGeneration.Load() != session.generation {
			secret.SecureZero(input.password)
			closePCV3Intent(input.pcv3Intent)
			aggregate.cancelled = session.ctx.Err() != nil
			return lastInput, aggregate
		}

		selectedExecutor := executor
		if input.pcv3Intent != nil {
			selectedExecutor = func(ctx context.Context, input operationInput, _ volume.ProgressReporter) operationResult {
				return a.executeRecursivePCV3(ctx, session, input.pcv3Intent)
			}
		}
		result := a.runCapturedOperation(session.ctx, selectedExecutor, reporter, input)
		lastInput = input
		item.record(result)
		if result.pcv3 != nil {
			class := result.pcv3.CompletionClass()
			// A plain per-file refusal contributes to batch failure totals. It
			// must not hide a later result with publication or cleanup warnings.
			if (class == pcv3operation.CompletionRefused || class == pcv3operation.CompletionNoOutput) &&
				len(result.pcv3.Warnings()) == 0 && !result.pcv3.PublicationAttempted() &&
				result.pcv3.ArchiveFollowUp() == nil && result.pcv3.OutputFollowUp() == nil {
				if cleanup := a.disposePCV3Result(result.pcv3); cleanup.present() {
					if cleanup.incomplete {
						result.pcv3.WithCleanupWarning()
					}
					if cleanup.durabilityUncertain {
						result.pcv3.WithCleanupDurabilityWarning()
					}
				} else {
					result.pcv3 = nil
				}
			}
		}
		currentPriority := recursivePCV3ResultPriority(aggregate.pcv3)
		nextPriority := recursivePCV3ResultPriority(result.pcv3)
		if nextPriority > currentPriority ||
			(nextPriority == currentPriority && aggregate.pcv3 != nil && aggregate.pcv3.CompletionClass() == pcv3operation.CompletionClean) {
			if aggregate.pcv3 != nil && aggregate.pcv3 != result.pcv3 {
				a.disposePCV3Result(aggregate.pcv3)
			}
			aggregate.pcv3 = result.pcv3
		} else if result.pcv3 != nil && result.pcv3 != aggregate.pcv3 {
			a.disposePCV3Result(result.pcv3)
		}
		// The member's result may already have been discarded above.
		report.observeResourceCause(result.resourceCause)
		aggregate.err = errors.Join(aggregate.err, result.err)
		aggregate.cancelled = aggregate.cancelled || result.cancelled
		aggregate.kept = aggregate.kept || result.kept
		aggregate.legacyHeaderUnverified = aggregate.legacyHeaderUnverified || result.legacyHeaderUnverified
		aggregate.legacyKeyfilePasswordOnly = aggregate.legacyKeyfilePasswordOnly || result.legacyKeyfilePasswordOnly
		aggregate.legacyOutputCleanupWarning = aggregate.legacyOutputCleanupWarning || result.legacyOutputCleanupWarning
		aggregate.deleteFailed = aggregate.deleteFailed || result.deleteFailed
		if result.completed && result.err == nil {
			if result.kept {
				aggregate.unverified++
			} else {
				aggregate.succeeded++
			}
		} else if !result.cancelled {
			aggregate.failed++
		}
		aggregate.completed = aggregate.failed == 0 && !aggregate.cancelled
		if result.cancelled {
			return lastInput, aggregate
		}
	}

	return lastInput, aggregate
}

// Keep the strongest publication evidence across the batch. Cleanup uncertainty
// from every other result remains latched on State even when its result is closed.
func recursivePCV3ResultPriority(result *pcv3operation.Result) int {
	if result == nil {
		return -1
	}
	switch result.PublicationState() {
	case pcv3publication.StatePublicationIndeterminate:
		return 4
	case pcv3publication.StatePublishedDurabilityUncertain:
		return 3
	case pcv3publication.StatePublishedDurable:
		return 2
	}
	if len(result.Warnings()) > 0 {
		return 1
	}
	return 0
}

var errRecursiveOutputExists = errors.New("recursive output already exists")

func (a *App) executeRecursivePCV3(ctx context.Context, session *operationSession, intent *app.PCV3OperationIntent) operationResult {
	// As for a single-file read, refuse an occupied destination before the
	// KDF. Publication still enforces no-replace if the target appears later.
	if !intent.AutoUnzip && ctx.Err() == nil {
		if _, err := os.Lstat(intent.Target); err == nil {
			return operationResult{err: errRecursiveOutputExists}
		}
	}
	options := pcv3operation.ExecutionOptions{ArchiveAction: pcv3operation.ArchiveSave, LinuxDesktopCleanup: true}
	if intent.AutoUnzip {
		options.VerifyRestored = intent.VerifyRestored
		options.ArchiveAction = pcv3operation.ArchiveExtract
		options.ArchiveReview = a.pcv3ArchiveReview(session)
		if intent.SameLevel {
			options.ArchiveAction = pcv3operation.ArchiveExtractSameLevel
		}
	}
	request, err := buildPCV3Request(intent)
	if err != nil {
		return operationResult{err: err}
	}
	request.Reporter = a.pcv3Reporter(session)
	executor := a.pcv3OperationExecutor
	var result *pcv3operation.Result
	if executor != nil {
		result = executor(ctx, request)
	} else {
		result = pcv3operation.RunWithOptions(ctx, request, options)
	}
	completed := result != nil && result.CompletionClass() == pcv3operation.CompletionClean
	if !completed {
		err = result
		if result == nil {
			err = errors.New("PCV3 recursive result unavailable")
		}
	}
	if result != nil {
		a.latchPCV3CleanupResult(result)
	}
	return operationResult{
		pcv3: result, resourceCause: result.ResourceCause(), err: err,
		completed: completed, cancelled: ctx.Err() != nil || errors.Is(result, context.Canceled),
	}
}

func (a *App) captureRecursiveOperationInput(
	session *operationSession,
	item *recursiveFile,
	saved app.RecursiveSnapshot,
	index, total int,
) (operationInput, recursiveSelectionOutcome) {
	var input operationInput
	applied := false
	selectionFailed := false
	if !a.operationCanApply(session) {
		return input, recursiveSelectionUnapplied
	}
	file := item.path
	isSplit := !saved.EncryptOnly && fileops.IsSplitChunkPath(file)
	var result droppedRouteResult
	if saved.RecursiveD1 && !saved.EncryptOnly {
		isSplit = false
		result = routeRecursiveD1File(file)
	} else {
		result = routeDroppedFile(session.ctx, file, isSplit, saved.EncryptOnly)
	}
	// A split selection opens the first part, which may not be the selected
	// leaf. Standalone files must still match the descriptor selected earlier.
	if !isSplit && result.err == nil && item.identity.ReadPath() != "" {
		result.err = item.identity.CheckFile(result.source)
		result.inputIdentity = item.identity
	}
	resultConsumed := false
	fyne.DoAndWait(func() {
		if !a.operationCanApply(session) {
			return
		}
		resultConsumed = true
		if !a.applyRecursiveDroppedFileRoute(file, isSplit, result) {
			selectionFailed = true
			return
		}
		a.State.ApplyRecursiveSelection(saved)
		status := recursiveProcessingStatus(index, total)
		a.State.SetPopupStatusText(status)
		if err := a.boundStatus.Set(status); err != nil {
			log.Error("set recursive operation status binding", log.Err(err))
		}
		captured, err := a.captureOperationInput(a.State.Snapshot())
		if err != nil {
			a.State.SetStatusMessage(app.StatusInvalidSplitSize, util.RED, app.StatusArgs{})
			selectionFailed = true
			return
		}
		if result.explicitD1 || result.route == pcv3operation.RouteNormalPCV {
			factor, order := app.PCV3FactorPolicyPassword, app.PCV3KeyfileOrderUnset
			if len(captured.keyfiles) > 0 {
				factor, order = app.PCV3FactorPolicyKeyfiles, app.PCV3KeyfileOrderAny
				if len(captured.password) > 0 {
					factor = app.PCV3FactorPolicyCombined
				}
				if captured.keyfileOrdered {
					order = app.PCV3KeyfileOrderSelected
				}
			}
			a.State.SetPCV3Intent(app.PCV3ActionDecrypt, factor, order)
			intent, ok := a.State.TakePCV3RecursiveOperationIntent()
			secret.SecureZero(captured.password)
			captured.password = nil
			if !ok {
				a.State.ClosePCV3Source()
				selectionFailed = true
				return
			}
			captured.pcv3Intent = &intent
			// PCV3 read results do not grant source-deletion authority. Preserve
			// the same policy as a single-file read, including archive extraction.
			captured.delete = false
		}
		input = captured
		applied = true
	})
	if !resultConsumed && result.source != nil {
		_ = result.source.Close()
	}

	if !applied || session.ctx.Err() != nil || a.operationGeneration.Load() != session.generation {
		secret.SecureZero(input.password)
		closePCV3Intent(input.pcv3Intent)
		if selectionFailed && session.ctx.Err() == nil && a.operationGeneration.Load() == session.generation {
			return operationInput{}, recursiveSelectionFailed
		}
		return operationInput{}, recursiveSelectionUnapplied
	}
	return input, recursiveSelectionApplied
}

func (a *App) finishOperationWorker(
	session *operationSession,
	lastInput operationInput,
	result operationResult,
	recursive bool,
) {
	if session.gate.finish(session.cancel) {
		result.cancelled = true
	}
	if a.workers.isStopping() || a.operationGeneration.Load() != session.generation {
		a.clearOperationSession(session)
		return
	}
	fyne.Do(func() {
		if a.workers.isStopping() || a.operationGeneration.Load() != session.generation {
			a.clearOperationSession(session)
			return
		}
		a.finalizeOperation(session, lastInput, result, recursive)
	})
}

func (a *App) applyCompletedOperation(result operationResult) {
	a.State.ResetUI()
	a.State.SetInputPrompt()
	a.State.SetStartAction(app.StartActionStart)
	if result.kept {
		a.State.SetKept(true)
		a.State.SetStatusMessage(app.StatusKeptOutputUnverified, util.YELLOW, app.StatusArgs{})
		return
	}
	if result.deleteFailed {
		a.State.SetStatusMessage(app.StatusCompletedSomeDeleteFailed, util.YELLOW, app.StatusArgs{})
		return
	}
	a.State.SetStatusMessage(app.StatusCompleted, util.GREEN, app.StatusArgs{})
}

func recursiveOperationStatus(result operationResult) app.StatusMessage {
	switch {
	case errors.Is(result.err, errGroupKeyfileLimit):
		return app.StatusMessage{Kind: app.StatusRecursiveGroupKeyfileLimit, Color: util.RED, Args: app.StatusArgs{Count: pcv3operation.MaxKeyfiles}}
	case errors.Is(result.err, errGroupKeyfile):
		return app.StatusMessage{Kind: app.StatusKeyfileReadAccessDenied, Color: util.RED}
	case result.report != nil && result.report.settings.RecursiveGroup && !result.completed:
		pending := 0
		for _, item := range result.report.items {
			if item.status == recursiveNotStarted || item.status == recursiveCancelled {
				pending++
			}
		}
		return app.StatusMessage{Kind: app.StatusRecursiveGroupStopped, Color: util.YELLOW, Args: app.StatusArgs{
			OK: result.succeeded, Failed: result.failed, Unverified: result.unverified, Count: pending, Cancelled: result.cancelled,
		}}
	case result.unverified > 0:
		return app.StatusMessage{Kind: app.StatusRecursiveUnverified, Color: util.YELLOW, Args: app.StatusArgs{
			OK: result.succeeded, Unverified: result.unverified, Failed: result.failed,
			Cancelled: result.cancelled, DeleteFailed: result.deleteFailed,
		}}
	case result.failed == 0 && result.deleteFailed:
		return app.StatusMessage{Kind: app.StatusCompletedSomeDeleteFailed, Color: util.YELLOW}
	case result.failed == 0:
		return app.StatusMessage{Kind: app.StatusRecursiveCompleted, Color: util.GREEN, Args: app.StatusArgs{Count: result.succeeded}}
	case result.succeeded == 0:
		return app.StatusMessage{Kind: app.StatusRecursiveFailedAll, Color: util.RED, Args: app.StatusArgs{Count: result.failed}}
	default:
		return app.StatusMessage{Kind: app.StatusRecursiveCompletedFailed, Color: util.YELLOW, Args: app.StatusArgs{OK: result.succeeded, Failed: result.failed}}
	}
}

func (a *App) finalizeOperation(
	session *operationSession,
	lastInput operationInput,
	result operationResult,
	recursive bool,
) {
	if a.workers.isStopping() || !a.isCurrentOperation(session) {
		return
	}
	a.clearOperationSession(session)

	clearCredentials := false
	if recursive && result.report != nil && !isMobile() {
		// The last routed member is never an implicit retry selection.
		a.State.ResetUI()
		clearCredentials = true
		a.recursiveReport = result.report
		a.recursiveReport.finish(result)
	}
	if result.pcv3 != nil {
		a.retirePCV3ResultView()
		a.releasePCV3Result()
		a.pcv3Result = result.pcv3
		a.pcv3ResultFromEncryption = lastInput.mode == "encrypt"
		a.pcv3ResultGeneration = session.generation
		a.State.SetPCV3Result(result.pcv3.Presentation())
		if a.recursiveReport == nil {
			a.State.SetPCV3ResultComment(result.pcv3)
		}
	}
	if result.kept {
		a.State.SetKept(true)
	}
	var publishedGroupMember bool
	if recursive && result.report != nil && result.report.settings.RecursiveGroup && result.pcv3 != nil {
		switch result.pcv3.PublicationState() {
		case pcv3publication.StatePublishedDurable, pcv3publication.StatePublishedDurabilityUncertain, pcv3publication.StatePublicationIndeterminate:
			publishedGroupMember = true
		}
	}
	restartRequired := pcv3operation.MemoryRequiresRestart(result.err)
	switch {
	case result.cancelled && !publishedGroupMember:
		if recursive && (result.unverified > 0 || (result.report != nil && result.report.settings.RecursiveGroup)) {
			status := recursiveOperationStatus(result)
			a.State.SetStatusMessage(status.Kind, status.Color, status.Args)
		} else if !recursive && result.completed && result.err == nil && result.kept {
			a.State.SetStatusMessage(app.StatusKeptOutputUnverified, util.YELLOW, app.StatusArgs{Cancelled: true})
		} else {
			a.State.SetStatusMessage(app.StatusCancelledByUser, util.WHITE, app.StatusArgs{})
		}
	case result.pcv3 != nil && result.pcv3.CompletionClass() != pcv3operation.CompletionClean:
		presentation := result.pcv3.Presentation()
		title := a.pcv3ResultOutcomeCopy(presentation, result.pcv3).Title
		color := util.YELLOW
		switch result.pcv3.CompletionClass() {
		case pcv3operation.CompletionDurabilityUncertain, pcv3operation.CompletionPublicationIndeterminate:
			title = pcv3PublicationCopy(presentation).Title
		case pcv3operation.CompletionRefused, pcv3operation.CompletionNoOutput:
			color = util.RED
		}
		if recursive {
			title = recursiveWarningTitle(title, presentation, recursiveOperationStatus(result), a.State.UISnapshot())
		}
		a.State.SetStatus(title, color)
	case recursive:
		if !clearCredentials && result.completed && result.err == nil {
			a.applyCompletedOperation(result)
			clearCredentials = true
		}
		status := recursiveOperationStatus(result)
		a.State.SetStatusMessage(status.Kind, status.Color, status.Args)
	case restartRequired:
		a.State.SetStatus(workspaceRestartText(), util.RED)
	case result.err != nil:
		a.State.SetStatus(result.err.Error(), util.RED)
	case result.completed:
		a.applyCompletedOperation(result)
		clearCredentials = true
	}

	a.State.SetCanCancel(false)
	a.State.SetWorking(false)
	a.State.SetShowProgress(false)
	if a.progressModal != nil {
		a.progressModal.Hide()
	}
	// Cancellation and batch totals take precedence over displaying the raw error.
	legacyRestart := (result.cancelled || recursive) && restartRequired &&
		!a.workspaceRestartRequired(result.pcv3.ResourceCause())
	a.State.SetLegacySecurityWarnings(result.legacyHeaderUnverified, result.legacyKeyfilePasswordOnly, legacyRestart)
	var pathErr *os.PathError
	closeFailed := restartRequired && errors.As(result.err, &pathErr) && pathErr.Op == "close"
	a.State.SetLegacyCleanupWarnings(result.legacyOutputCleanupWarning, closeFailed)
	a.State.SetAuthenticationBypassWarning(result.kept && result.unverified == 0 && (!result.completed || result.err != nil))
	if clearCredentials {
		a.clearCredentialEntries()
	}
	a.updateAdvancedSection()
	a.updateUIState()
}

func (a *App) cancelOperation(session *operationSession) {
	if session == nil || !a.isCurrentOperation(session) {
		return
	}
	if !session.gate.cancel(session.cancel) {
		return
	}
	a.State.SetCanCancel(false)
	a.State.SetStatusMessage(app.StatusCancelledByUser, util.WHITE, app.StatusArgs{})
	if err := a.boundStatus.Set(cancelledOperationStatus()); err != nil {
		log.Error("set cancelled operation status binding", log.Err(err))
	}
	if a.cancelButton != nil {
		a.cancelButton.Disable()
	}
	// Working remains true until the tracked worker exits and the single
	// finalizer has hidden the modal and applied the result.
}

// clearCredentialEntries resets the password, confirm-password, and comments
// widgets to match a cleared State. It is UI-only.
func (a *App) clearCredentialEntries() {
	if a.passwordEntry != nil {
		a.passwordEntry.SetText("")
	}
	if a.cPasswordEntry != nil {
		a.cPasswordEntry.SetText("")
	}
	if a.commentsEntry != nil {
		a.commentsEntry.SetText("")
	}
	a.updatePasswordStrength()
	a.updateValidation()
}

func splitUnitFromIndex(index int32) fileops.SplitUnit {
	switch index {
	case 0:
		return fileops.SplitUnitKiB
	case 1:
		return fileops.SplitUnitMiB
	case 2:
		return fileops.SplitUnitGiB
	case 3:
		return fileops.SplitUnitTiB
	case 4:
		return fileops.SplitUnitTotal
	default:
		return fileops.SplitUnitKiB
	}
}

// CreateReporter creates the complete volume-to-UI adapter for one operation
// session. All callbacks cross the session gate before changing state or UI.
func (a *App) CreateReporter(session *operationSession) *app.UIReporter {
	return app.NewUIReporter(
		func(text string) {
			session.gate.accept(func() {
				a.State.SetPopupStatusText(text)
				if err := a.boundStatus.Set(text); err != nil {
					log.Error("set operation status binding", log.Err(err))
				}
			})
		},
		func(fraction float32, info string) {
			session.gate.accept(func() {
				a.State.SetProgress(fraction, info)
				if err := a.boundProgress.Set(float64(fraction)); err != nil {
					log.Error("set operation progress binding", log.Err(err))
				}
			})
		},
		func(can bool) {
			if !session.gate.accept(func() {
				a.State.SetCanCancel(can)
			}) {
				return
			}
			fyne.Do(func() {
				if !session.gate.canApply() || a.cancelButton == nil {
					return
				}
				if can {
					a.cancelButton.Enable()
				} else {
					a.cancelButton.Disable()
				}
			})
		},
		func() bool {
			return session.ctx.Err() != nil
		},
	)
}
