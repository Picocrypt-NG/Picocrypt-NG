package pcv3

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"Picocrypt-NG/internal/secret"
	"Picocrypt-NG/internal/util"
	"archive/zip"
	"context"
	"errors"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	nativeArchiveSAFWorkspaceBytes  = uint64(8 << 20)
	nativeArchiveSAFReadbackTimeout = 30 * time.Second
)

var errNativeArchiveSAFManifest = errors.New("pcv3: invalid SAF archive manifest")

// A provider may hold a regular-file syscall past cancellation. Allow at most
// one detached readback worker in the process, including any pending close.
var nativeArchiveSAFReadbackSlot = make(chan struct{}, 1)

// NativeArchiveSAFBeginKind closes the one-shot handoff race without a
// consumed-but-unowned nil result.
type NativeArchiveSAFBeginKind uint8

const (
	NativeArchiveSAFBeginExpired NativeArchiveSAFBeginKind = iota + 1
	NativeArchiveSAFBeginSession
	NativeArchiveSAFBeginTerminal
)

// NativeArchiveSAFStepKind is a closed transition acknowledgement. Rejected
// never grants provider-effect authority.
type NativeArchiveSAFStepKind uint8

const (
	NativeArchiveSAFStepRejected NativeArchiveSAFStepKind = iota + 1
	NativeArchiveSAFStepReady
	NativeArchiveSAFStepAttempted
	NativeArchiveSAFStepPoisoned
)

type NativeArchiveSAFStep struct {
	kind      NativeArchiveSAFStepKind
	nextIndex int
}

func (step *NativeArchiveSAFStep) Kind() NativeArchiveSAFStepKind {
	if step == nil {
		return 0
	}
	return step.kind
}

func (step *NativeArchiveSAFStep) NextIndex() int {
	if step == nil {
		return -1
	}
	return step.nextIndex
}

type NativeArchiveSAFResult struct {
	archiveSummary             fileops.ArchiveSummary
	cancelled                  bool
	resourceLimited            bool
	state                      fileops.UnpackState
	attemptedEver              bool
	cleanupIncomplete          bool
	cleanupDurabilityUncertain bool
}

func (result *NativeArchiveSAFResult) ArchiveSummary() fileops.ArchiveSummary {
	if result == nil {
		return fileops.ArchiveSummary{}
	}
	return result.archiveSummary
}

func (result *NativeArchiveSAFResult) Cancelled() bool { return result != nil && result.cancelled }
func (result *NativeArchiveSAFResult) ResourceLimited() bool {
	return result != nil && result.resourceLimited
}

func (result *NativeArchiveSAFResult) State() fileops.UnpackState {
	if result == nil {
		return 0
	}
	return result.state
}

func (result *NativeArchiveSAFResult) AttemptedEver() bool {
	return result != nil && result.attemptedEver
}

func (result *NativeArchiveSAFResult) CleanupIncomplete() bool {
	return result != nil && result.cleanupIncomplete
}

func (result *NativeArchiveSAFResult) CleanupDurabilityUncertain() bool {
	return result != nil && result.cleanupDurabilityUncertain
}

type NativeArchiveSAFEntry struct {
	name        string
	parentIndex int
	directory   bool
	size        int64
}

func (entry *NativeArchiveSAFEntry) Name() string {
	if entry == nil {
		return ""
	}
	return entry.name
}

func (entry *NativeArchiveSAFEntry) ParentIndex() int {
	if entry == nil {
		return -1
	}
	return entry.parentIndex
}

func (entry *NativeArchiveSAFEntry) IsDirectory() bool {
	return entry != nil && entry.directory
}

func (entry *NativeArchiveSAFEntry) Size() int64 {
	if entry == nil {
		return 0
	}
	return entry.size
}

type nativeArchiveSAFManifestEntry struct {
	NativeArchiveSAFEntry
	explicit      bool
	metadataIssue bool
	writeClosed   bool
	file          *zip.File
	zipIndex      int
}

type NativeArchiveSAFReceiptArm struct {
	state  *nativeArchiveSAFSessionState
	marker *nativeArchiveSAFArmMarker
}

// A non-zero-size marker gives every receipt arm a distinct pointer identity.
type nativeArchiveSAFArmMarker struct{ _ byte }

type NativeArchiveSAFBegin struct {
	kind    NativeArchiveSAFBeginKind
	session *NativeArchiveSAFSession
	arm     *NativeArchiveSAFReceiptArm
	result  *NativeArchiveSAFResult
}

func (begin *NativeArchiveSAFBegin) Kind() NativeArchiveSAFBeginKind {
	if begin == nil {
		return 0
	}
	return begin.kind
}

func (begin *NativeArchiveSAFBegin) Session() *NativeArchiveSAFSession {
	if begin == nil || begin.kind != NativeArchiveSAFBeginSession {
		return nil
	}
	return begin.session
}

func (begin *NativeArchiveSAFBegin) ReceiptArm() *NativeArchiveSAFReceiptArm {
	if begin == nil || begin.kind != NativeArchiveSAFBeginSession {
		return nil
	}
	return begin.arm
}

func (begin *NativeArchiveSAFBegin) Result() *NativeArchiveSAFResult {
	if begin == nil || begin.kind != NativeArchiveSAFBeginTerminal {
		return nil
	}
	return begin.result
}

type nativeArchiveSAFStatus uint8

const (
	nativeArchiveSAFReceiptUnarmed nativeArchiveSAFStatus = iota + 1
	nativeArchiveSAFReady
	nativeArchiveSAFAttempted
	nativeArchiveSAFWriting
	nativeArchiveSAFPoisoned
	nativeArchiveSAFFinishing
	nativeArchiveSAFTerminal
)

type nativeArchiveSAFSessionState struct {
	mu                sync.Mutex
	cond              *sync.Cond
	status            nativeArchiveSAFStatus
	stage             *pcv3publication.Stage
	cleanupStage      func(*pcv3publication.Stage) error
	manifest          []nativeArchiveSAFManifestEntry
	verified          *fileops.VerifiedArchive
	archiveSummary    fileops.ArchiveSummary
	readbackIndex     int
	readbackCancelled bool
	writesClosed      bool
	zipReader         *fileops.ZIPReader
	manifestCharge    uint64
	copyBuffer        []byte
	current           int

	armMarker                *nativeArchiveSAFArmMarker
	attemptedEver            bool
	activeWriter             *nativeArchiveSAFOwnedWriter
	activeReadback           context.CancelFunc
	pendingEffectSettlements int
	finishingPoisoned        bool
	terminalResult           *NativeArchiveSAFResult
}

type nativeArchiveSAFOwnedWriter struct {
	destination   io.WriteCloser
	closeOnce     sync.Once
	closeErr      error
	metadataIssue bool
}

func (writer *nativeArchiveSAFOwnedWriter) Write(data []byte) (written int, err error) {
	if writer == nil || writer.destination == nil {
		return 0, errors.New("pcv3: SAF destination unavailable")
	}
	defer func() {
		if recover() != nil {
			written = 0
			err = errors.New("pcv3: SAF destination write panic")
		}
	}()
	return writer.destination.Write(data)
}

func (writer *nativeArchiveSAFOwnedWriter) Close() (err error) {
	return writer.closeWithModTime(nil)
}

func (writer *nativeArchiveSAFOwnedWriter) closeWithModTime(modified *time.Time) error {
	if writer == nil {
		return nil
	}
	writer.closeOnce.Do(func() {
		defer func() {
			if recover() != nil {
				writer.closeErr = errors.New("pcv3: SAF destination close panic")
			}
		}()
		if writer.destination == nil {
			writer.closeErr = errors.New("pcv3: SAF destination unavailable")
			return
		}
		// Cancel closes through this same once. Never expose a reused descriptor
		// to a timestamp update or let optional metadata prevent provider Close.
		if modified != nil {
			writer.metadataIssue = true
			if setter, ok := writer.destination.(interface{ SetArchiveModTime(time.Time) error }); ok {
				func() {
					defer func() { _ = recover() }()
					writer.metadataIssue = setter.SetArchiveModTime(*modified) != nil
				}()
			}
		}
		writer.closeErr = writer.destination.Close()
	})
	return writer.closeErr
}

// NativeArchiveSAFSession copies share this exact state and cannot recover
// authority from scalar entry metadata.
type NativeArchiveSAFSession struct {
	state *nativeArchiveSAFSessionState
}

// BeginSAF consumes the same authenticated handoff used by local extraction.
// Preparation syncs and parses the sole existing Stage; it never creates a
// second plaintext file. Explicitly prepared raw ZIPs support desktop Publish
// and Extract only; SAF refuses them and cleans their private stage.
func (handoff *NativeArchiveHandoff) BeginSAF() *NativeArchiveSAFBegin {
	return handoff.BeginSAFWithContext(context.Background())
}

// BeginSAFWithContext cancels preparation before any provider authority exists.
func (handoff *NativeArchiveHandoff) BeginSAFWithContext(ctx context.Context) *NativeArchiveSAFBegin {
	completion, stage, ok := handoff.consume()
	if !ok {
		return &NativeArchiveSAFBegin{kind: NativeArchiveSAFBeginExpired}
	}
	return beginNativeArchiveSAF(ctx, stage, completion.manifest,
		validateAuthenticatedArchive(completion, stage.File()))
}

// BeginManifestArchiveSAF takes custody from an authenticated D1 handoff. The
// registry must have been checked on this exact held stage. Legacy D1 ZIP
// exports and Force results cannot obtain SAF authority through this bridge.
func (plan RecoveryOutputPlan) BeginManifestArchiveSAF(ctx context.Context, stage *pcv3publication.Stage, verified *fileops.VerifiedArchive) *NativeArchiveSAFBegin {
	var invalid error
	if verified == nil || plan.d1ManifestSAF == nil || !plan.d1ManifestSAF.CompareAndSwap(true, false) {
		invalid = errArchiveHandoffDenied
	}
	return beginNativeArchiveSAF(ctx, stage, verified, invalid)
}

func beginNativeArchiveSAF(ctx context.Context, stage *pcv3publication.Stage, verified *fileops.VerifiedArchive, preparationError error) (begin *NativeArchiveSAFBegin) {
	if ctx == nil {
		ctx = context.Background()
	}
	terminal := func() *NativeArchiveSAFBegin {
		result := nativeArchiveSAFTerminalBegin(stage, verified)
		result.result.cancelled = ctx.Err() != nil
		result.result.resourceLimited = errors.Is(preparationError, fileops.ErrZIPMetadataLimit)
		return result
	}
	defer func() {
		if recover() != nil {
			begin = terminal()
		}
	}()
	if ctx.Err() != nil || preparationError != nil || stage == nil {
		return terminal()
	}
	file := stage.File()
	info, err := file.Stat()
	if err != nil || info == nil || !info.Mode().IsRegular() || info.Size() < 0 ||
		file.Sync() != nil {
		return terminal()
	}
	preparing := true
	options := fileops.ZIPReadOptions{Cancel: func() bool { return preparing && ctx.Err() != nil }, Budget: fileops.NewZIPResourceBudget()}
	if verified != nil {
		options.Budget, preparationError = verified.StageBudget(file)
		if preparationError != nil {
			return terminal()
		}
	}
	if err := pcv3resource.AdmitZIPWorkingMemory(ctx, options.Budget); err != nil {
		preparationError = err
		return terminal()
	}
	reader, err := fileops.OpenZIPReader(file, info.Size(), options)
	if err != nil {
		preparationError = err
		return terminal()
	}
	readerTransferred := false
	defer func() {
		if !readerTransferred {
			_ = reader.Close()
		}
	}()
	options.Budget = reader.Budget()
	manifest, manifestCharge, err := buildNativeArchiveSAFManifest(reader.File, options)
	if err != nil {
		preparationError = err
		return terminal()
	}
	defer func() {
		if !readerTransferred {
			reader.Budget().Release(manifestCharge)
		}
	}()
	if verified != nil {
		err = verified.CheckStageZIP(ctx, file, reader, options)
	} else {
		err = fileops.ValidateZIPPayloadRanges(reader.File, options)
	}
	if err != nil {
		preparationError = err
		return terminal()
	}
	if ctx.Err() != nil {
		return terminal()
	}
	marker := &nativeArchiveSAFArmMarker{}
	state := &nativeArchiveSAFSessionState{
		status:         nativeArchiveSAFReceiptUnarmed,
		stage:          stage,
		cleanupStage:   cleanupNativeArchiveSAFStage,
		manifest:       manifest,
		verified:       verified,
		zipReader:      reader,
		manifestCharge: manifestCharge,
		// The admitted fixed workspace includes this single plaintext scratch.
		copyBuffer: make([]byte, 64*util.KiB),
		armMarker:  marker,
	}
	if verified != nil {
		state.archiveSummary = verified.Summary()
	}
	state.cond = sync.NewCond(&state.mu)
	// ZIP entries retain the reader's cancellation callback. Only this goroutine
	// reads during preparation; retire that lifetime before exposing the session.
	// Its own Cancel/Abort controls streaming after the caller retires ctx.
	preparing = false
	readerTransferred = true
	session := &NativeArchiveSAFSession{state: state}
	return &NativeArchiveSAFBegin{
		kind:    NativeArchiveSAFBeginSession,
		session: session,
		arm:     &NativeArchiveSAFReceiptArm{state: state, marker: marker},
	}
}

func nativeArchiveSAFTerminalBegin(
	stage *pcv3publication.Stage,
	verified *fileops.VerifiedArchive,
) *NativeArchiveSAFBegin {
	cleanupIncomplete, cleanupDurabilityUncertain := nativeCleanupFacts(errors.Join(verified.Close(), cleanupNativeArchiveSAFStage(stage)))
	state := fileops.UnpackStateNotPublished
	if cleanupIncomplete || cleanupDurabilityUncertain {
		state = fileops.UnpackStatePublicationIndeterminate
	}
	return &NativeArchiveSAFBegin{
		kind: NativeArchiveSAFBeginTerminal,
		result: &NativeArchiveSAFResult{
			state:                      state,
			cleanupIncomplete:          cleanupIncomplete,
			cleanupDurabilityUncertain: cleanupDurabilityUncertain,
		},
	}
}

func cleanupNativeArchiveSAFStage(stage *pcv3publication.Stage) (err error) {
	if stage == nil {
		return pcv3publication.ErrCleanupIncomplete
	}
	defer func() {
		if recover() != nil {
			err = pcv3publication.ErrCleanupIncomplete
		}
	}()
	return stage.Cleanup()
}

func buildNativeArchiveSAFManifest(
	files []*zip.File,
	options fileops.ZIPReadOptions,
) (manifest []nativeArchiveSAFManifestEntry, charged uint64, err error) {
	if len(files) == 0 {
		return nil, 0, errNativeArchiveSAFManifest
	}
	budget := options.Budget
	if budget == nil {
		budget = fileops.NewZIPResourceBudget()
	}
	limit := budget.LimitBytes()
	if limit < nativeArchiveSAFWorkspaceBytes || uint64(len(files)) > (limit-nativeArchiveSAFWorkspaceBytes)/512 {
		return nil, 0, fileops.ErrZIPMetadataLimit
	}
	if err := budget.Reserve(nativeArchiveSAFWorkspaceBytes + uint64(len(files))*512); err != nil {
		return nil, 0, err
	}
	charged = nativeArchiveSAFWorkspaceBytes + uint64(len(files))*512
	transferred := false
	defer func() {
		if !transferred {
			budget.Release(charged)
			manifest = nil
			charged = 0
		}
	}()
	reserve := func(bytes uint64) error {
		if err := budget.Reserve(bytes); err != nil {
			return err
		}
		charged += bytes
		return nil
	}
	manifest = make([]nativeArchiveSAFManifestEntry, 0, len(files))
	type childKey struct {
		parent int
		name   string
	}
	byChild := make(map[childKey]int, len(files))
	var totalSize int64
	for zipIndex, file := range files {
		if options.Cancel != nil && options.Cancel() {
			return nil, charged, errNativeArchiveSAFManifest
		}
		if file == nil {
			return nil, charged, errNativeArchiveSAFManifest
		}
		modeType := file.Mode() & os.ModeType
		if modeType != 0 && modeType != os.ModeDir {
			return nil, charged, errNativeArchiveSAFManifest
		}
		directory := modeType == os.ModeDir
		canonical, err := fileops.ParseZIPEntryPath(file.Name, directory, fileops.ZIPPathPortableExact)
		if err != nil {
			return nil, charged, errNativeArchiveSAFManifest
		}
		size, ok := util.SafeUint64ToInt64(file.UncompressedSize64)
		if !ok || directory && size != 0 {
			return nil, charged, errNativeArchiveSAFManifest
		}
		if _, ok := fileops.ZIPDecompressionLimit(file.CompressedSize64); !ok {
			return nil, charged, errNativeArchiveSAFManifest
		}
		if !directory {
			if totalSize > math.MaxInt64-size {
				return nil, charged, errNativeArchiveSAFManifest
			}
			totalSize += size
		}
		parentIndex := -1
		for start := 0; start < len(canonical); {
			if options.Cancel != nil && options.Cancel() {
				return nil, charged, errNativeArchiveSAFManifest
			}
			end := len(canonical)
			if slash := strings.IndexByte(canonical[start:], '/'); slash >= 0 {
				end = start + slash
			}
			component := canonical[start:end]
			leaf := end == len(canonical)
			entryDirectory := !leaf || directory
			key := childKey{parent: parentIndex, name: component}
			if existingIndex, exists := byChild[key]; exists {
				existing := &manifest[existingIndex]
				if existing.directory != entryDirectory {
					return nil, charged, errNativeArchiveSAFManifest
				}
				if leaf {
					if !entryDirectory || existing.explicit {
						return nil, charged, errNativeArchiveSAFManifest
					}
					existing.explicit = true
					existing.zipIndex = zipIndex
				}
				parentIndex = existingIndex
				start = end + 1
				continue
			}
			// The parsed portable path is at most 4096 bytes. Account full-path
			// backing and construction indexes even though only components survive.
			cost := uint64(end) * 4
			if len(manifest) >= len(files) {
				cost += 512
			}
			if err := reserve(cost); err != nil {
				return nil, charged, err
			}
			entry := nativeArchiveSAFManifestEntry{
				NativeArchiveSAFEntry: NativeArchiveSAFEntry{name: component, parentIndex: parentIndex, directory: entryDirectory},
				explicit:              leaf && entryDirectory,
			}
			if leaf && !entryDirectory {
				entry.size = size
				entry.file = file
			}
			if leaf {
				entry.zipIndex = zipIndex
			}
			manifest = append(manifest, entry)
			parentIndex = len(manifest) - 1
			byChild[key] = parentIndex
			start = end + 1
		}
	}
	transferred = true
	return manifest, charged, nil
}

// HostMemoryBudgetBytes is the fixed allowance remaining while Go retains the
// reader and manifest. The host cannot raise the combined Android envelope.
func (session *NativeArchiveSAFSession) HostMemoryBudgetBytes() int64 {
	if session == nil || session.state == nil {
		return 0
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.status == nativeArchiveSAFTerminal || state.status == nativeArchiveSAFFinishing || state.zipReader == nil {
		return 0
	}
	budget := state.zipReader.Budget()
	limit := min(budget.LimitBytes(), uint64(192<<20))
	used := budget.CurrentBytes()
	if used >= limit {
		return 0
	}
	return int64(limit - used)
}

func (session *NativeArchiveSAFSession) EntryCount() int {
	if session == nil || session.state == nil {
		return 0
	}
	session.state.mu.Lock()
	defer session.state.mu.Unlock()
	if session.state.status == nativeArchiveSAFTerminal {
		return 0
	}
	return len(session.state.manifest)
}

func (session *NativeArchiveSAFSession) Entry(index int) *NativeArchiveSAFEntry {
	if session == nil || session.state == nil {
		return nil
	}
	session.state.mu.Lock()
	defer session.state.mu.Unlock()
	if session.state.status == nativeArchiveSAFTerminal || index < 0 ||
		index >= len(session.state.manifest) {
		return nil
	}
	entry := session.state.manifest[index].NativeArchiveSAFEntry
	return &entry
}

func (session *NativeArchiveSAFSession) ConfirmReceiptPersisted(
	arm *NativeArchiveSAFReceiptArm,
) *NativeArchiveSAFStep {
	if session == nil || session.state == nil || arm == nil {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: -1}
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.status != nativeArchiveSAFReceiptUnarmed || arm.state != state ||
		arm.marker == nil || arm.marker != state.armMarker {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: state.current}
	}
	state.armMarker = nil
	state.status = nativeArchiveSAFReady
	return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepReady, nextIndex: state.current}
}

func (session *NativeArchiveSAFSession) Attempt(index int) *NativeArchiveSAFStep {
	if session == nil || session.state == nil {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: -1}
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.status == nativeArchiveSAFReceiptUnarmed ||
		state.status == nativeArchiveSAFTerminal || state.status == nativeArchiveSAFFinishing {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: state.current}
	}
	if state.status != nativeArchiveSAFReady || index != state.current ||
		index < 0 || index >= len(state.manifest) {
		state.status = nativeArchiveSAFPoisoned
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepPoisoned, nextIndex: state.current}
	}
	state.status = nativeArchiveSAFAttempted
	state.attemptedEver = true
	return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepAttempted, nextIndex: state.current}
}

func (session *NativeArchiveSAFSession) AckDirectory(index int) *NativeArchiveSAFStep {
	if session == nil || session.state == nil {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: -1}
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.status == nativeArchiveSAFTerminal {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: state.current}
	}
	if state.status == nativeArchiveSAFFinishing {
		// A directory acknowledgement proves that a provider create call may
		// already have succeeded. Preserve that evidence while terminal cleanup
		// is outside the lock.
		state.attemptedEver = true
		state.finishingPoisoned = true
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepPoisoned, nextIndex: state.current}
	}
	if state.status != nativeArchiveSAFAttempted || index != state.current ||
		index < 0 || index >= len(state.manifest) || !state.manifest[index].directory {
		// An acknowledgement can only follow a provider create call. Treat even
		// an out-of-order acknowledgement as evidence that an effect was possible.
		state.attemptedEver = true
		state.status = nativeArchiveSAFPoisoned
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepPoisoned, nextIndex: state.current}
	}
	if entry := state.manifest[index]; state.verified != nil && entry.explicit &&
		state.verified.StageMemberHasTime(entry.zipIndex) {
		// SAF has no provider operation to set a directory's modification time.
		state.archiveSummary.MetadataDifferences++
	}
	state.current++
	state.status = nativeArchiveSAFReady
	return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepReady, nextIndex: state.current}
}

// Write consumes destination on every path. The exact streaming writer or a
// rejected closer settlement is registered under the state lock before any
// archive or provider I/O begins, then all I/O runs without that lock held.
func (session *NativeArchiveSAFSession) Write(
	index int,
	destination io.WriteCloser,
) *NativeArchiveSAFStep {
	owned := &nativeArchiveSAFOwnedWriter{destination: destination}
	if session == nil || session.state == nil {
		_ = owned.Close()
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: -1}
	}
	state := session.state
	state.mu.Lock()
	settleRejectedWriter := func(next int) *NativeArchiveSAFStep {
		state.pendingEffectSettlements++
		state.mu.Unlock()
		_ = owned.Close()
		state.mu.Lock()
		state.pendingEffectSettlements--
		state.cond.Broadcast()
		state.mu.Unlock()
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepPoisoned, nextIndex: next}
	}
	if state.status == nativeArchiveSAFFinishing && destination != nil {
		// Receipt of an owned provider closer is evidence of a possible create
		// or open effect. Register its settlement before closing outside the
		// mutex so the in-progress terminal operation cannot freeze stale truth.
		state.attemptedEver = true
		state.finishingPoisoned = true
		return settleRejectedWriter(state.current)
	}
	if destination == nil {
		next := state.current
		kind := NativeArchiveSAFStepRejected
		if state.status == nativeArchiveSAFAttempted {
			// Descriptor adoption failure after Attempt is an ambiguous provider
			// boundary and must never leave the entry retryable.
			state.status = nativeArchiveSAFPoisoned
			kind = NativeArchiveSAFStepPoisoned
		}
		state.mu.Unlock()
		_ = owned.Close()
		return &NativeArchiveSAFStep{kind: kind, nextIndex: next}
	}
	if state.status != nativeArchiveSAFAttempted || index != state.current ||
		index < 0 || index >= len(state.manifest) || state.manifest[index].directory ||
		state.activeWriter != nil {
		if state.status != nativeArchiveSAFTerminal && state.status != nativeArchiveSAFFinishing {
			// Receipt of a provider-owned closer means a create/open effect may
			// already have happened even if the caller violated Attempt ordering.
			state.attemptedEver = true
			state.status = nativeArchiveSAFPoisoned
		}
		next := state.current
		return settleRejectedWriter(next)
	}
	entry := state.manifest[index]
	buffer := state.copyBuffer
	state.activeWriter = owned
	state.status = nativeArchiveSAFWriting
	state.mu.Unlock()

	writeErr := streamNativeArchiveSAFEntry(entry, owned, buffer, state.verified)
	var modified *time.Time
	if writeErr == nil {
		state.mu.Lock()
		if state.status == nativeArchiveSAFWriting {
			if state.verified != nil {
				if state.verified.StageMemberHasTime(entry.zipIndex) {
					exact := state.verified.StageMemberTime(entry.zipIndex)
					modified = &exact
				}
			} else {
				modified = fileops.ZIPModTime(&entry.file.FileHeader)
			}
		}
		state.mu.Unlock()
	}
	closeErr := owned.closeWithModTime(modified)

	state.mu.Lock()
	if state.activeWriter == owned {
		state.activeWriter = nil
	}
	if writeErr == nil && closeErr == nil && state.status == nativeArchiveSAFWriting {
		if state.verified != nil {
			state.manifest[index].metadataIssue = owned.metadataIssue
		}
		state.current++
		state.status = nativeArchiveSAFReady
	} else {
		state.status = nativeArchiveSAFPoisoned
	}
	kind := NativeArchiveSAFStepPoisoned
	if state.status == nativeArchiveSAFReady {
		kind = NativeArchiveSAFStepReady
	}
	next := state.current
	state.cond.Broadcast()
	state.mu.Unlock()
	return &NativeArchiveSAFStep{kind: kind, nextIndex: next}
}

func streamNativeArchiveSAFEntry(
	entry nativeArchiveSAFManifestEntry,
	destination *nativeArchiveSAFOwnedWriter,
	buffer []byte,
	verified *fileops.VerifiedArchive,
) (retErr error) {
	// Only the active writer borrows scratch. Wipe after its last read/write,
	// before provider Close and before another entry may acquire the buffer.
	defer secret.SecureZero(buffer)
	defer func() {
		if recover() != nil {
			retErr = errors.New("pcv3: SAF archive stream panic")
		}
	}()
	if entry.file == nil || entry.directory || entry.size < 0 || destination == nil {
		return errors.New("pcv3: SAF archive entry unavailable")
	}
	if verified != nil {
		return verified.StreamStageMember(entry.zipIndex, entry.file, destination, buffer)
	}
	limit, ok := fileops.ZIPDecompressionLimit(entry.file.CompressedSize64)
	if !ok {
		return errors.New("pcv3: SAF compressed size unavailable")
	}
	source, err := entry.file.Open()
	if err != nil {
		return errors.New("pcv3: SAF archive entry open failed")
	}
	defer func() {
		if closeErr := source.Close(); closeErr != nil {
			retErr = errors.Join(retErr, errors.New("pcv3: SAF archive entry close failed"))
		}
	}()

	var written int64
	for {
		count, readErr := source.Read(buffer)
		if count < 0 || count > len(buffer) {
			return errors.New("pcv3: SAF archive reader contract violated")
		}
		if count > 0 {
			count64 := int64(count)
			if count64 > entry.size-written || count64 > limit-written {
				return errors.New("pcv3: SAF archive expansion limit exceeded")
			}
			if err := writeNativeArchiveSAFFull(destination, buffer[:count]); err != nil {
				return err
			}
			written += count64
		}
		switch {
		case readErr == io.EOF:
			if written != entry.size {
				return io.ErrUnexpectedEOF
			}
			return nil
		case readErr != nil:
			return errors.New("pcv3: SAF archive entry verification failed")
		case count == 0:
			return io.ErrNoProgress
		}
	}
}

func writeNativeArchiveSAFFull(writer io.Writer, data []byte) error {
	for len(data) > 0 {
		written, err := writer.Write(data)
		if written < 0 || written > len(data) {
			return errors.New("pcv3: SAF writer contract violated")
		}
		data = data[written:]
		if err != nil {
			return errors.New("pcv3: SAF provider write failed")
		}
		if written == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func (session *NativeArchiveSAFSession) RequiresReadback() bool {
	if session == nil || session.state == nil {
		return false
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.verified != nil && state.status < nativeArchiveSAFFinishing
}

// ConfirmWriteClosed records the host's close of the original descriptor for
// the last completed native write, even if cancellation has since arrived.
func (session *NativeArchiveSAFSession) ConfirmWriteClosed(index int) bool {
	if session == nil || session.state == nil {
		return false
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.verified == nil || state.writesClosed || state.activeWriter != nil ||
		(state.status != nativeArchiveSAFReady && state.status != nativeArchiveSAFPoisoned) ||
		index < 0 || index >= len(state.manifest) || index != state.current-1 {
		return false
	}
	return state.recordWriteClosed(index)
}

func (state *nativeArchiveSAFSessionState) recordWriteClosed(index int) bool {
	entry := &state.manifest[index]
	if entry.directory || entry.writeClosed {
		return false
	}
	entry.writeClosed = true
	state.archiveSummary.PublishedFiles++
	if entry.metadataIssue {
		state.archiveSummary.MetadataDifferences++
	}
	return true
}

// ConfirmWritesClosed records the host's close of all remaining original
// provider descriptors. Closing their Go duplicates alone cannot prove this.
func (session *NativeArchiveSAFSession) ConfirmWritesClosed() bool {
	if session == nil || session.state == nil {
		return false
	}
	state := session.state
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.allManifestWritesComplete() || state.writesClosed {
		return false
	}
	state.writesClosed = true
	for index := range state.manifest {
		state.recordWriteClosed(index)
	}
	if state.readbackCancelled {
		state.archiveSummary.Readback = fileops.ReadbackCancelled
	}
	return true
}

// CheckDestination consumes a reopened file or the provider's final identity
// observation in archive order, after all writes have settled.
func (session *NativeArchiveSAFSession) CheckDestination(index int, source *os.File, observed fileops.ArchiveReadback) bool {
	return session.checkDestination(index, source, observed, nativeArchiveSAFReadbackTimeout, nil)
}

func (session *NativeArchiveSAFSession) checkDestination(index int, source *os.File, observed fileops.ArchiveReadback, timeout time.Duration, verify func(context.Context, *os.File, []byte) fileops.ArchiveMemberReadback) bool {
	transferred := false
	if source != nil {
		defer func() {
			if !transferred {
				_ = source.Close()
			}
		}()
	}
	if session == nil || session.state == nil {
		return false
	}
	state := session.state
	state.mu.Lock()
	if state.verified == nil || !state.writesClosed || state.status != nativeArchiveSAFReady ||
		state.current != len(state.manifest) || state.activeReadback != nil ||
		index < 0 || index >= len(state.manifest) || index != state.readbackIndex {
		state.mu.Unlock()
		return false
	}
	if state.readbackCancelled {
		knownMismatch := source == nil && observed == fileops.ReadbackMismatch
		if knownMismatch {
			state.recordReadback(observed)
		}
		state.mu.Unlock()
		return knownMismatch
	}
	entry := state.manifest[index]
	if source == nil {
		if observed != fileops.ReadbackUnavailable && observed != fileops.ReadbackMismatch &&
			(observed != fileops.ReadbackMatch || !entry.directory) {
			state.mu.Unlock()
			return false
		}
		state.recordReadback(observed)
		state.mu.Unlock()
		return true
	}
	if observed != fileops.ReadbackNotRequested || entry.directory {
		state.mu.Unlock()
		return false
	}
	select {
	case nativeArchiveSAFReadbackSlot <- struct{}{}:
	default:
		state.recordReadback(fileops.ReadbackUnavailable)
		state.mu.Unlock()
		return true
	}
	if verify == nil {
		verify = state.verified.StageMemberReadback(entry.zipIndex)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	state.activeReadback = cancel
	transferred = true
	buffer := state.copyBuffer
	state.copyBuffer = nil
	if buffer == nil {
		buffer = make([]byte, 64*util.KiB)
	}
	state.mu.Unlock()
	// Only the worker touches this descriptor and buffer until it reports
	// completion. It has no reference to the session or private ZIP stage.
	settled := make(chan fileops.ArchiveReadback, 1)
	var mismatch atomic.Bool
	var timestampDiffers atomic.Bool
	go func() {
		readback := fileops.ReadbackUnavailable
		defer func() {
			_ = recover()
			secret.SecureZero(buffer)
			if err := source.Close(); err != nil && readback == fileops.ReadbackMatch {
				readback = fileops.ReadbackUnavailable
			}
			<-nativeArchiveSAFReadbackSlot
			settled <- readback
		}()
		verification := verify(ctx, source, buffer)
		readback = verification.Content
		mismatch.Store(readback == fileops.ReadbackMismatch)
		timestampDiffers.Store(verification.TimestampDiffers)
	}()
	readback := fileops.ReadbackUnavailable
	workerSettled := false
	select {
	case readback = <-settled:
		workerSettled = true
	case <-ctx.Done():
		if mismatch.Load() {
			readback = fileops.ReadbackMismatch
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	state.activeReadback = nil
	state.cond.Broadcast()
	if !entry.metadataIssue && timestampDiffers.Load() {
		state.archiveSummary.MetadataDifferences++
	}
	if state.readbackCancelled {
		if mismatch.Load() {
			state.archiveSummary.Readback = fileops.ReadbackMismatch
		}
		return false
	}
	if state.status != nativeArchiveSAFReady {
		return false
	}
	if readback == fileops.ReadbackCancelled && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		readback = fileops.ReadbackUnavailable
	}
	if workerSettled {
		state.copyBuffer = buffer
	}
	state.recordReadback(readback)
	return true
}

func (state *nativeArchiveSAFSessionState) recordReadback(readback fileops.ArchiveReadback) {
	state.readbackIndex++
	previous := state.archiveSummary.Readback
	if previous == fileops.ReadbackNotRequested || readback == fileops.ReadbackMismatch ||
		previous == fileops.ReadbackMatch && readback == fileops.ReadbackUnavailable {
		state.archiveSummary.Readback = readback
	}
}

// Completed writes remain published even if the provider has yet to reopen
// the first file. Cancellation stops new checks without erasing a mismatch.
func (state *nativeArchiveSAFSessionState) allManifestWritesComplete() bool {
	return state.verified != nil && state.status == nativeArchiveSAFReady &&
		state.current == len(state.manifest) && state.activeWriter == nil
}

func (state *nativeArchiveSAFSessionState) cancelReadbackAfterWrites() bool {
	complete := state.writesClosed && state.allManifestWritesComplete()
	if state.activeReadback != nil || complete && state.readbackIndex < len(state.manifest) {
		state.readbackCancelled = true
		if state.archiveSummary.Readback != fileops.ReadbackMismatch {
			state.archiveSummary.Readback = fileops.ReadbackCancelled
		}
		if state.activeReadback != nil {
			state.activeReadback()
		}
	}
	return complete
}

// Cancel interrupts a pending readback without waiting on the provider. A
// pending write still closes its owned descriptor to settle publication.
func (session *NativeArchiveSAFSession) Cancel() *NativeArchiveSAFStep {
	if session == nil || session.state == nil {
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: -1}
	}
	state := session.state
	state.mu.Lock()
	if state.status == nativeArchiveSAFTerminal || state.status == nativeArchiveSAFFinishing {
		next := state.current
		state.mu.Unlock()
		return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepRejected, nextIndex: next}
	}
	if !state.cancelReadbackAfterWrites() {
		if state.allManifestWritesComplete() {
			// The host can still acknowledge a successful final close.
			state.readbackCancelled = true
		} else {
			state.status = nativeArchiveSAFPoisoned
		}
	}
	writer := state.activeWriter
	next := state.current
	state.mu.Unlock()
	if writer != nil {
		_ = writer.Close()
	}
	return &NativeArchiveSAFStep{kind: NativeArchiveSAFStepPoisoned, nextIndex: next}
}

func (session *NativeArchiveSAFSession) AttemptedEver() bool {
	if session == nil || session.state == nil {
		return false
	}
	session.state.mu.Lock()
	defer session.state.mu.Unlock()
	return session.state.attemptedEver
}

func (session *NativeArchiveSAFSession) Abort() *NativeArchiveSAFResult {
	if session == nil || session.state == nil {
		return nil
	}
	state := session.state
	state.mu.Lock()
	if state.cancelReadbackAfterWrites() {
		for state.activeReadback != nil {
			state.cond.Wait()
		}
		state.mu.Unlock()
		return session.Finish()
	}
	for state.status == nativeArchiveSAFFinishing || state.activeWriter != nil || state.activeReadback != nil {
		state.cond.Wait()
	}
	if state.status == nativeArchiveSAFTerminal {
		result := state.terminalResult
		state.mu.Unlock()
		return result
	}
	state.status = nativeArchiveSAFFinishing
	secret.SecureZero(state.copyBuffer)
	state.copyBuffer = nil
	stage := state.stage
	state.stage = nil
	cleanupStage := state.cleanupStage
	state.cleanupStage = nil
	state.mu.Unlock()

	if cleanupStage == nil {
		cleanupStage = cleanupNativeArchiveSAFStage
	}
	cleanupIncomplete, cleanupDurabilityUncertain := nativeCleanupFacts(cleanupStage(stage))
	state.mu.Lock()
	for state.pendingEffectSettlements != 0 {
		state.cond.Wait()
	}
	state.manifest = nil
	if state.zipReader != nil {
		cleanupIncomplete = !state.zipReader.Budget().Release(state.manifestCharge) || cleanupIncomplete
		state.manifestCharge = 0
		cleanupIncomplete = state.zipReader.Close() != nil || cleanupIncomplete
		state.zipReader = nil
	}
	cleanupIncomplete = state.verified.Close() != nil || cleanupIncomplete
	state.verified = nil
	attemptedEver := state.attemptedEver
	publicationState := fileops.UnpackStateNotPublished
	if attemptedEver || cleanupIncomplete || cleanupDurabilityUncertain || state.finishingPoisoned {
		publicationState = fileops.UnpackStatePublicationIndeterminate
	}
	result := &NativeArchiveSAFResult{
		archiveSummary:             state.archiveSummary,
		state:                      publicationState,
		attemptedEver:              attemptedEver,
		cleanupIncomplete:          cleanupIncomplete,
		cleanupDurabilityUncertain: cleanupDurabilityUncertain,
	}
	state.status = nativeArchiveSAFTerminal
	state.terminalResult = result
	state.cond.Broadcast()
	state.mu.Unlock()
	return result
}

// Finish is valid only after every manifest entry has been acknowledged. SAF
// has no directory durability primitive, so even a complete export cannot
// return PublishedDurable.
func (session *NativeArchiveSAFSession) Finish() *NativeArchiveSAFResult {
	if session == nil || session.state == nil {
		return nil
	}
	state := session.state
	state.mu.Lock()
	for state.status == nativeArchiveSAFFinishing {
		state.cond.Wait()
	}
	if state.status == nativeArchiveSAFTerminal {
		result := state.terminalResult
		state.mu.Unlock()
		return result
	}
	if state.status != nativeArchiveSAFReady || state.current != len(state.manifest) ||
		state.activeWriter != nil || state.verified != nil && !state.writesClosed {
		state.status = nativeArchiveSAFPoisoned
		state.mu.Unlock()
		return session.Abort()
	}
	if state.activeReadback != nil {
		state.mu.Unlock()
		return session.Abort()
	}
	state.status = nativeArchiveSAFFinishing
	if state.verified != nil && state.readbackIndex != len(state.manifest) &&
		state.archiveSummary.Readback != fileops.ReadbackMismatch &&
		state.archiveSummary.Readback != fileops.ReadbackCancelled {
		state.archiveSummary.Readback = fileops.ReadbackUnavailable
	}
	secret.SecureZero(state.copyBuffer)
	state.copyBuffer = nil
	stage := state.stage
	state.stage = nil
	cleanupStage := state.cleanupStage
	state.cleanupStage = nil
	state.mu.Unlock()

	if cleanupStage == nil {
		cleanupStage = cleanupNativeArchiveSAFStage
	}
	cleanupIncomplete, cleanupDurabilityUncertain := nativeCleanupFacts(cleanupStage(stage))
	state.mu.Lock()
	for state.pendingEffectSettlements != 0 {
		state.cond.Wait()
	}
	state.manifest = nil
	if state.zipReader != nil {
		cleanupIncomplete = !state.zipReader.Budget().Release(state.manifestCharge) || cleanupIncomplete
		state.manifestCharge = 0
		cleanupIncomplete = state.zipReader.Close() != nil || cleanupIncomplete
		state.zipReader = nil
	}
	cleanupIncomplete = state.verified.Close() != nil || cleanupIncomplete
	state.verified = nil
	attemptedEver := state.attemptedEver
	publicationState := fileops.UnpackStatePublishedDurabilityUncertain
	if state.finishingPoisoned {
		publicationState = fileops.UnpackStatePublicationIndeterminate
	} else {
		state.archiveSummary.Extracted = state.archiveSummary.Files > 0 || state.archiveSummary.Directories > 0
	}
	result := &NativeArchiveSAFResult{
		archiveSummary:             state.archiveSummary,
		state:                      publicationState,
		attemptedEver:              attemptedEver,
		cleanupIncomplete:          cleanupIncomplete,
		cleanupDurabilityUncertain: cleanupDurabilityUncertain,
	}
	state.status = nativeArchiveSAFTerminal
	state.terminalResult = result
	state.cond.Broadcast()
	state.mu.Unlock()
	return result
}
