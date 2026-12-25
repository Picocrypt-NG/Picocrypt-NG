package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3recovery"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"io"
	"os"
	"sync"
)

type archiveHandoff interface {
	Live() bool
	Publish(context.Context) (pcv3publication.Result, error)
	Close() error
}

type nativeArchiveFollowUpState struct {
	summary              fileops.ArchiveSummary
	mu                   sync.Mutex
	active               bool
	handoff              archiveHandoff
	authenticatedComment string
}

func newArchiveFollowUp(handoff archiveHandoff, authenticatedComment string, summary fileops.ArchiveSummary) *ArchiveFollowUp {
	if handoff == nil || !handoff.Live() {
		return nil
	}
	return &ArchiveFollowUp{state: &nativeArchiveFollowUpState{
		active: true, handoff: handoff, authenticatedComment: authenticatedComment, summary: summary,
	}}
}

func (state *nativeArchiveFollowUpState) live() bool {
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.active && state.handoff != nil && state.handoff.Live()
}

func (state *nativeArchiveFollowUpState) extract(ctx context.Context, root *os.Root, review func(fileops.ZIPSummary) error) *Result {
	handoff, comment := state.consume()
	if handoff == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, closeExtractionRoot(root))
	}
	// Cancelled extraction already has a closed no-output path below. Otherwise
	// obtain fresh headroom before the extractor allocates archive bookkeeping.
	if ctx == nil || ctx.Err() == nil {
		pcv3resource.TraceZIPPhase("extract-handoff")
		if err := AdmitZIPWorkingMemory(ctx, fileops.NewZIPResourceBudget()); err != nil {
			cleanupErr := handoff.Close()
			result := archiveWorkingMemoryRefusal(ctx, err, closeExtractionRoot(root))
			result.appendCleanupError(cleanupErr)
			result.finishArchive(state.summary)
			return result
		}
	}
	var extraction archiveExtractionResult
	switch handoff := handoff.(type) {
	case *pcv3.NativeArchiveHandoff:
		extraction = handoff.ExtractWithReview(ctx, root, review)
	case *pcv3recovery.ArchiveHandoff:
		extraction = handoff.ExtractWithReview(ctx, root, review)
	default:
		cleanupErr := handoff.Close()
		result := archiveNoOutput(DiagnosticInvalidRequest, closeExtractionRoot(root))
		result.appendCleanupError(cleanupErr)
		return result
	}
	result := resultFromArchiveExtraction(ctx, extraction)
	if reported, ok := extraction.(interface{ ArchiveSummary() fileops.ArchiveSummary }); ok {
		result.finishArchive(reported.ArchiveSummary())
	}
	result.authenticatedComment = comment
	return result
}

func (state *nativeArchiveFollowUpState) publish(ctx context.Context) *Result {
	handoff, comment := state.consume()
	if handoff == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, false)
	}
	publication, cleanupErr := handoff.Publish(ctx)
	result := resultFromArchivePublication(ctx, publication, cleanupErr)
	result.finishArchive(state.summary)
	result.authenticatedComment = comment
	return result
}

func (state *nativeArchiveFollowUpState) close() *Result {
	handoff, comment := state.consume()
	if handoff == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, false)
	}
	result := archiveNoOutput(DiagnosticNone, false)
	result.appendCleanupError(handoff.Close())
	result.finishArchive(state.summary)
	result.authenticatedComment = comment
	return result
}

func (state *nativeArchiveFollowUpState) beginSAF() *ArchiveSAFBegin {
	return state.beginSAFWithContext(context.Background())
}

func (state *nativeArchiveFollowUpState) beginSAFWithContext(ctx context.Context) *ArchiveSAFBegin {
	handoff, _ := state.consume()
	if handoff == nil {
		return &ArchiveSAFBegin{kind: ArchiveSAFBeginExpired}
	}
	if native, ok := handoff.(interface {
		BeginSAFWithContext(context.Context) *pcv3.NativeArchiveSAFBegin
	}); ok {
		return archiveSAFBeginFromNative(native.BeginSAFWithContext(ctx))
	}
	result := archiveNoOutput(DiagnosticInvalidRequest, false)
	result.appendCleanupError(handoff.Close())
	return &ArchiveSAFBegin{kind: ArchiveSAFBeginTerminal, result: result}
}

func (state *nativeArchiveFollowUpState) consume() (archiveHandoff, string) {
	if state == nil {
		return nil, ""
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if !state.active || state.handoff == nil {
		return nil, ""
	}
	state.active = false
	handoff := state.handoff
	comment := state.authenticatedComment
	state.handoff = nil
	state.authenticatedComment = ""
	return handoff, comment
}

// Extract consumes the follow-up before effects and takes ownership of the
// caller-opened, pre-existing extraction root.
func (followUp *ArchiveFollowUp) Extract(ctx context.Context, root *os.Root) *Result {
	return followUp.extract(ctx, root, nil)
}

func (followUp *ArchiveFollowUp) extract(ctx context.Context, root *os.Root, review func(fileops.ZIPSummary) error) *Result {
	if followUp == nil || followUp.state == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, closeExtractionRoot(root))
	}
	return followUp.state.extract(ctx, root, review)
}

type archivePublishState interface {
	publish(context.Context) *Result
}

// Publish consumes the same follow-up as Extract and Close, saving the ZIP to
// the destination pinned by the original read request.
func (followUp *ArchiveFollowUp) Publish(ctx context.Context) *Result {
	if followUp == nil || followUp.state == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, false)
	}
	state, ok := followUp.state.(archivePublishState)
	if !ok {
		return archiveNoOutput(DiagnosticInvalidRequest, false)
	}
	return state.publish(ctx)
}

// Close consumes the follow-up without publishing or extracting plaintext.
func (followUp *ArchiveFollowUp) Close() *Result {
	if followUp == nil || followUp.state == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, false)
	}
	return followUp.state.close()
}

func cleanupArchiveExact(result *Result) (cleanupErr error) {
	if result == nil || result.archiveFollowUp == nil {
		return nil
	}
	followUp := result.archiveFollowUp
	result.archiveFollowUp = nil
	defer func() {
		if recover() != nil {
			cleanupErr = errors.Join(cleanupErr, pcv3publication.ErrCleanupIncomplete)
		}
	}()
	closed := followUp.Close()
	if closed == nil || closed.CompletionClass() == CompletionUnknown {
		return pcv3publication.ErrCleanupIncomplete
	}
	for _, warning := range closed.Warnings() {
		switch warning {
		case WarningCleanupIncomplete:
			cleanupErr = errors.Join(cleanupErr, pcv3publication.ErrCleanupIncomplete)
		case WarningCleanupDurabilityUncertain:
			cleanupErr = errors.Join(cleanupErr, pcv3publication.ErrCleanupDurabilityUncertain)
		}
	}
	return cleanupErr
}

// ArchiveSAFBeginKind closes the one-shot archive consumer race. A begin value
// contains exactly one live session, one terminal result, or neither authority
// when another copied follow-up won.
type ArchiveSAFBeginKind string

const (
	ArchiveSAFBeginExpired  ArchiveSAFBeginKind = "expired"
	ArchiveSAFBeginSession  ArchiveSAFBeginKind = "session"
	ArchiveSAFBeginTerminal ArchiveSAFBeginKind = "terminal"
)

type ArchiveSAFBegin struct {
	kind    ArchiveSAFBeginKind
	session *ArchiveSAFSession
	arm     *ArchiveSAFReceiptArm
	result  *Result
}

func (begin *ArchiveSAFBegin) Kind() ArchiveSAFBeginKind {
	if begin == nil {
		return ""
	}
	return begin.kind
}

func (begin *ArchiveSAFBegin) Session() *ArchiveSAFSession {
	if begin == nil || begin.kind != ArchiveSAFBeginSession {
		return nil
	}
	return begin.session
}

// ReceiptArm is a Go-only, unforgeable capability. The mobile wrapper retains
// it while Kotlin durably stores and byte-compares the exact receipt; no
// receipt body or frontend policy enters the core.
func (begin *ArchiveSAFBegin) ReceiptArm() *ArchiveSAFReceiptArm {
	if begin == nil || begin.kind != ArchiveSAFBeginSession {
		return nil
	}
	return begin.arm
}

func (begin *ArchiveSAFBegin) Result() *Result {
	if begin == nil || begin.kind != ArchiveSAFBeginTerminal {
		return nil
	}
	return begin.result
}

type archiveSAFBeginState interface {
	beginSAF() *ArchiveSAFBegin
}

// BeginSAF consumes the same follow-up as Extract and Close. Native Normal
// archives and D1 archives with a verified registry support SAF.
func (followUp *ArchiveFollowUp) BeginSAF() *ArchiveSAFBegin {
	return followUp.BeginSAFWithContext(context.Background())
}

// BeginSAFWithContext consumes the follow-up with independently owned preparation cancellation.
func (followUp *ArchiveFollowUp) BeginSAFWithContext(ctx context.Context) *ArchiveSAFBegin {
	if followUp == nil || followUp.state == nil {
		return &ArchiveSAFBegin{kind: ArchiveSAFBeginExpired}
	}
	state, ok := followUp.state.(archiveSAFBeginState)
	if !ok {
		return &ArchiveSAFBegin{kind: ArchiveSAFBeginExpired}
	}
	var begin *ArchiveSAFBegin
	if cancellable, ok := state.(interface {
		beginSAFWithContext(context.Context) *ArchiveSAFBegin
	}); ok {
		begin = cancellable.beginSAFWithContext(ctx)
	} else {
		begin = state.beginSAF()
	}
	if begin == nil {
		return &ArchiveSAFBegin{
			kind:   ArchiveSAFBeginTerminal,
			result: archiveSAFCoreFailure(),
		}
	}
	return begin
}

func archiveSAFBeginFromNative(begin *pcv3.NativeArchiveSAFBegin) *ArchiveSAFBegin {
	if begin == nil {
		return &ArchiveSAFBegin{kind: ArchiveSAFBeginTerminal, result: archiveSAFCoreFailure()}
	}
	switch begin.Kind() {
	case pcv3.NativeArchiveSAFBeginExpired:
		return &ArchiveSAFBegin{kind: ArchiveSAFBeginExpired}
	case pcv3.NativeArchiveSAFBeginTerminal:
		return &ArchiveSAFBegin{
			kind:   ArchiveSAFBeginTerminal,
			result: resultFromArchiveSAF(begin.Result()),
		}
	case pcv3.NativeArchiveSAFBeginSession:
		nativeSession := begin.Session()
		nativeArm := begin.ReceiptArm()
		if nativeSession == nil || nativeArm == nil {
			if nativeSession != nil {
				_ = nativeSession.Abort()
			}
			return &ArchiveSAFBegin{
				kind:   ArchiveSAFBeginTerminal,
				result: archiveSAFCoreFailure(),
			}
		}
		state := &archiveSAFSessionState{native: nativeSession}
		return &ArchiveSAFBegin{
			kind:    ArchiveSAFBeginSession,
			session: &ArchiveSAFSession{state: state},
			arm:     &ArchiveSAFReceiptArm{native: nativeArm, state: state},
		}
	default:
		return &ArchiveSAFBegin{kind: ArchiveSAFBeginTerminal, result: archiveSAFCoreFailure()}
	}
}

type ArchiveSAFReceiptArm struct {
	native *pcv3.NativeArchiveSAFReceiptArm
	state  *archiveSAFSessionState
}

type ArchiveSAFStepKind string

const (
	ArchiveSAFStepRejected  ArchiveSAFStepKind = "rejected"
	ArchiveSAFStepReady     ArchiveSAFStepKind = "ready"
	ArchiveSAFStepAttempted ArchiveSAFStepKind = "attempted"
	ArchiveSAFStepPoisoned  ArchiveSAFStepKind = "poisoned"
)

type ArchiveSAFStep struct {
	kind      ArchiveSAFStepKind
	nextIndex int
}

func (step *ArchiveSAFStep) Kind() ArchiveSAFStepKind {
	if step == nil {
		return ""
	}
	return step.kind
}

func (step *ArchiveSAFStep) NextIndex() int {
	if step == nil {
		return -1
	}
	return step.nextIndex
}

type ArchiveSAFEntry struct{ native *pcv3.NativeArchiveSAFEntry }

func (entry *ArchiveSAFEntry) Name() string {
	if entry == nil || entry.native == nil {
		return ""
	}
	return entry.native.Name()
}

func (entry *ArchiveSAFEntry) ParentIndex() int {
	if entry == nil || entry.native == nil {
		return -1
	}
	return entry.native.ParentIndex()
}

func (entry *ArchiveSAFEntry) IsDirectory() bool {
	return entry != nil && entry.native != nil && entry.native.IsDirectory()
}

func (entry *ArchiveSAFEntry) Size() int64 {
	if entry == nil || entry.native == nil {
		return 0
	}
	return entry.native.Size()
}

type archiveSAFSessionState struct {
	mu       sync.Mutex
	native   *pcv3.NativeArchiveSAFSession
	terminal *Result
}

// ArchiveSAFSession copies share both native transition authority and the
// canonical mapped terminal Result.
type ArchiveSAFSession struct{ state *archiveSAFSessionState }

// HostMemoryBudgetBytes grants only the allowance not held by native metadata.
func (session *ArchiveSAFSession) HostMemoryBudgetBytes() int64 {
	if session == nil || session.state == nil || session.state.native == nil {
		return 0
	}
	return session.state.native.HostMemoryBudgetBytes()
}

func (session *ArchiveSAFSession) EntryCount() int {
	if session == nil || session.state == nil || session.state.native == nil {
		return 0
	}
	return session.state.native.EntryCount()
}

func (session *ArchiveSAFSession) Entry(index int) *ArchiveSAFEntry {
	if session == nil || session.state == nil || session.state.native == nil {
		return nil
	}
	entry := session.state.native.Entry(index)
	if entry == nil {
		return nil
	}
	return &ArchiveSAFEntry{native: entry}
}

func (session *ArchiveSAFSession) ConfirmReceiptPersisted(
	arm *ArchiveSAFReceiptArm,
) *ArchiveSAFStep {
	if session == nil || session.state == nil || session.state.native == nil ||
		arm == nil || arm.state != session.state {
		return &ArchiveSAFStep{kind: ArchiveSAFStepRejected, nextIndex: -1}
	}
	return archiveSAFStepFromNative(
		session.state.native.ConfirmReceiptPersisted(arm.native),
	)
}

func (session *ArchiveSAFSession) Attempt(index int) *ArchiveSAFStep {
	if session == nil || session.state == nil || session.state.native == nil {
		return &ArchiveSAFStep{kind: ArchiveSAFStepRejected, nextIndex: -1}
	}
	return archiveSAFStepFromNative(session.state.native.Attempt(index))
}

func (session *ArchiveSAFSession) AckDirectory(index int) *ArchiveSAFStep {
	if session == nil || session.state == nil || session.state.native == nil {
		return &ArchiveSAFStep{kind: ArchiveSAFStepRejected, nextIndex: -1}
	}
	return archiveSAFStepFromNative(session.state.native.AckDirectory(index))
}

func (session *ArchiveSAFSession) Write(
	index int,
	destination io.WriteCloser,
) *ArchiveSAFStep {
	if session == nil || session.state == nil || session.state.native == nil {
		closeArchiveSAFDestination(destination)
		return &ArchiveSAFStep{kind: ArchiveSAFStepRejected, nextIndex: -1}
	}
	return archiveSAFStepFromNative(session.state.native.Write(index, destination))
}

func closeArchiveSAFDestination(destination io.Closer) {
	if destination == nil {
		return
	}
	defer func() { _ = recover() }()
	_ = destination.Close()
}

func (session *ArchiveSAFSession) Cancel() *ArchiveSAFStep {
	if session == nil || session.state == nil || session.state.native == nil {
		return &ArchiveSAFStep{kind: ArchiveSAFStepRejected, nextIndex: -1}
	}
	return archiveSAFStepFromNative(session.state.native.Cancel())
}

func (session *ArchiveSAFSession) AttemptedEver() bool {
	return session != nil && session.state != nil && session.state.native != nil &&
		session.state.native.AttemptedEver()
}

func (session *ArchiveSAFSession) RequiresReadback() bool {
	return session != nil && session.state != nil && session.state.native.RequiresReadback()
}

func (session *ArchiveSAFSession) ConfirmWritesClosed() bool {
	return session != nil && session.state != nil && session.state.native.ConfirmWritesClosed()
}

func (session *ArchiveSAFSession) ConfirmWriteClosed(index int) bool {
	return session != nil && session.state != nil && session.state.native.ConfirmWriteClosed(index)
}

func (session *ArchiveSAFSession) CheckDestination(index int, file *os.File, observed fileops.ArchiveReadback) bool {
	if session == nil || session.state == nil {
		if file != nil {
			_ = file.Close()
		}
		return false
	}
	return session.state.native.CheckDestination(index, file, observed)
}

func (session *ArchiveSAFSession) Finish() *Result {
	if session == nil || session.state == nil || session.state.native == nil {
		return archiveSAFCoreFailure()
	}
	return session.state.complete(session.state.native.Finish())
}

func (session *ArchiveSAFSession) Abort() *Result {
	if session == nil || session.state == nil || session.state.native == nil {
		return archiveSAFCoreFailure()
	}
	return session.state.complete(session.state.native.Abort())
}

func (state *archiveSAFSessionState) complete(native archiveSAFResult) *Result {
	if state == nil {
		return archiveSAFCoreFailure()
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.terminal == nil {
		state.terminal = resultFromArchiveSAF(native)
	}
	return state.terminal
}

func archiveSAFStepFromNative(step *pcv3.NativeArchiveSAFStep) *ArchiveSAFStep {
	if step == nil {
		return &ArchiveSAFStep{kind: ArchiveSAFStepRejected, nextIndex: -1}
	}
	kind := ArchiveSAFStepRejected
	switch step.Kind() {
	case pcv3.NativeArchiveSAFStepReady:
		kind = ArchiveSAFStepReady
	case pcv3.NativeArchiveSAFStepAttempted:
		kind = ArchiveSAFStepAttempted
	case pcv3.NativeArchiveSAFStepPoisoned:
		kind = ArchiveSAFStepPoisoned
	}
	return &ArchiveSAFStep{kind: kind, nextIndex: step.NextIndex()}
}

type archiveSAFResult interface {
	State() fileops.UnpackState
	AttemptedEver() bool
	CleanupIncomplete() bool
	CleanupDurabilityUncertain() bool
}

func resultFromArchiveSAF(native archiveSAFResult) (result *Result) {
	if native == nil {
		return archiveSAFCoreFailure()
	}
	defer func() {
		if native.CleanupDurabilityUncertain() {
			result.WithCleanupDurabilityWarning()
		}
	}()
	data := resultData{
		outcome:              pcv3.OutcomeSuccess,
		stage:                pcv3.StageNone,
		code:                 pcv3.CodeSuccess,
		publicationAttempted: true,
	}
	switch native.State() {
	case fileops.UnpackStateNotPublished:
		if native.AttemptedEver() || native.CleanupIncomplete() || native.CleanupDurabilityUncertain() {
			return archiveSAFCoreFailure()
		}
		data.outcome = pcv3.OutcomeOperationFailed
		data.stage = pcv3.StageOutputPublication
		data.code = pcv3.CodeOperationFailed
		data.publicationState = pcv3publication.StateNotPublished
		data.publicationStage = pcv3.StageOutputPublication
		data.publicationCode = pcv3publication.CodeAtomicFailed
		if reason, ok := native.(interface {
			Cancelled() bool
			ResourceLimited() bool
		}); ok {
			if reason.Cancelled() {
				data.stage = pcv3.StageCancellation
				data.diagnostic = DiagnosticCancellation
				data.publicationStage = pcv3.StageCancellation
				data.publicationCode = pcv3publication.CodeCancelled
			} else if reason.ResourceLimited() {
				data.stage = pcv3.StageResourceBudget
				data.diagnostic = DiagnosticResourceLimit
				data.publicationAttempted = false
				data.publicationState = 0
				data.publicationStage = pcv3.StageNone
				data.publicationCode = 0
			}
		}
	case fileops.UnpackStatePublishedDurabilityUncertain:
		if !native.AttemptedEver() {
			return archiveSAFCoreFailure()
		}
		data.publicationState = pcv3publication.StatePublishedDurabilityUncertain
		data.publicationStage = pcv3.StageDirectorySync
		data.publicationCode = pcv3publication.CodeDurabilityUncertain
	case fileops.UnpackStatePublicationIndeterminate:
		data.publicationState = pcv3publication.StatePublicationIndeterminate
		data.publicationStage = pcv3.StageOutputPublication
		data.publicationCode = pcv3publication.CodePublicationIndeterminate
	default:
		return archiveSAFCoreFailure()
	}
	result = newResult(data)
	if report, ok := native.(interface{ ArchiveSummary() fileops.ArchiveSummary }); ok && native.AttemptedEver() {
		result.finishArchive(report.ArchiveSummary())
	}
	if native.CleanupIncomplete() {
		result.appendWarning(WarningCleanupIncomplete)
	}
	return result
}

func archiveSAFCoreFailure() *Result {
	result := newResult(resultData{
		outcome:              pcv3.OutcomeSuccess,
		stage:                pcv3.StageNone,
		code:                 pcv3.CodeSuccess,
		publicationAttempted: true,
		publicationState:     pcv3publication.StatePublicationIndeterminate,
		publicationStage:     pcv3.StageOutputPublication,
		publicationCode:      pcv3publication.CodePublicationIndeterminate,
		diagnostic:           DiagnosticCoreFailure,
	})
	result.appendWarning(WarningCleanupIncomplete)
	return result
}

type archiveExtractionResult interface {
	State() fileops.UnpackState
	CleanupIncomplete() bool
	CleanupDurabilityUncertain() bool
	ResourceLimited() bool
}

func resultFromArchivePublication(ctx context.Context, publication pcv3publication.Result, cleanupErr error) *Result {
	if publication == nil {
		result := archiveNoOutput(DiagnosticInvalidRequest, false)
		result.appendCleanupError(cleanupErr)
		return result
	}
	data := resultData{
		outcome:              pcv3.OutcomeSuccess,
		stage:                pcv3.StageNone,
		code:                 pcv3.CodeSuccess,
		publicationAttempted: true,
		publicationState:     publication.State(),
		publicationStage:     publication.Stage(),
		publicationCode:      publication.Code(),
	}
	if publication.State() == pcv3publication.StateNotPublished {
		data.outcome = pcv3.OutcomeOperationFailed
		data.stage = publication.Stage()
		data.code = pcv3.CodeOperationFailed
		if publication.Stage() == pcv3.StageCancellation {
			data.diagnostic = DiagnosticCancellation
		}
	}
	result := newResult(data)
	if data.diagnostic == DiagnosticCancellation && ctx != nil {
		result.cancellationDeadline = errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	result.appendCleanupError(cleanupErr)
	return result
}

func resultFromArchiveExtraction(ctx context.Context, extraction archiveExtractionResult) *Result {
	if extraction == nil {
		return archiveNoOutput(DiagnosticInvalidRequest, false)
	}
	data := resultData{
		outcome:              pcv3.OutcomeSuccess,
		stage:                pcv3.StageNone,
		code:                 pcv3.CodeSuccess,
		publicationAttempted: true,
	}
	switch extraction.State() {
	case fileops.UnpackStateNotPublished:
		data.outcome = pcv3.OutcomeOperationFailed
		data.stage = pcv3.StageOutputPublication
		data.code = pcv3.CodeOperationFailed
		data.publicationState = pcv3publication.StateNotPublished
		data.publicationStage = pcv3.StageOutputPublication
		data.publicationCode = pcv3publication.CodeAtomicFailed
		if ctx != nil && ctx.Err() != nil {
			data.stage = pcv3.StageCancellation
			data.diagnostic = DiagnosticCancellation
			data.publicationStage = pcv3.StageCancellation
			data.publicationCode = pcv3publication.CodeCancelled
		} else if extraction.ResourceLimited() {
			pcv3resource.TraceZIPPhase("extract-metadata-limit")
			data.stage = pcv3.StageResourceBudget
			data.diagnostic = DiagnosticResourceLimit
			data.publicationAttempted = false
			data.publicationState, data.publicationStage, data.publicationCode = 0, pcv3.StageNone, 0
		}
	case fileops.UnpackStatePublishedDurable:
		data.publicationState = pcv3publication.StatePublishedDurable
		data.publicationCode = pcv3publication.CodePublishedDurable
	case fileops.UnpackStatePublishedDurabilityUncertain:
		data.publicationState = pcv3publication.StatePublishedDurabilityUncertain
		data.publicationStage = pcv3.StageDirectorySync
		data.publicationCode = pcv3publication.CodeDurabilityUncertain
	case fileops.UnpackStatePublicationIndeterminate:
		data.publicationState = pcv3publication.StatePublicationIndeterminate
		data.publicationStage = pcv3.StageOutputPublication
		data.publicationCode = pcv3publication.CodePublicationIndeterminate
	default:
		result := archiveNoOutput(DiagnosticCoreFailure, extraction.CleanupIncomplete())
		if extraction.CleanupDurabilityUncertain() {
			result.WithCleanupDurabilityWarning()
		}
		return result
	}
	result := newResult(data)
	if data.diagnostic == DiagnosticCancellation && ctx != nil {
		result.cancellationDeadline = errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	if extraction.CleanupIncomplete() {
		result.appendWarning(WarningCleanupIncomplete)
	}
	if extraction.CleanupDurabilityUncertain() {
		result.WithCleanupDurabilityWarning()
	}
	return result
}

func archiveNoOutput(diagnostic Diagnostic, cleanupIncomplete bool) *Result {
	result := newResult(resultData{
		outcome:    pcv3.OutcomeOperationFailed,
		stage:      pcv3.StageOutputPublication,
		code:       pcv3.CodeOperationFailed,
		diagnostic: diagnostic,
	})
	if cleanupIncomplete {
		result.appendWarning(WarningCleanupIncomplete)
	}
	return result
}

func closeExtractionRoot(root *os.Root) bool {
	return root != nil && root.Close() != nil
}
