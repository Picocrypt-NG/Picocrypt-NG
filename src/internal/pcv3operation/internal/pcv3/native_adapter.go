package pcv3

import (
	"Picocrypt-NG/internal/diskspace"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// NativeNormalWriteRequest is the narrow bridge to the canonical normal
// serializer. Source and Destination are borrowed; Factors transfers on call.
type NativeNormalWriteRequest struct {
	Suite           Suite
	PayloadKind     PayloadKind
	PayloadBodyRS   bool
	PlaintextLength uint64
	Comment         []byte
	Factors         *pcv3credential.FactorRequest
	Admitter        pcv3credential.Admitter
	Source          io.Reader
	Destination     io.Writer
}

// NativeD1WriteRequest creates one random-looking D1 volume from a pinned
// regular source. Source and Plaintext are borrowed; Factors transfers on call.
type NativeD1WriteRequest struct {
	Suite               Suite
	PayloadKind         PayloadKind
	PayloadBodyRS       bool
	PlaintextLength     uint64
	Comment             []byte
	Factors             *pcv3credential.FactorRequest
	Admitter            pcv3credential.Admitter
	SourcePath          string
	Source              *os.File
	Plaintext           io.Reader
	DestinationPath     string
	Protected           []string
	JournalPrivateStage bool
	LeasedPrivateStage  bool
}

// RunNativeD1WriteWithPublication returns typed publication truth and optionally
// held-descriptor custody. Ciphertext journaling and capability admission are
// enforced independently of whether a follow-up descriptor is requested.
func RunNativeD1WriteWithPublication(ctx context.Context, request *NativeD1WriteRequest, retain bool) (pcv3publication.Result, *pcv3publication.RetainedFile, error) {
	if request == nil {
		return nil, nil, newD1OuterFailure(StageCredentialPolicy, errInvalidD1Creation)
	}
	suite := request.Suite
	payloadKind := request.PayloadKind
	payloadBodyRS := request.PayloadBodyRS
	plaintextLength := request.PlaintextLength
	comment := append([]byte(nil), request.Comment...)
	factors := request.Factors
	factors.RequireNonemptyKeyfiles()
	admitter := request.Admitter
	sourcePath := request.SourcePath
	source := request.Source
	plaintext := request.Plaintext
	destinationPath := request.DestinationPath
	journalPrivateStage := request.JournalPrivateStage
	leasedPrivateStage := request.LeasedPrivateStage
	protected := append([]string(nil), request.Protected...)
	request.Suite = 0
	request.PayloadKind = 0
	request.PayloadBodyRS = false
	request.PlaintextLength = 0
	clear(request.Comment)
	request.Comment = nil
	request.Factors = nil
	request.Admitter = nil
	request.SourcePath = ""
	request.Source = nil
	request.Plaintext = nil
	request.DestinationPath = ""
	for index := range request.Protected {
		request.Protected[index] = ""
	}
	request.Protected = nil
	request.JournalPrivateStage = false
	request.LeasedPrivateStage = false
	defer clear(comment)
	defer func() {
		if factors != nil {
			_ = factors.Close()
		}
	}()

	if ctx == nil || !isSupportedSuite(suite) || factors == nil ||
		admitter == nil || sourcePath == "" || source == nil || plaintext == nil ||
		destinationPath == "" {
		return nil, nil, newD1OuterFailure(StageCredentialPolicy, errInvalidD1Creation)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, newD1OuterFailure(StageCancellation, err)
	}
	info, statErr := source.Stat()
	if statErr != nil || info == nil || !info.Mode().IsRegular() ||
		info.Size() < 0 {
		return nil, nil, newD1OuterFailure(StageInputIO, errInvalidD1Creation)
	}

	var retained *pcv3publication.RetainedFile
	var retainedOutput **pcv3publication.RetainedFile
	if retain {
		retainedOutput = &retained
	}
	result, err := composeD1OuterStage(ctx, &d1CreationRequest{
		sourcePath:          sourcePath,
		destinationPath:     destinationPath,
		protected:           protected,
		expectedSource:      info,
		source:              source,
		plaintext:           plaintext,
		retainedOutput:      retainedOutput,
		journalPrivateStage: journalPrivateStage,
		leasedPrivateStage:  leasedPrivateStage,
		normal: normalWriteRequest{
			suite:           suite,
			payloadKind:     payloadKind,
			payloadBodyRS:   payloadBodyRS,
			plaintextLength: plaintextLength,
			comment:         comment,
		},
		factors:  factors,
		admitter: admitter,
	}, defaultD1CreationSeams())
	return result, retained, err
}

func RunNativeNormalWrite(
	ctx context.Context,
	request *NativeNormalWriteRequest,
) error {
	return runNativeNormalWrite(ctx, request, nil)
}

// NormalGroupSuite validates the common writer settings before any KDF.
func NormalGroupSuite(suite Suite, comment []byte) (pcv3credential.Suite, bool) {
	if !validNormalWriteRequest(normalWriteRequest{grouped: true, suite: suite, payloadKind: PayloadKindRaw, comment: comment}) {
		return 0, false
	}
	return normalCredentialSuite(suite)
}

// RunNativeGroupMember borrows only the current member's owner. Group creation
// already consumed the complete factor set before entering the write callback.
func RunNativeGroupMember(ctx context.Context, request *NativeNormalWriteRequest, member *pcv3credential.Owner) error {
	if member == nil {
		return newNormalWriteFailure(StageCredentialPolicy, errInvalidNormalWriteRequest)
	}
	return runNativeNormalWrite(ctx, request, member)
}

func runNativeNormalWrite(ctx context.Context, request *NativeNormalWriteRequest, member *pcv3credential.Owner) error {
	if request == nil {
		return newNormalWriteFailure(StageCredentialPolicy, errInvalidNormalWriteRequest)
	}

	suite := request.Suite
	payloadKind := request.PayloadKind
	payloadBodyRS := request.PayloadBodyRS
	plaintextLength := request.PlaintextLength
	comment := append([]byte(nil), request.Comment...)
	factors := request.Factors
	factors.RequireNonemptyKeyfiles()
	admitter := request.Admitter
	source := request.Source
	destination := request.Destination
	request.Suite = 0
	request.PayloadKind = 0
	request.PayloadBodyRS = false
	request.PlaintextLength = 0
	clear(request.Comment)
	request.Comment = nil
	request.Factors = nil
	request.Admitter = nil
	request.Source = nil
	request.Destination = nil
	defer clear(comment)
	defer func() {
		if factors != nil {
			_ = factors.Close()
		}
	}()

	credentialSuite, ok := normalCredentialSuite(suite)
	keyRequests, requestsOK := normalWriteKeyRequests(suite)
	writeRequest := normalWriteRequest{
		grouped:         member != nil,
		suite:           suite,
		payloadKind:     payloadKind,
		payloadBodyRS:   payloadBodyRS,
		plaintextLength: plaintextLength,
		comment:         comment,
	}
	if ctx == nil || !ok || !requestsOK ||
		!validNormalWriteRequest(writeRequest) || (factors == nil) != (member != nil) || admitter == nil ||
		source == nil || destination == nil {
		return newNormalWriteFailure(StageCredentialPolicy, errInvalidNormalWriteRequest)
	}
	if err := ctx.Err(); err != nil {
		return newNormalWriteFailure(StageCancellation, err)
	}

	owner := member
	if owner == nil {
		credentialRequest := &pcv3credential.CredentialRequest{
			Suite:       credentialSuite,
			Factors:     factors,
			KeyRequests: keyRequests,
		}
		factors = nil
		var err error
		owner, err = pcv3credential.NewCredential(ctx, credentialRequest, admitter)
		if err != nil {
			if ctx.Err() != nil {
				return newNormalWriteFailure(StageCancellation, ctx.Err())
			}
			return newNormalWriteFailure(StageCredentialPolicy, err)
		}
		defer owner.Close()
	}
	_, err := writeNormalVolume(ctx, writeRequest, source, destination, owner)
	return err
}

func normalCredentialSuite(suite Suite) (pcv3credential.Suite, bool) {
	switch suite {
	case SuiteStandard:
		return pcv3credential.SuiteStandard1, true
	case SuiteParanoid:
		return pcv3credential.SuiteParanoid1, true
	default:
		return 0, false
	}
}

// NativeReadRequest is the narrow internal-module input to the ordinary
// authenticated reader. Source is borrowed. Factors transfer to RunNativeRead.
// No frontend imports this package-level bridge directly.
type NativeReadRequest struct {
	VerifyRestored      bool
	SaveRecoveredZIP    bool
	Source              io.ReaderAt
	SourceSize          int64
	Factors             *pcv3credential.FactorRequest
	Admitter            pcv3credential.Admitter
	Target              string
	Protected           []string
	JournalPrivateStage bool
	LeasedPrivateStage  bool
	PrepareArchive      bool
	DeferOutputVacancy  bool
	EncryptedStream     bool
}

// NativePayloadDisposition selects the action proven by the completed read.
type NativePayloadDisposition uint8

const (
	NativePayloadPublish NativePayloadDisposition = iota + 1
	NativePayloadArchive
	NativePayloadStream
	NativePayloadRecoveredZIP
)

// NativeReadCallback receives only a callback-scoped, opaque output action.
// Retaining the value after callback return grants no authority.
type NativeReadCallback func(*NativeReadOutput) error

// NativeReadOutput exposes neither a stage, file, sink, provider, completion,
// nor key. Archive returns only a sealed one-shot handoff.
type NativeReadOutput struct {
	state *nativeReadOutputState
}

type nativeReadOutputState struct {
	mu          sync.Mutex
	active      bool
	consumed    bool
	disposition NativePayloadDisposition
	sink        *nativeReadSink
	completion  *normalCompletion
}

func (output *NativeReadOutput) Disposition() NativePayloadDisposition {
	if output == nil || output.state == nil {
		return 0
	}
	output.state.mu.Lock()
	defer output.state.mu.Unlock()
	if !output.state.active {
		return 0
	}
	return output.state.disposition
}

// Publish consumes the callback-scoped ordinary-output action. Exact-success
// archive output is never raw-published through this method.
func (output *NativeReadOutput) Publish(ctx context.Context) pcv3publication.Result {
	if output == nil || output.state == nil {
		return nil
	}
	output.state.mu.Lock()
	defer output.state.mu.Unlock()
	if !output.state.active || output.state.consumed ||
		output.state.disposition != NativePayloadPublish || output.state.sink == nil {
		return nil
	}
	output.state.consumed = true
	return output.state.sink.publish(ctx)
}

// PublishRecoveredZIP saves only the verified ZIP from a degraded read. It
// carries no extraction, stream, or retained-output authority.
func (output *NativeReadOutput) PublishRecoveredZIP(ctx context.Context) pcv3publication.Result {
	if output == nil || output.state == nil {
		return nil
	}
	output.state.mu.Lock()
	defer output.state.mu.Unlock()
	sink := output.state.sink
	if !output.state.active || output.state.consumed ||
		output.state.disposition != NativePayloadRecoveredZIP || sink == nil || sink.manifest == nil {
		return nil
	}
	output.state.consumed = true
	if err := sink.manifest.Close(); err != nil {
		sink.cleanupIncomplete = true
		return nil
	}
	sink.manifest = nil
	return sink.publish(ctx)
}

// PublishRetained consumes the callback-scoped ordinary-output action and
// returns an opaque exact-file owner only after durable publication. Archive
// output and every non-durable publication grant no retained authority.
func (output *NativeReadOutput) PublishRetained(
	ctx context.Context,
) *pcv3publication.RetainedFile {
	if output == nil || output.state == nil {
		return nil
	}
	output.state.mu.Lock()
	defer output.state.mu.Unlock()
	if !output.state.active || output.state.consumed ||
		output.state.disposition != NativePayloadPublish || output.state.sink == nil {
		return nil
	}
	output.state.consumed = true
	return output.state.sink.publishRetained(ctx)
}

// Archive consumes the callback-scoped archive action and returns an opaque
// handoff that owns the original private stage. It never exposes the stage,
// completion seal, or a path.
func (output *NativeReadOutput) Archive() *NativeArchiveHandoff {
	if output == nil || output.state == nil {
		return nil
	}
	output.state.mu.Lock()
	defer output.state.mu.Unlock()
	if !output.state.active || output.state.consumed ||
		output.state.disposition != NativePayloadArchive {
		return nil
	}
	handoff := newNativeArchiveHandoff(output.state.completion, output.state.sink)
	if handoff == nil {
		return nil
	}
	output.state.consumed = true
	return handoff
}

// TakeEncryptedStream consumes the callback-scoped sequential transport action.
// Its owner is sealed only after the ordinary reader has completed validation.
func (output *NativeReadOutput) TakeEncryptedStream() *fileops.EncryptedSpool {
	if output == nil || output.state == nil {
		return nil
	}
	output.state.mu.Lock()
	defer output.state.mu.Unlock()
	if !output.state.active || output.state.consumed ||
		output.state.disposition != NativePayloadStream || output.state.sink == nil {
		return nil
	}
	owner := output.state.sink.encryptedOutput
	if owner == nil {
		return nil
	}
	output.state.sink.encryptedOutput = nil
	output.state.consumed = true
	return owner
}

// NativeArchiveResult is the closed extractor projection returned by the
// opaque archive handoff. It contains no path or raw error.
type NativeArchiveResult struct {
	archiveSummary             fileops.ArchiveSummary
	state                      fileops.UnpackState
	cleanupIncomplete          bool
	cleanupDurabilityUncertain bool
	resourceLimited            bool
}

func (result *NativeArchiveResult) ArchiveSummary() fileops.ArchiveSummary {
	if result == nil {
		return fileops.ArchiveSummary{}
	}
	return result.archiveSummary
}

func (result *NativeArchiveResult) State() fileops.UnpackState {
	if result == nil {
		return 0
	}
	return result.state
}

func (result *NativeArchiveResult) CleanupIncomplete() bool {
	return result != nil && result.cleanupIncomplete
}

func (result *NativeArchiveResult) CleanupDurabilityUncertain() bool {
	return result != nil && result.cleanupDurabilityUncertain
}

func (result *NativeArchiveResult) retainCleanupError(err error) {
	incomplete, uncertain := nativeCleanupFacts(err)
	result.cleanupIncomplete = result.cleanupIncomplete || incomplete
	result.cleanupDurabilityUncertain = result.cleanupDurabilityUncertain || uncertain
}

// ResourceLimited reports a closed resource-refusal cause, independently of
// publication and cleanup truth.
func (result *NativeArchiveResult) ResourceLimited() bool {
	return result != nil && result.resourceLimited
}

// NativeArchiveHandoff owns a fully authenticated declared archive or an
// explicitly prepared raw ZIP. Copies share one consumption state.
type NativeArchiveHandoff struct {
	state *nativeArchiveHandoffState
}

type nativeArchiveHandoffState struct {
	mu          sync.Mutex
	active      bool
	completion  *normalCompletion
	stage       *pcv3publication.Stage
	preparedZIP bool
}

func newNativeArchiveHandoff(
	completion *normalCompletion,
	sink *nativeReadSink,
) *NativeArchiveHandoff {
	kind, authenticated := completion.authenticatedPayloadKind()
	if !authenticated || sink == nil ||
		(kind != PayloadKindArchive && (kind != PayloadKindManifest || sink.manifest == nil) &&
			(kind != PayloadKindRaw || !sink.preparedZIP)) {
		return nil
	}
	stage := sink.takeArchiveStage()
	if stage == nil {
		return nil
	}
	completion.manifest, sink.manifest = sink.manifest, nil
	completion.verifyRestored = sink.verifyRestored
	return &NativeArchiveHandoff{state: &nativeArchiveHandoffState{
		active: true, completion: completion, stage: stage, preparedZIP: sink.preparedZIP,
	}}
}

func (handoff *NativeArchiveHandoff) Live() bool {
	if handoff == nil || handoff.state == nil {
		return false
	}
	handoff.state.mu.Lock()
	defer handoff.state.mu.Unlock()
	return handoff.state.active && handoff.state.completion != nil &&
		handoff.state.stage != nil
}

// Publish consumes the handoff and saves the authenticated ZIP to the original
// pinned target. Cleanup truth remains separate from publication durability.
func (handoff *NativeArchiveHandoff) Publish(ctx context.Context) (publication pcv3publication.Result, cleanupErr error) {
	completion, stage, ok := handoff.consume()
	if !ok {
		return nil, nil
	}
	defer func() {
		cleanupErr = errors.Join(completion.manifest.Close(), stage.Cleanup())
		if recovered := recover(); recovered != nil {
			fileops.RepanicWithCleanup(recovered, cleanupErr)
		}
	}()
	if completion.verifyRestored {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return stage.Publish(ctx), nil
}

// Extract consumes the handoff before effects and takes ownership of root.
// The same still-open stage descriptor is passed to the authenticated unpack
// gate and then cleaned on every return.
func (handoff *NativeArchiveHandoff) Extract(
	ctx context.Context,
	root *os.Root,
) *NativeArchiveResult {
	return handoff.ExtractWithReview(ctx, root, nil)
}

// ExtractWithReview approves a declared size budget using the held archive.
// It consumes the same one-shot authority and root as Extract.
func (handoff *NativeArchiveHandoff) ExtractWithReview(
	ctx context.Context,
	root *os.Root,
	review func(fileops.ZIPSummary) error,
) *NativeArchiveResult {
	completion, stage, ok := handoff.consume()
	if !ok {
		if root != nil {
			_ = root.Close()
		}
		return nil
	}
	result := &NativeArchiveResult{state: fileops.UnpackStateNotPublished}
	defer func() {
		if completion.manifest != nil {
			result.archiveSummary = completion.manifest.Summary()
			result.resourceLimited = completion.manifest.Close() != nil || result.resourceLimited
		}
		result.retainCleanupError(stage.Cleanup())
		if root != nil && root.Close() != nil {
			result.cleanupIncomplete = true
		}
		if recovered := recover(); recovered != nil {
			var cleanupErr error
			if result.cleanupIncomplete || result.cleanupDurabilityUncertain {
				cleanupErr = pcv3publication.ErrCleanupIncomplete
			}
			fileops.RepanicWithCleanup(recovered, cleanupErr)
		}
	}()
	if root == nil {
		return result
	}
	if ctx == nil {
		ctx = context.Background()
	}
	expectedRoot, err := root.Stat(".")
	if err != nil || expectedRoot == nil || !expectedRoot.IsDir() {
		return result
	}
	var unpack fileops.UnpackResult
	if handoff.state.preparedZIP {
		if kind, authenticated := completion.authenticatedPayloadKind(); authenticated && kind == PayloadKindRaw {
			unpack = unpackAuthenticatedZIPWithResult(ctx, stage.File(), root, expectedRoot, review)
		}
	} else {
		unpack = unpackAuthenticatedArchiveWithResult(ctx, completion, stage.File(), root, expectedRoot, review)
	}
	if unpack == nil {
		return result
	}
	result.state = unpack.State()
	result.resourceLimited = errors.Is(unpack, fileops.ErrZIPMetadataLimit)
	if errors.Is(unpack, fileops.ErrUnpackCleanupIncomplete) {
		result.cleanupIncomplete = true
	}
	if errors.Is(unpack, fileops.ErrUnpackCleanupDurabilityUncertain) {
		result.cleanupDurabilityUncertain = true
	}
	return result
}

// Close consumes the handoff without extraction and preserves both cleanup causes.
func (handoff *NativeArchiveHandoff) Close() error {
	completion, stage, ok := handoff.consume()
	if !ok {
		return nil
	}
	return errors.Join(completion.manifest.Close(), stage.Cleanup())
}

func (handoff *NativeArchiveHandoff) consume() (
	*normalCompletion,
	*pcv3publication.Stage,
	bool,
) {
	if handoff == nil || handoff.state == nil {
		return nil, nil, false
	}
	handoff.state.mu.Lock()
	defer handoff.state.mu.Unlock()
	if !handoff.state.active || handoff.state.completion == nil ||
		handoff.state.stage == nil {
		return nil, nil, false
	}
	handoff.state.active = false
	completion := handoff.state.completion
	stage := handoff.state.stage
	handoff.state.completion = nil
	handoff.state.stage = nil
	return completion, stage, true
}

// NativeReadResult is the closed operation-facing projection of the ordinary
// reader. It retains no raw error, path, source, credential, or callback.
type NativeReadResult struct {
	archiveSummary             fileops.ArchiveSummary
	outcome                    Outcome
	stage                      Stage
	code                       Code
	authenticatedComment       string
	publicationAttempted       bool
	publicationState           pcv3publication.State
	publicationStage           Stage
	publicationCode            pcv3publication.Code
	cleanupIncomplete          bool
	cleanupDurabilityUncertain bool
	callbackFailed             bool
	factorMismatch             FactorRequirements
	factorMismatchSupplied     uint16
	factorMismatchAvailable    bool
}

// ArchiveSummary carries no names, digests, or publication authority.
func (result *NativeReadResult) ArchiveSummary() fileops.ArchiveSummary {
	return result.archiveSummary
}

func (result *NativeReadResult) Outcome() Outcome {
	if result == nil {
		return 0
	}
	return result.outcome
}

func (result *NativeReadResult) Stage() Stage {
	if result == nil {
		return 0
	}
	return result.stage
}

func (result *NativeReadResult) Code() Code {
	if result == nil {
		return 0
	}
	return result.code
}

// AuthenticatedComment returns public metadata only after the normal reader
// has authenticated it. Failed and unauthenticated reads return an empty value.
func (result *NativeReadResult) AuthenticatedComment() string {
	if result == nil {
		return ""
	}
	return result.authenticatedComment
}

// FactorPolicyMismatch reports only a refused declared factor tuple, never a
// credential-content failure or authentication result.
func (result *NativeReadResult) FactorPolicyMismatch() (FactorRequirements, uint16, bool) {
	if result == nil || !result.factorMismatchAvailable || result.outcome != OutcomeOperationFailed ||
		result.stage != StageCredentialPolicy || result.code != CodeOperationFailed ||
		result.publicationAttempted || result.callbackFailed {
		return FactorRequirements{}, 0, false
	}
	return result.factorMismatch, result.factorMismatchSupplied, true
}

func (result *NativeReadResult) PublicationAttempted() bool {
	return result != nil && result.publicationAttempted
}

func (result *NativeReadResult) PublicationState() pcv3publication.State {
	if result == nil {
		return 0
	}
	return result.publicationState
}

func (result *NativeReadResult) PublicationStage() Stage {
	if result == nil {
		return StageNone
	}
	return result.publicationStage
}

func (result *NativeReadResult) PublicationCode() pcv3publication.Code {
	if result == nil {
		return 0
	}
	return result.publicationCode
}

func (result *NativeReadResult) CleanupIncomplete() bool {
	return result != nil && result.cleanupIncomplete
}

func (result *NativeReadResult) CleanupDurabilityUncertain() bool {
	return result != nil && result.cleanupDurabilityUncertain
}

func (result *NativeReadResult) CallbackFailed() bool {
	return result != nil && result.callbackFailed
}

// RunNativeRead enters the sole ordinary normal-volume reader with production
// credential composition and a private lazy publication sink. The stage is not
// created until factor validation and record authentication reach real output.
func RunNativeRead(
	ctx context.Context,
	request *NativeReadRequest,
	callback NativeReadCallback,
) *NativeReadResult {
	if request == nil {
		return nativeReadFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed)
	}
	source := request.Source
	sourceSize := request.SourceSize
	factors := request.Factors
	admitter := request.Admitter
	target := request.Target
	protected := append([]string(nil), request.Protected...)
	journalPrivateStage := request.JournalPrivateStage
	leasedPrivateStage := request.LeasedPrivateStage
	deferOutputVacancy := request.DeferOutputVacancy
	prepareArchive := request.PrepareArchive
	verifyRestored := request.VerifyRestored
	saveRecoveredZIP := request.SaveRecoveredZIP
	encryptedStream := request.EncryptedStream
	request.Source = nil
	request.SourceSize = 0
	request.Factors = nil
	request.Admitter = nil
	request.Target = ""
	request.JournalPrivateStage = false
	request.LeasedPrivateStage = false
	request.PrepareArchive = false
	request.VerifyRestored = false
	request.SaveRecoveredZIP = false
	request.DeferOutputVacancy = false
	request.EncryptedStream = false
	for index := range request.Protected {
		request.Protected[index] = ""
	}
	request.Protected = nil
	defer func() {
		closeNativeReadFactors(factors)
	}()

	if ctx == nil || source == nil || sourceSize < 0 || factors == nil ||
		target == "" || callback == nil || (encryptedStream && prepareArchive) ||
		saveRecoveredZIP && (prepareArchive || verifyRestored || deferOutputVacancy || encryptedStream) {
		closeNativeReadFactors(factors)
		factors = nil
		return nativeReadFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed)
	}
	if ctx.Err() != nil {
		closeNativeReadFactors(factors)
		factors = nil
		return nativeReadFailure(OutcomeOperationFailed, StageCancellation, CodeOperationFailed)
	}

	route, structure, err := Probe(source, sourceSize)
	if err != nil {
		closeNativeReadFactors(factors)
		factors = nil
		return nativeReadFailureFromError(err)
	}
	if route != RouteNormalPCV {
		closeNativeReadFactors(factors)
		factors = nil
		return nativeReadFailure(OutcomeUnsupportedRoutingPreKDF, StageRouting, CodeUnsupported)
	}
	if admitter == nil {
		closeNativeReadFactors(factors)
		factors = nil
		return nativeReadFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed)
	}

	sink := &nativeReadSink{
		target:              target,
		protected:           protected,
		journalPrivateStage: journalPrivateStage,
		leasedPrivateStage:  leasedPrivateStage,
		prepareArchive:      prepareArchive,
		verifyRestored:      verifyRestored,
		saveRecoveredZIP:    saveRecoveredZIP,
		deferOutputVacancy:  deferOutputVacancy,
		encryptedStream:     encryptedStream,
	}
	provider := &nativeCredentialProvider{readerCredentialProvider: readerCredentialProvider{
		factors:  factors,
		admitter: admitter,
	}}
	factors = nil
	return runNativeReadSession(
		ctx,
		source,
		sourceSize,
		structure,
		provider,
		sink,
		callback,
	)
}

// runNativeReadSession is the one adapter session shared by the production
// factor owner and frozen same-package codec fixtures. It contains the real
// output-disposition, callback lifetime, and stage-transfer logic.
func runNativeReadSession(
	ctx context.Context,
	source io.ReaderAt,
	sourceSize int64,
	structure Structure,
	provider capsuleCredentialProvider,
	sink *nativeReadSink,
	callback NativeReadCallback,
) (result *NativeReadResult) {
	if sink == nil || callback == nil {
		if closer, ok := provider.(capsuleCredentialProviderCloser); ok {
			closer.close()
		}
		return nativeReadFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed)
	}
	defer func() {
		panicValue := recover()
		sink.abortUncommitted()
		sink.snapshot(result)
		if panicValue != nil {
			var cleanupErr error
			if sink.cleanupIncomplete || sink.cleanupDurabilityUncertain {
				cleanupErr = pcv3publication.ErrCleanupIncomplete
			}
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
	}()
	if sink.encryptedStream {
		// A normal encoded volume is at least as large as its plaintext. This
		// finite bound avoids treating observed free space as a reservation.
		var physical uint64
		err := os.ErrInvalid
		if sourceSize >= 0 {
			physical, err = fileops.EncryptedSpoolPhysicalSize(uint64(sourceSize))
		}
		if err != nil {
			if closer, ok := provider.(capsuleCredentialProviderCloser); ok {
				closer.close()
			}
			return nativeReadFailure(OutcomeOperationFailed, StageOutputWrite, CodeOperationFailed)
		}
		sink.streamPhysicalLimit = physical
	}
	semantic, completion := readNormalVolumeWithProvider(
		ctx,
		source,
		sourceSize,
		structure,
		provider,
		sink,
	)
	result = nativeReadResultFromSemantic(semantic)
	if native, ok := provider.(*nativeCredentialProvider); ok && ctx.Err() == nil &&
		result.outcome == OutcomeOperationFailed && result.stage == StageCredentialPolicy {
		result.factorMismatch = native.factorMismatch
		result.factorMismatchSupplied = native.factorMismatchSupplied
		result.factorMismatchAvailable = native.factorMismatchAvailable
	}
	if semantic != nil {
		semantic.Close()
	}
	if completion == nil ||
		(result.outcome != OutcomeSuccess && result.outcome != OutcomeAuthenticatedDegraded) {
		sink.snapshot(result)
		return result
	}
	var outputErr error
	if sink.encryptedStream {
		outputErr = sink.ensureEncryptedOutput(ctx)
		if outputErr == nil {
			outputErr = sink.encryptedOutput.Seal()
		}
	} else {
		outputErr = sink.ensureStage()
	}
	if outputErr != nil {
		result.outcome = OutcomeOperationFailed
		result.stage = StageOutputWrite
		if ctx.Err() != nil {
			result.stage = StageCancellation
		}
		result.code = CodeOperationFailed
		sink.snapshot(result)
		return result
	}

	if sink.verifyRestored && completion.payloadKind != PayloadKindManifest {
		result.outcome, result.stage, result.code = OutcomeOperationFailed, StageMetadata, CodeOperationFailed
		result.authenticatedComment = ""
		return result
	}
	recoveredZIP := sink.saveRecoveredZIP && completion.recoveredZIP && result.outcome == OutcomeAuthenticatedDegraded
	if completion.payloadKind == PayloadKindManifest {
		if err := sink.verifyManifest(ctx, completion, result, recoveredZIP); err != nil {
			result.outcome, result.stage, result.code = OutcomeOperationFailed, StageOutputWrite, CodeOperationFailed
			result.authenticatedComment = ""
			if ctx.Err() != nil {
				result.stage = StageCancellation
			} else if errors.Is(err, fileops.ErrZIPMetadataLimit) {
				result.stage = StageResourceBudget
			}
			return result
		}
	}
	disposition := NativePayloadPublish
	if recoveredZIP {
		disposition = NativePayloadRecoveredZIP
	} else if sink.encryptedStream {
		disposition = NativePayloadStream
	} else if kind, authenticated := completion.authenticatedPayloadKind(); authenticated && result.outcome == OutcomeSuccess {
		if kind == PayloadKindArchive || kind == PayloadKindManifest {
			disposition = NativePayloadArchive
		} else if sink.prepareArchive {
			file := sink.stage.File()
			info, err := file.Stat()
			if err == nil && info.Mode().IsRegular() && info.Size() >= 0 {
				var reader *fileops.ZIPReader
				budget := fileops.NewZIPResourceBudget()
				pcv3resource.TraceZIPPhase("native-prepare")
				err = pcv3resource.AdmitZIPWorkingMemory(ctx, budget)
				if err == nil {
					reader, err = fileops.OpenZIPReader(file, info.Size(), fileops.ZIPReadOptions{
						Cancel: func() bool { return ctx.Err() != nil }, Budget: budget,
					})
				}
				if reader != nil {
					err = errors.Join(err, reader.Close())
				}
				if err == nil {
					sink.preparedZIP = true
					disposition = NativePayloadArchive
				}
			} else if err == nil {
				err = os.ErrInvalid
			}
			var pathErr *os.PathError
			if ctx.Err() != nil || errors.As(err, &pathErr) || errors.Is(err, os.ErrInvalid) ||
				errors.Is(err, fileops.ErrZIPMetadataLimit) {
				result.outcome, result.stage, result.code = OutcomeOperationFailed, StageOutputWrite, CodeOperationFailed
				if ctx.Err() != nil {
					result.stage = StageCancellation
				} else if errors.Is(err, fileops.ErrZIPMetadataLimit) {
					pcv3resource.TraceZIPPhase("native-prepare-limit")
					result.stage = StageResourceBudget
				}
				sink.abortUncommitted()
				sink.snapshot(result)
				return result
			}
		}
	}
	outputState := &nativeReadOutputState{
		active:      true,
		disposition: disposition,
		sink:        sink,
		completion:  completion,
	}
	output := &NativeReadOutput{state: outputState}
	var callbackErr error
	func() {
		defer func() {
			outputState.mu.Lock()
			defer outputState.mu.Unlock()
			outputState.active = false
			outputState.sink = nil
			outputState.completion = nil
		}()
		callbackErr = callback(output)
	}()
	if callbackErr != nil {
		result.callbackFailed = true
	}
	sink.abortUncommitted()
	sink.snapshot(result)
	return result
}

func closeNativeReadFactors(factors *pcv3credential.FactorRequest) {
	if factors != nil {
		_ = factors.Close()
	}
}

func nativeReadFailure(outcome Outcome, stage Stage, code Code) *NativeReadResult {
	return &NativeReadResult{outcome: outcome, stage: stage, code: code}
}

func nativeReadFailureFromError(err error) *NativeReadResult {
	var failure Failure
	if errors.As(err, &failure) {
		return nativeReadFailure(failure.Outcome(), failure.Stage(), failure.Code())
	}
	return nativeReadFailure(OutcomeOperationFailed, StageInputIO, CodeOperationFailed)
}

func nativeReadResultFromSemantic(semantic *normalReadResult) *NativeReadResult {
	if semantic == nil {
		return nativeReadFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed)
	}
	return &NativeReadResult{
		outcome:              semantic.Outcome(),
		stage:                semantic.Stage(),
		code:                 semantic.Code(),
		authenticatedComment: string(semantic.commentBytes()),
	}
}

type nativeReadSink struct {
	verifyRestored      bool
	saveRecoveredZIP    bool
	manifestStage       bool
	prefix              fileops.ManifestPrefix
	manifest            *fileops.VerifiedArchive
	target              string
	protected           []string
	journalPrivateStage bool
	leasedPrivateStage  bool
	prepareArchive      bool
	deferOutputVacancy  bool
	preparedZIP         bool
	encryptedStream     bool
	streamPhysicalLimit uint64
	encryptedOutput     *fileops.EncryptedSpool
	stage               *pcv3publication.Stage
	stageWriter         func(io.Writer) io.Writer
	nextRecord          uint64
	closed              bool

	publicationAttempted       bool
	publishCalled              bool
	publicationState           pcv3publication.State
	publicationStage           Stage
	publicationCode            pcv3publication.Code
	cleanupIncomplete          bool
	cleanupDurabilityUncertain bool
}

const nativeStreamReserveBytes uint64 = 64 << 20

func (sink *nativeReadSink) verifyManifest(ctx context.Context, completion *normalCompletion, result *NativeReadResult, recoveredZIP bool) error {
	kind, ok := completion.authenticatedPayloadKind()
	if !recoveredZIP && (!ok || kind != PayloadKindManifest || result.outcome != OutcomeSuccess) {
		return fileops.ErrInvalidArchiveManifest
	}
	budget := fileops.NewZIPResourceBudget()
	pcv3resource.TraceZIPPhase("native-manifest")
	if err := pcv3resource.AdmitZIPWorkingMemory(ctx, budget); err != nil {
		return errors.Join(fileops.ErrZIPMetadataLimit, err)
	}
	if sink.encryptedStream {
		summary, err := sink.encryptedOutput.VerifyArchive(ctx, budget)
		if err == nil {
			result.archiveSummary = summary
		}
		return err
	}
	if !sink.manifestStage || sink.stage == nil {
		return fileops.ErrInvalidArchiveManifest
	}
	verified, err := sink.prefix.Verify(ctx, sink.stage.File(), budget)
	if err != nil {
		return err
	}
	sink.manifest = verified
	result.archiveSummary = verified.Summary()
	return nil
}

func (sink *nativeReadSink) ensureEncryptedOutput(ctx context.Context) error {
	if sink == nil || sink.closed || !sink.encryptedStream || sink.streamPhysicalLimit == 0 || ctx == nil {
		return errors.New("pcv3: native encrypted output unavailable")
	}
	if sink.encryptedOutput != nil {
		return nil
	}
	available, err := diskspace.Available(filepath.Dir(sink.target))
	if err != nil {
		return err
	}
	if available < 0 || uint64(available) <= nativeStreamReserveBytes {
		return errors.New("pcv3: insufficient encrypted output space")
	}
	physicalLimit := min(sink.streamPhysicalLimit, uint64(available)-nativeStreamReserveBytes)
	owner, err := fileops.CreateEncryptedSpool(ctx, fileops.EncryptedSpoolOptions{
		NearPath: sink.target, MaxPhysicalBytes: physicalLimit, Cancel: func() bool { return ctx.Err() != nil },
	})
	if err != nil {
		if errors.Is(err, fileops.ErrEncryptedSpoolCleanupIncomplete) {
			sink.cleanupIncomplete = true
		}
		return err
	}
	available, err = diskspace.AvailableFile(owner.File())
	if err == nil && (available < 0 || uint64(available) < physicalLimit+nativeStreamReserveBytes) {
		err = errors.New("pcv3: insufficient pinned encrypted output space")
	}
	if err != nil {
		cleanupErr := owner.Close()
		if cleanupErr != nil {
			sink.cleanupIncomplete = true
		}
		return errors.Join(err, cleanupErr)
	}
	sink.encryptedOutput = owner
	return nil
}

func (sink *nativeReadSink) ensureStage() error {
	if sink == nil || sink.closed {
		return errors.New("pcv3: native output unavailable")
	}
	if sink.stage != nil {
		return nil
	}
	var stage *pcv3publication.Stage
	var err error
	if sink.deferOutputVacancy {
		stage, err = pcv3publication.CreateWithDeferredVacancy(sink.target, sink.protected)
	} else {
		stage, err = pcv3publication.Create(sink.target, sink.protected, pcv3publication.PolicyNoReplace)
	}
	if err == nil && sink.leasedPrivateStage {
		if journalErr := stage.PersistLeasedCleanupJournal(); journalErr != nil {
			err = errors.Join(journalErr, pcv3publication.ErrCleanupIncomplete, stage.Cleanup())
			stage = nil
		}
	}
	if err == nil && sink.journalPrivateStage {
		if journalErr := stage.PersistCleanupJournal(); journalErr != nil {
			err = errors.Join(
				journalErr,
				pcv3publication.ErrCleanupIncomplete,
				stage.Cleanup(),
			)
			stage = nil
		}
	}
	if err != nil {
		if sink.publicationAttempted {
			sink.retainPublicationError(err)
		} else if errors.Is(err, pcv3publication.ErrCleanupIncomplete) || errors.Is(err, pcv3publication.ErrCleanupDurabilityUncertain) {
			sink.retainCleanupError(err)
		}
		return err
	}
	sink.stage = stage
	return nil
}

func (sink *nativeReadSink) writeVerifiedRecord(
	ctx context.Context,
	index uint64,
	plaintext []byte,
) error {
	if sink == nil || sink.closed || ctx == nil || index != sink.nextRecord {
		return errors.New("pcv3: native output write refused")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var destination io.Writer
	if sink.encryptedStream {
		if err := sink.ensureEncryptedOutput(ctx); err != nil {
			return err
		}
		destination = sink.encryptedOutput
	} else {
		if err := sink.ensureStage(); err != nil {
			return err
		}
		file := sink.stage.File()
		if file == nil {
			return errors.New("pcv3: native output stage unavailable")
		}
		destination = file
	}
	if sink.stageWriter != nil {
		destination = sink.stageWriter(destination)
		if destination == nil {
			return errors.New("pcv3: native output stage writer unavailable")
		}
	}
	if sink.manifestStage {
		plaintext = sink.prefix.Body(plaintext)
	}
	for len(plaintext) != 0 {
		written, err := destination.Write(plaintext)
		if written < 0 || written > len(plaintext) {
			return errors.New("pcv3: native output writer contract violated")
		}
		plaintext = plaintext[written:]
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrNoProgress
		}
	}
	sink.nextRecord++
	return nil
}

func (sink *nativeReadSink) publish(ctx context.Context) pcv3publication.Result {
	if !sink.beginPublication() {
		return nil
	}
	publication := sink.stage.Publish(ctx)
	sink.retainPublication(publication)
	return publication
}

func (sink *nativeReadSink) publishRetained(
	ctx context.Context,
) *pcv3publication.RetainedFile {
	if !sink.beginPublication() {
		return nil
	}
	publication, retained := sink.stage.PublishRetained(ctx)
	sink.retainPublication(publication)
	if retained != nil {
		sink.retainCleanupError(sink.stage.Cleanup())
		sink.stage = nil
	}
	return retained
}

func (sink *nativeReadSink) beginPublication() bool {
	if sink == nil || sink.closed || sink.publishCalled {
		return false
	}
	sink.publishCalled = true
	sink.publicationAttempted = true
	if err := sink.ensureStage(); err != nil {
		return false
	}
	return true
}

func (sink *nativeReadSink) takeArchiveStage() *pcv3publication.Stage {
	if sink == nil || sink.closed || sink.publishCalled || sink.stage == nil {
		return nil
	}
	stage := sink.stage
	sink.stage = nil
	return stage
}

// nativeCredentialProvider pins the caller's already-declared factor mode,
// order mode, and count to the structurally admitted capsule tuple before the
// credential package reaches admission. The credential package remains the
// sole owner of shape validation, keyfile reads/order/digests, duplicate
// detection, canonicalization, policy validation, and factor cleanup.
type nativeCredentialProvider struct {
	readerCredentialProvider
	factorMismatch          FactorRequirements
	factorMismatchSupplied  uint16
	factorMismatchAvailable bool
}

func (provider *nativeCredentialProvider) withCredential(
	ctx context.Context,
	tuple credentialTuple,
	callback func(capsuleCredentialAccess) error,
) error {
	mode, keyfileMode, ok := credentialRecoveryModes(tuple.credentialMode, tuple.keyfileMode)
	if provider == nil || provider.factors == nil || provider.admitter == nil || callback == nil || ctx == nil || !ok {
		return &capsuleAuthError{stage: StageCredentialPolicy}
	}
	if ctx.Err() != nil {
		return &capsuleAuthError{stage: StageCancellation}
	}
	if provider.factors.Mode != mode || provider.factors.KeyfileMode != keyfileMode ||
		len(provider.factors.Keyfiles) != int(tuple.keyfileCount) {
		if nativeDeclaredFactorShape(provider.factors) {
			requirements, valid := factorRequirements(tuple.credentialMode, tuple.keyfileMode, tuple.keyfileCount)
			if valid {
				provider.factorMismatch = requirements
				provider.factorMismatchSupplied = uint16(len(provider.factors.Keyfiles)) //nolint:gosec // Guarded by MaxKeyfiles in nativeDeclaredFactorShape.
				provider.factorMismatchAvailable = true
			}
		}
		return &capsuleAuthError{stage: StageCredentialPolicy}
	}
	return provider.readerCredentialProvider.withCredential(ctx, tuple, callback)
}

// Only declared scalar shape is inspected here. Credential readers, contents,
// duplicate detection and normalization remain owned by pcv3credential.
func nativeDeclaredFactorShape(factors *pcv3credential.FactorRequest) bool {
	if factors == nil || len(factors.Keyfiles) > pcv3credential.MaxKeyfiles || len(factors.Password) > 1<<20 {
		return false
	}
	for _, reader := range factors.Keyfiles {
		if reader == nil {
			return false
		}
	}
	switch factors.Mode {
	case pcv3credential.CredentialModePasswordOnly:
		return factors.ExpectedPolicy == pcv3credential.FactorPolicyPasswordOnly && len(factors.Password) > 0 &&
			factors.KeyfileMode == pcv3credential.KeyfileModeNone && len(factors.Keyfiles) == 0
	case pcv3credential.CredentialModeKeyfilesOnly:
		if factors.ExpectedPolicy != pcv3credential.FactorPolicyKeyfilesOnly || len(factors.Password) != 0 {
			return false
		}
	case pcv3credential.CredentialModePasswordAndKeyfiles:
		if factors.ExpectedPolicy != pcv3credential.FactorPolicyPasswordAndKeyfiles || len(factors.Password) == 0 {
			return false
		}
	default:
		return false
	}
	return len(factors.Keyfiles) > 0 && (factors.KeyfileMode == pcv3credential.KeyfileModeOrdered ||
		factors.KeyfileMode == pcv3credential.KeyfileModeUnordered)
}

func (sink *nativeReadSink) abortUncommitted() {
	if sink == nil || sink.closed {
		return
	}
	sink.closed = true
	sink.prefix.Close()
	if sink.manifest != nil {
		if sink.manifest.Close() != nil {
			sink.cleanupIncomplete = true
		}
		sink.manifest = nil
	}
	if sink.encryptedOutput != nil {
		if sink.encryptedOutput.Close() != nil {
			sink.cleanupIncomplete = true
		}
		sink.encryptedOutput = nil
	}
	if sink.stage != nil {
		sink.retainCleanupError(sink.stage.Cleanup())
		sink.stage = nil
	}
	for index := range sink.protected {
		sink.protected[index] = ""
	}
	sink.protected = nil
	sink.target = ""
	sink.journalPrivateStage = false
	sink.leasedPrivateStage = false
	sink.encryptedStream = false
	sink.streamPhysicalLimit = 0
	sink.stageWriter = nil
}

func (sink *nativeReadSink) retainPublication(publication pcv3publication.Result) {
	if sink == nil || publication == nil {
		return
	}
	sink.publicationState = publication.State()
	sink.publicationStage = publication.Stage()
	sink.publicationCode = publication.Code()
}

func (sink *nativeReadSink) retainPublicationError(err error) {
	var publication pcv3publication.Result
	if errors.As(err, &publication) {
		sink.retainPublication(publication)
	}
	if errors.Is(err, pcv3publication.ErrCleanupIncomplete) || errors.Is(err, pcv3publication.ErrCleanupDurabilityUncertain) {
		sink.retainCleanupError(err)
	}
}

func nativeCleanupFacts(err error) (incomplete, uncertain bool) {
	uncertain = errors.Is(err, pcv3publication.ErrCleanupDurabilityUncertain)
	incomplete = err != nil && (errors.Is(err, pcv3publication.ErrCleanupIncomplete) || !uncertain)
	return incomplete, uncertain
}

func (sink *nativeReadSink) retainCleanupError(err error) {
	incomplete, uncertain := nativeCleanupFacts(err)
	sink.cleanupIncomplete = sink.cleanupIncomplete || incomplete
	sink.cleanupDurabilityUncertain = sink.cleanupDurabilityUncertain || uncertain
}

func (sink *nativeReadSink) snapshot(result *NativeReadResult) {
	if sink == nil || result == nil {
		return
	}
	result.publicationAttempted = sink.publicationAttempted
	result.publicationState = sink.publicationState
	result.publicationStage = sink.publicationStage
	result.publicationCode = sink.publicationCode
	result.cleanupIncomplete = sink.cleanupIncomplete
	result.cleanupDurabilityUncertain = sink.cleanupDurabilityUncertain
}
