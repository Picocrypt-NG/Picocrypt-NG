// Package pcv3operation owns the single native PCV3 operation boundary.
package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3recovery"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
)

// Mode is a closed explicit operation route. Its zero value never infers a
// format, recovery policy, or writer operation.
type Mode uint8

const (
	ModeReadNormal Mode = iota + 1
	ModeReadD1
	ModeRecoverNormal
	ModeRecoverD1
	ModeForceNormal
	ModeForceD1
	ModeForceUnverifiedNormal
	ModeForceUnverifiedD1
)

// PhysicalRole is the exact physical input authorized for unverified Force.
// Capsule and D1 roles are deliberately distinct values.
type PhysicalRole uint8

const (
	RoleNone PhysicalRole = iota
	RolePrimary
	RoleBackup
	RoleD1Front
	RoleD1Tail
)

// StatusCode is a stable, non-sensitive progress concept.
type StatusCode uint8

const (
	StatusCheckingRequest StatusCode = iota + 1
	StatusCheckingFactors
	StatusCheckingResources
	StatusDerivingKey
	StatusAuthenticating
	StatusRecovering
	StatusPreparingArtifact
	StatusPublishing
	StatusConfirmingDurability
	StatusEncrypting
	StatusSplitting
	StatusPreparingInput
)

// Status carries only a closed code and bounded numeric arguments.
type Status struct {
	code     StatusCode
	args     [maxResultArgs]uint64
	argCount uint8
}

// InputPreparationStatus projects trusted input-staging progress into bounded
// presentation data. It grants no result or filesystem authority.
func InputPreparationStatus(processed, total uint64) Status {
	return Status{code: StatusPreparingInput, args: [maxResultArgs]uint64{min(processed, total), total}, argCount: 2}
}

func (status Status) Code() StatusCode { return status.code }

func (status Status) Args() []uint64 {
	if status.argCount == 0 {
		return nil
	}
	args := make([]uint64, status.argCount)
	copy(args, status.args[:status.argCount])
	return args
}

// Reporter is operation-owned after Run begins; callers must not reuse it.
type Reporter func(Status) error

// ConsentRequest identifies one exact unverified operation and the complete
// closed set of physical roles that may be selected while its callback is
// live. No role is preselected or serializable in Request.
type ConsentRequest struct {
	mode      Mode
	roles     [2]PhysicalRole
	roleCount uint8
}

func (request ConsentRequest) Mode() Mode { return request.mode }

func (request ConsentRequest) AllowedRoles() []PhysicalRole {
	if request.roleCount == 0 || int(request.roleCount) > len(request.roles) {
		return nil
	}
	roles := make([]PhysicalRole, request.roleCount)
	copy(roles, request.roles[:request.roleCount])
	return roles
}

// ConsentAction selects one role from ConsentRequest. It is live only during
// its Consent callback and is one-shot, including an invalid selection.
type ConsentAction func(PhysicalRole) error

// Consent must invoke the supplied action synchronously or while the callback
// remains live. Returning without invocation is a refusal.
type Consent func(ConsentRequest, ConsentAction) error

var (
	ErrConsentExpired          = errors.New("pcv3 operation: consent expired")
	ErrConsentRole             = errors.New("pcv3 operation: consent role refused")
	errReporterCallback        = errors.New("pcv3 operation: reporter callback failed")
	errNativeOutputUnavailable = errors.New("pcv3 operation: native output unavailable")
)

// Request transfers its mutable factors, already-opened source, reporter, and
// consent callback to Run. Native callers must establish the source
// descriptor's no-follow provenance before transfer; a bare *os.File cannot
// re-prove it here. Request intentionally carries no resource authority,
// admission policy, factor identity, digest, snapshot callback, or writer
// capability.
type Request struct {
	Mode Mode
	// D1SuiteHint selects only the cipher suite for explicitly unverified D1
	// physical recovery when its hidden suite cannot be authenticated.
	D1SuiteHint Suite
	Source      *os.File
	SplitBase   string
	Factors     *pcv3credential.FactorRequest
	Target      string
	Protected   []string
	Reporter    Reporter
	Consent     Consent
}

// ExecutionOptions selects internal output custody and crash cleanup without
// expanding Request or its serializable frontend contract. The zero value
// preserves Run.
type ExecutionOptions struct {
	// VerifyRestored requires an authenticated manifest and a tree destination.
	VerifyRestored      bool
	RetainDurableOutput bool
	// EncryptedStream retains a sealed, one-shot stdout transport without
	// filesystem publication. It is incompatible with archive follow-ups.
	EncryptedStream     bool
	JournalPrivateStage bool
	// LinuxDesktopCleanup recovers only the selected destination parent and uses
	// leased journals there. DesktopProtectedFiles are borrowed original inputs;
	// their owner must keep them open until this operation returns.
	LinuxDesktopCleanup   bool
	DesktopProtectedFiles []*os.File
	ArchiveAction         ArchiveAction
	// DeferOutputVacancy permits staging when an authenticated archive may be
	// extracted elsewhere. Ordinary file publication still requires a vacant target.
	DeferOutputVacancy bool
	// ArchiveReview approves the declared extraction budget after authentication.
	// It is valid only with ArchiveExtract or ArchiveExtractSameLevel.
	ArchiveReview func(context.Context, ArchiveSummary) error
}

func preparesArchive(action ArchiveAction) bool {
	return action == ArchivePrepare || action == ArchiveExtract || action == ArchiveExtractSameLevel
}

func (options ExecutionOptions) savesRecoveredArchive(mode Mode) bool {
	if options.VerifyRestored || options.DeferOutputVacancy || options.EncryptedStream || options.RetainDurableOutput {
		return false
	}
	switch mode {
	case ModeReadNormal:
		return options.ArchiveAction == ArchiveSave
	case ModeReadD1, ModeRecoverNormal, ModeRecoverD1:
		return options.ArchiveAction == ArchiveDefault || options.ArchiveAction == ArchiveSave
	default:
		return false
	}
}

func (Request) String() string { return "pcv3operation.Request([REDACTED])" }

func (Request) GoString() string { return "pcv3operation.Request([REDACTED])" }

// operationSeams is the sole admission substitution point. It is unreachable
// outside this package; production binds the native platform implementation.
type operationSeams struct {
	admitter pcv3credential.Admitter
}

type reportingAdmitter struct {
	owner *operationOwner
	next  pcv3credential.Admitter
}

func (admitter reportingAdmitter) AdmitKDF(
	ctx context.Context,
	profile pcv3credential.KDFProfile,
) (pcv3credential.KDFAdmission, error) {
	if admitter.owner == nil || admitter.next == nil ||
		!admitter.owner.report(StatusCheckingResources) {
		return pcv3credential.KDFAdmissionDenied, errReporterCallback
	}
	decision, cause, err := pcv3resource.AdmitKDFWithCause(ctx, admitter.next, profile)
	admitter.owner.resourceCause = cause
	if err != nil {
		admitter.owner.resourceDiagnostic = DiagnosticResourceUnknown
	} else {
		admitter.owner.resourceDiagnostic = resourceDiagnosticForAdmission(decision)
	}
	if err != nil || decision != pcv3credential.KDFAdmissionGranted {
		return decision, err
	}
	if !admitter.owner.report(StatusDerivingKey) {
		return pcv3credential.KDFAdmissionDenied, errReporterCallback
	}
	return decision, nil
}

// ReportKDFWorkspaceFailure records a post-admission failure. A failed
// release does not establish that physical memory was insufficient.
func (admitter reportingAdmitter) ReportKDFWorkspaceFailure(releaseUnconfirmed bool) {
	admitter.owner.resourceDiagnostic = DiagnosticResourceUnknown
	if releaseUnconfirmed {
		admitter.owner.workspaceReleaseFailed = true
		admitter.owner.resourceCause = pcv3resource.CauseWorkspaceRelease
	}
}

func resourceDiagnosticForAdmission(admission pcv3credential.KDFAdmission) Diagnostic {
	switch admission {
	case pcv3credential.KDFAdmissionGranted:
		return DiagnosticNone
	case pcv3credential.KDFAdmissionDeniedInsufficient:
		return DiagnosticResourceInsufficient
	default:
		return DiagnosticResourceUnknown
	}
}

// Run takes ownership immediately and executes one explicit operation route.
func Run(ctx context.Context, request *Request) *Result {
	return RunWithOptions(ctx, request, ExecutionOptions{})
}

// RunWithOptions executes the same operation runner with optional retained
// output and private-stage crash-cleanup custody.
func RunWithOptions(
	ctx context.Context,
	request *Request,
	options ExecutionOptions,
) *Result {
	return runWithSeamsAndOptions(ctx, request, operationSeams{
		admitter: pcv3resource.NewPlatformAdmitter(),
	}, options)
}

func runWithSeamsAndOptions(
	ctx context.Context,
	request *Request,
	seams operationSeams,
	options ExecutionOptions,
) (result *Result) {
	owner := takeOperationRequest(request)
	// Retain only a sequential cleanup observation across takeFactors. Native
	// readers own and consume the credentials; flattened errors cannot erase
	// a keyfile close failure recorded by that same factor owner.
	factorCleanup := owner.factors
	var archivePlan *archiveReadPlan
	var desktopProtected []*os.File
	defer func() {
		if recovered := recover(); recovered != nil {
			var cleanupErr error
			if panicCleanupIncomplete(recovered) {
				cleanupErr = pcv3publication.ErrCleanupIncomplete
			}
			cleanupErr = errors.Join(cleanupErr, cleanupOutputExact(result))
			cleanupErr = errors.Join(cleanupErr, cleanupArchiveExact(result))
			result = closedFailure(
				pcv3.OutcomeOperationFailed,
				pcv3.StageCredentialPolicy,
				pcv3.CodeOperationFailed,
				DiagnosticCallbackPanic,
			)
			result.appendCleanupError(cleanupErr)
		}
		result = finalizeOperationResult(ctx, result, owner, factorCleanup, archivePlan, desktopProtected)
	}()

	if !validMode(owner.mode) {
		return closedFailure(
			pcv3.OutcomeUnsupportedRoutingPreKDF,
			pcv3.StageRouting,
			pcv3.CodeUnsupported,
			DiagnosticRoutingRefusal,
		)
	}
	if ctx == nil || owner.source == nil || owner.factors == nil ||
		owner.target == "" || !owner.validProtected() || !owner.validRoleAndConsent() ||
		(owner.d1SuiteHint != 0 && (owner.mode != ModeForceUnverifiedD1 ||
			(owner.d1SuiteHint != SuiteStandard && owner.d1SuiteHint != SuiteParanoid))) ||
		options.ArchiveAction > ArchiveExtractSameLevel ||
		(options.VerifyRestored && (options.EncryptedStream || options.RetainDurableOutput ||
			options.ArchiveAction == ArchiveSave || owner.mode != ModeReadNormal && owner.mode != ModeReadD1 ||
			owner.mode == ModeReadD1 && !preparesArchive(options.ArchiveAction))) ||
		(options.DeferOutputVacancy && (owner.mode != ModeReadNormal || options.EncryptedStream ||
			options.RetainDurableOutput || options.ArchiveAction != ArchiveDefault)) ||
		(options.ArchiveReview != nil && options.ArchiveAction != ArchiveExtract && options.ArchiveAction != ArchiveExtractSameLevel) ||
		(options.LinuxDesktopCleanup && options.JournalPrivateStage) ||
		(options.EncryptedStream && (options.RetainDurableOutput || options.ArchiveAction != ArchiveDefault)) ||
		(options.ArchiveAction != ArchiveDefault && (options.RetainDurableOutput ||
			(owner.mode != ModeReadNormal && owner.mode != ModeReadD1))) {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCredentialPolicy,
			pcv3.CodeOperationFailed,
			DiagnosticInvalidRequest,
		)
	}
	if ctx.Err() != nil {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCancellation,
			pcv3.CodeOperationFailed,
			DiagnosticCancellation,
		)
	}
	if options.LinuxDesktopCleanup && linuxDesktopCleanupSupported() {
		protected := append([]string(nil), owner.protected...)
		if owner.splitBase != "" {
			count, _, err := fileops.CountChunksWithCancel(owner.splitBase, func() bool { return ctx.Err() != nil })
			if err != nil {
				return desktopCleanupFailure()
			}
			for index := range count {
				protected = append(protected, fmt.Sprintf("%s.%d", owner.splitBase, index))
			}
		}
		var cleanupErr error
		desktopProtected, cleanupErr = prepareDesktopOperationCleanup(owner.target, owner.source, owner.factors, protected, options.DesktopProtectedFiles)
		if cleanupErr != nil {
			return desktopCleanupFailure()
		}
	}
	var archiveErr error
	archivePlan, archiveErr = newArchiveReadPlan(options.ArchiveAction, owner.target)
	if archiveErr != nil {
		return archiveNoOutput(DiagnosticInvalidRequest, errors.Is(archiveErr, pcv3publication.ErrCleanupIncomplete))
	}
	if archivePlan != nil {
		archivePlan.review = options.ArchiveReview
	}
	if owner.splitBase != "" {
		if err := owner.prepareSplitInput(ctx); err != nil {
			stage := pcv3.StageInputIO
			diagnostic := DiagnosticCoreFailure
			if ctx.Err() != nil {
				stage = pcv3.StageCancellation
				diagnostic = DiagnosticCancellation
			}
			return closedFailure(
				pcv3.OutcomeOperationFailed,
				stage,
				pcv3.CodeOperationFailed,
				diagnostic,
			)
		}
	}
	info, err := owner.source.Stat()
	if err != nil || info == nil || !info.Mode().IsRegular() || info.Size() < 0 {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageInputIO,
			pcv3.CodeOperationFailed,
			DiagnosticCoreFailure,
		)
	}
	if !owner.report(StatusCheckingRequest) {
		return owner.reportFailure()
	}
	if !owner.report(StatusCheckingFactors) {
		return owner.reportFailure()
	}
	seams.admitter = reportingAdmitter{owner: owner, next: seams.admitter}

	switch owner.mode {
	case ModeReadNormal:
		result = runNormalRead(ctx, owner, info.Size(), seams, options)
	case ModeReadD1, ModeRecoverD1:
		result = runRecovery(ctx, owner, info.Size(), seams, options, true, pcv3.RecoveryModeNormalV3, nil)
	case ModeRecoverNormal:
		result = runRecovery(ctx, owner, info.Size(), seams, options, false, pcv3.RecoveryModeNormalV3, nil)
	case ModeForceNormal:
		result = runRecovery(ctx, owner, info.Size(), seams, options, false, pcv3.RecoveryModeForce, nil)
	case ModeForceD1:
		result = runRecovery(ctx, owner, info.Size(), seams, options, true, pcv3.RecoveryModeForce, nil)
	case ModeForceUnverifiedNormal:
		result = runUnverified(ctx, owner, info.Size(), seams, options, false)
	case ModeForceUnverifiedD1:
		result = runUnverified(ctx, owner, info.Size(), seams, options, true)
	default:
		return closedFailure(
			pcv3.OutcomeUnsupportedRoutingPreKDF,
			pcv3.StageRouting,
			pcv3.CodeUnsupported,
			DiagnosticRoutingRefusal,
		)
	}
	result = archivePlan.apply(ctx, result)
	if result != nil && !result.hasActiveArchiveFollowUp() {
		result.finishArchive(result.archive)
	}
	return result
}

// finalizeOperationResult releases operation inputs before a result escapes.
func finalizeOperationResult(
	ctx context.Context,
	result *Result,
	owner *operationOwner,
	factorCleanup *pcv3credential.FactorRequest,
	archivePlan *archiveReadPlan,
	desktopProtected []*os.File,
) *Result {
	result.retainRestartCause(owner.resourceCause)
	cleanupIncomplete := owner.close()
	for _, file := range desktopProtected {
		cleanupIncomplete = safeCloseSource(file) || cleanupIncomplete
	}
	if factorCleanup.CleanupIncomplete() {
		cleanupIncomplete = true
	}
	if archivePlan.close() {
		cleanupIncomplete = true
	}
	if cleanupIncomplete || owner.workspaceReleaseFailed {
		if result == nil {
			result = closedFailure(
				pcv3.OutcomeOperationFailed,
				pcv3.StageCredentialPolicy,
				pcv3.CodeOperationFailed,
				DiagnosticCoreFailure,
			)
		}
		// Only a wiped KDF reservation can be independent of the retained
		// ciphertext. Never mask a second cleanup failure during readback.
		result.workspaceCleanupOnly = owner.workspaceReleaseFailed && !cleanupIncomplete &&
			!result.hasWarning(WarningCleanupIncomplete) && !result.hasWarning(WarningCleanupDurabilityUncertain) &&
			result.encryptedOutput == nil
		result.appendWarning(WarningCleanupIncomplete)
	}
	if result != nil && result.encryptedOutput != nil &&
		(result.hasWarning(WarningCleanupIncomplete) || (ctx != nil && ctx.Err() != nil)) {
		failEncryptedOutput(ctx, result)
	}
	if result != nil && result.archiveFollowUp != nil && result.ArchiveFollowUp() == nil {
		result.appendCleanupError(cleanupArchiveExact(result))
	}
	if result != nil && result.stage == pcv3.StageCancellation && result.diagnostic == DiagnosticNone {
		result.diagnostic = DiagnosticCancellation
	}
	if result != nil && result.diagnostic == DiagnosticCancellation && ctx != nil {
		result.cancellationDeadline = errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	return result
}

func validMode(mode Mode) bool {
	switch mode {
	case ModeReadNormal, ModeReadD1, ModeRecoverNormal, ModeRecoverD1,
		ModeForceNormal, ModeForceD1, ModeForceUnverifiedNormal,
		ModeForceUnverifiedD1:
		return true
	default:
		return false
	}
}

func runNormalRead(
	ctx context.Context,
	owner *operationOwner,
	sourceSize int64,
	seams operationSeams,
	options ExecutionOptions,
) (result *Result) {
	if !owner.report(StatusAuthenticating) {
		return owner.reportFailure()
	}
	request := &pcv3.NativeReadRequest{
		VerifyRestored:      options.VerifyRestored,
		SaveRecoveredZIP:    options.savesRecoveredArchive(owner.mode),
		Source:              owner.source,
		SourceSize:          sourceSize,
		Factors:             owner.takeFactors(),
		Admitter:            seams.admitter,
		Target:              owner.target,
		Protected:           owner.outputProtected(),
		JournalPrivateStage: options.JournalPrivateStage,
		LeasedPrivateStage:  options.LinuxDesktopCleanup && linuxDesktopCleanupSupported(),
		PrepareArchive:      preparesArchive(options.ArchiveAction),
		DeferOutputVacancy:  options.DeferOutputVacancy,
		EncryptedStream:     options.EncryptedStream,
	}
	var archive *pcv3.NativeArchiveHandoff
	var retainedOutput *pcv3publication.RetainedFile
	var encryptedOutput *fileops.EncryptedSpool
	defer func() {
		if recovered := recover(); recovered != nil {
			cleanupErr := cleanupRetainedExact(&retainedOutput)
			if encryptedOutput != nil && encryptedOutput.Close() != nil {
				cleanupErr = errors.Join(cleanupErr, pcv3publication.ErrCleanupIncomplete)
			}
			cleanupErr = errors.Join(cleanupErr, cleanupOutputExact(result))
			if archive != nil {
				cleanupErr = errors.Join(cleanupErr, archive.Close())
			}
			fileops.RepanicWithCleanup(recovered, cleanupErr)
		}
	}()
	nativeResult := pcv3.RunNativeRead(
		ctx,
		request,
		func(output *pcv3.NativeReadOutput) error {
			switch output.Disposition() {
			case pcv3.NativePayloadStream:
				encryptedOutput = output.TakeEncryptedStream()
				if encryptedOutput == nil {
					return errNativeOutputUnavailable
				}
			case pcv3.NativePayloadPublish:
				if options.RetainDurableOutput {
					retainedOutput = output.PublishRetained(ctx)
					if retainedOutput == nil {
						return errNativeOutputUnavailable
					}
				} else if output.Publish(ctx) == nil {
					return errNativeOutputUnavailable
				}
			case pcv3.NativePayloadArchive:
				archive = output.Archive()
				if archive == nil {
					return errNativeOutputUnavailable
				}
			case pcv3.NativePayloadRecoveredZIP:
				if output.PublishRecoveredZIP(ctx) == nil {
					return errNativeOutputUnavailable
				}
			default:
				return errNativeOutputUnavailable
			}
			return nil
		},
	)
	if encryptedOutput != nil {
		result = resultFromNativeRead(nativeResult)
		adoptEncryptedOutput(ctx, result, encryptedOutput)
		encryptedOutput = nil
		return owner.finishReportedResult(result)
	}
	result = owner.finishReportedResult(resultFromNativeRead(nativeResult))
	if owner.reporterFailed || owner.reporterPanicked {
		result.appendCleanupError(cleanupRetainedExact(&retainedOutput))
		if archive != nil {
			result.appendCleanupError(archive.Close())
		}
		return result
	}
	if retainedOutput != nil {
		followUp := newOutputFollowUp(retainedOutput)
		if followUp != nil && result.publicationAttempted &&
			result.publicationState == pcv3publication.StatePublishedDurable &&
			(result.outcome == pcv3.OutcomeSuccess ||
				result.outcome == pcv3.OutcomeAuthenticatedDegraded) && archive == nil {
			result.outputFollowUp = followUp
			retainedOutput = nil
			return result
		}
		result.appendCleanupError(cleanupRetainedExact(&retainedOutput))
		return result
	}
	if archive == nil {
		return result
	}
	followUp := newArchiveFollowUp(archive, result.AuthenticatedComment(), result.archive)
	if followUp != nil && result.outcome == pcv3.OutcomeSuccess &&
		result.stage == pcv3.StageNone && result.code == pcv3.CodeSuccess &&
		!result.publicationAttempted && result.warningCount == 0 {
		result.archiveFollowUp = followUp
		return result
	}
	result.appendCleanupError(archive.Close())
	return result
}

func runRecovery(
	ctx context.Context,
	owner *operationOwner,
	sourceSize int64,
	seams operationSeams,
	options ExecutionOptions,
	d1 bool,
	mode pcv3.RecoveryMode,
	d1Role *pcv3.D1BootstrapRole,
) *Result {
	if !owner.report(StatusRecovering) {
		return owner.reportFailure()
	}
	request := &pcv3recovery.Request{
		D1SuiteHint: owner.d1SuiteHint,
		Source:      owner.source,
		SourceSize:  sourceSize,
		Factors:     owner.takeFactors(),
		Admitter:    seams.admitter,
		Mode:        mode,
		Target:      owner.target,
		Protected:   owner.outputProtected(),
	}
	defer func() {
		if request.Factors != nil {
			_ = request.Factors.Close()
			request.Factors = nil
		}
	}()
	var recoveryResult *pcv3recovery.Result
	recoveryOptions := pcv3recovery.ExecutionOptions{
		VerifyRestored:      options.VerifyRestored,
		SaveRecoveredZIP:    options.savesRecoveredArchive(owner.mode),
		OrdinaryD1Read:      owner.mode == ModeReadD1,
		RetainDurableOutput: options.RetainDurableOutput,
		EncryptedStream:     options.EncryptedStream,
		JournalPrivateStage: options.JournalPrivateStage,
		LeasedPrivateStage:  options.LinuxDesktopCleanup && linuxDesktopCleanupSupported(),
		PrepareArchive:      preparesArchive(options.ArchiveAction),
	}
	if d1Role != nil {
		recoveryResult = pcv3recovery.RunD1UnverifiedWithOptions(
			ctx, request, *d1Role, recoveryOptions,
		)
	} else if d1 {
		recoveryResult = pcv3recovery.RunD1WithOptions(ctx, request, recoveryOptions)
	} else {
		recoveryResult = pcv3recovery.RunWithOptions(ctx, request, recoveryOptions)
	}
	result := resultFromRecovery(ctx, recoveryResult)
	if recoveryResult != nil && recoveryResult.D1ProfileRequired() && !result.publicationAttempted &&
		result.outcome == pcv3.OutcomeOperationFailed && result.stage != pcv3.StageCancellation {
		result.outcome, result.stage, result.code = pcv3.OutcomeOperationFailed, pcv3.StageD1Bootstrap, pcv3.CodeOperationFailed
		result.diagnostic = DiagnosticD1ProfileRequired
	}
	return owner.finishReportedResult(result)
}

type consentWindow struct {
	mu      sync.Mutex
	cond    *sync.Cond
	expired atomic.Bool
	used    bool
	running bool
	run     func(PhysicalRole) *Result
	result  *Result
}

func runUnverified(
	ctx context.Context,
	owner *operationOwner,
	sourceSize int64,
	seams operationSeams,
	options ExecutionOptions,
	d1 bool,
) *Result {
	window := &consentWindow{}
	window.cond = sync.NewCond(&window.mu)
	window.run = func(role PhysicalRole) *Result {
		if d1 {
			d1Role := d1Role(role)
			return runRecovery(
				ctx,
				owner,
				sourceSize,
				seams,
				options,
				true,
				pcv3.RecoveryModeForceUnverified,
				&d1Role,
			)
		}
		if !owner.report(StatusRecovering) {
			return owner.reportFailure()
		}
		request := &pcv3recovery.Request{
			Source:       owner.source,
			SourceSize:   sourceSize,
			Factors:      owner.takeFactors(),
			Admitter:     seams.admitter,
			Mode:         pcv3.RecoveryModeForceUnverified,
			SelectedRole: capsuleRole(role),
			Target:       owner.target,
			Protected:    owner.outputProtected(),
		}
		defer func() {
			if request.Factors != nil {
				_ = request.Factors.Close()
				request.Factors = nil
			}
		}()
		return owner.finishReportedResult(resultFromRecovery(ctx, pcv3recovery.RunWithOptions(
			ctx,
			request,
			pcv3recovery.ExecutionOptions{
				RetainDurableOutput: options.RetainDurableOutput,
				EncryptedStream:     options.EncryptedStream,
				JournalPrivateStage: options.JournalPrivateStage,
				LeasedPrivateStage:  options.LinuxDesktopCleanup && linuxDesktopCleanupSupported(),
			},
		)))
	}
	consentRequest := consentRequestForMode(owner.mode)
	action := ConsentAction(func(role PhysicalRole) error {
		if window.expired.Load() {
			return ErrConsentExpired
		}
		window.mu.Lock()
		if window.expired.Load() || window.used || window.run == nil {
			window.mu.Unlock()
			return ErrConsentExpired
		}
		window.used = true
		run := window.run
		window.run = nil
		if !consentRequest.allows(role) {
			window.mu.Unlock()
			return ErrConsentRole
		}
		window.running = true
		window.mu.Unlock()

		result := runConsentOperation(func() *Result { return run(role) })
		window.mu.Lock()
		window.result = result
		window.running = false
		window.cond.Broadcast()
		window.mu.Unlock()
		return nil
	})

	var callbackErr error
	callbackPanicked := false
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				callbackPanicked = true
			}
		}()
		callbackErr = owner.consent(consentRequest, action)
	}()
	owner.consent = nil
	window.expired.Store(true)

	window.mu.Lock()
	window.run = nil
	for window.running {
		window.cond.Wait()
	}
	result := window.result
	window.result = nil
	window.mu.Unlock()
	if result != nil {
		if callbackErr != nil || callbackPanicked {
			result.appendWarning(WarningCallbackFailure)
			if callbackPanicked {
				result.diagnostic = DiagnosticCallbackPanic
			} else {
				result.diagnostic = DiagnosticCallbackFailure
			}
		}
		return result
	}
	if callbackPanicked {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCredentialPolicy,
			pcv3.CodeOperationFailed,
			DiagnosticCallbackPanic,
		)
	}
	if callbackErr != nil {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCredentialPolicy,
			pcv3.CodeOperationFailed,
			DiagnosticCallbackFailure,
		)
	}
	if ctx.Err() != nil {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCancellation,
			pcv3.CodeOperationFailed,
			DiagnosticCancellation,
		)
	}
	return closedFailure(
		pcv3.OutcomeOperationFailed,
		pcv3.StageCredentialPolicy,
		pcv3.CodeOperationFailed,
		DiagnosticCredentialPolicy,
	)
}

func consentRequestForMode(mode Mode) ConsentRequest {
	request := ConsentRequest{mode: mode, roleCount: 2}
	switch mode {
	case ModeForceUnverifiedNormal:
		request.roles = [2]PhysicalRole{RolePrimary, RoleBackup}
	case ModeForceUnverifiedD1:
		request.roles = [2]PhysicalRole{RoleD1Front, RoleD1Tail}
	default:
		return ConsentRequest{}
	}
	return request
}

func (request ConsentRequest) allows(role PhysicalRole) bool {
	if request.roleCount == 0 || int(request.roleCount) > len(request.roles) {
		return false
	}
	for _, allowed := range request.roles[:request.roleCount] {
		if role == allowed {
			return true
		}
	}
	return false
}

func runConsentOperation(run func() *Result) (result *Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = closedFailure(
				pcv3.OutcomeOperationFailed,
				pcv3.StageCredentialPolicy,
				pcv3.CodeOperationFailed,
				DiagnosticCallbackPanic,
			)
			if panicCleanupIncomplete(recovered) {
				result.appendWarning(WarningCleanupIncomplete)
			}
		}
	}()
	return run()
}

func panicCleanupIncomplete(recovered any) bool {
	if fileops.PanicCleanupIncomplete(recovered) {
		return true
	}
	err, ok := recovered.(error)
	return ok && (errors.Is(err, pcv3publication.ErrCleanupIncomplete) || errors.Is(err, pcv3publication.ErrCleanupDurabilityUncertain))
}

func capsuleRole(role PhysicalRole) pcv3.CapsuleRole {
	if role == RoleBackup {
		return pcv3.CapsuleRoleBackup
	}
	return pcv3.CapsuleRolePrimary
}

func d1Role(role PhysicalRole) pcv3.D1BootstrapRole {
	if role == RoleD1Tail {
		return pcv3.D1BootstrapTail
	}
	return pcv3.D1BootstrapFront
}

func resultFromNativeRead(native *pcv3.NativeReadResult) *Result {
	if native == nil {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCredentialPolicy,
			pcv3.CodeOperationFailed,
			DiagnosticCoreFailure,
		)
	}
	diagnostic := DiagnosticNone
	requirements, supplied, mismatch := native.FactorPolicyMismatch()
	if mismatch {
		diagnostic = DiagnosticCredentialPolicy
	}
	if native.Stage() == pcv3.StageResourceBudget {
		diagnostic = DiagnosticResourceLimit
	}
	if native.CallbackFailed() {
		diagnostic = DiagnosticCallbackFailure
	}
	result := newResult(resultData{
		outcome:              native.Outcome(),
		stage:                native.Stage(),
		code:                 native.Code(),
		publicationAttempted: native.PublicationAttempted(),
		publicationState:     native.PublicationState(),
		publicationStage:     native.PublicationStage(),
		publicationCode:      native.PublicationCode(),
		diagnostic:           diagnostic,
	})
	result.authenticatedComment = native.AuthenticatedComment()
	result.archive = native.ArchiveSummary()
	if diagnostic == DiagnosticCredentialPolicy && mismatch {
		result.credentialMismatch = requirements
		result.credentialMismatchSupplied = supplied
		result.credentialMismatchAvailable = true
	}
	if native.CleanupIncomplete() {
		result.appendWarning(WarningCleanupIncomplete)
	}
	if native.CleanupDurabilityUncertain() {
		result.WithCleanupDurabilityWarning()
	}
	if native.CallbackFailed() {
		result.appendWarning(WarningCallbackFailure)
	}
	return result
}

func resultFromRecovery(ctx context.Context, recovery *pcv3recovery.Result) (result *Result) {
	var retained *pcv3publication.RetainedFile
	var archive *pcv3recovery.ArchiveHandoff
	defer func() {
		if recovered := recover(); recovered != nil {
			cleanupErr := errors.Join(cleanupRetainedExact(&retained), cleanupOutputExact(result))
			if archive != nil {
				cleanupErr = errors.Join(cleanupErr, archive.Close())
			}
			cleanupErr = errors.Join(cleanupErr, cleanupArchiveExact(result))
			fileops.RepanicWithCleanup(recovered, cleanupErr)
		}
	}()
	if recovery == nil {
		return closedFailure(
			pcv3.OutcomeOperationFailed,
			pcv3.StageCredentialPolicy,
			pcv3.CodeOperationFailed,
			DiagnosticCoreFailure,
		)
	}
	result = newResult(resultData{
		outcome:               recovery.Outcome(),
		stage:                 recovery.Stage(),
		code:                  recovery.Code(),
		forceProvenance:       recovery.ForceProvenance(),
		d1BootstrapProvenance: recovery.D1BootstrapProvenance(),
		detailStage:           recovery.DetailStage(),
		publicationAttempted:  recovery.PublicationAttempted(),
		publicationState:      recovery.PublicationState(),
		publicationStage:      recovery.PublicationStage(),
		publicationCode:       recovery.PublicationCode(),
	})
	if recovery.Stage() == pcv3.StageResourceBudget {
		result.diagnostic = DiagnosticResourceLimit
	}
	result.authenticatedComment = recovery.AuthenticatedComment()
	result.archive = recovery.ArchiveSummary()
	if errors.Is(recovery, pcv3publication.ErrCleanupIncomplete) {
		result.appendWarning(WarningCleanupIncomplete)
	}
	if errors.Is(recovery, pcv3publication.ErrCleanupDurabilityUncertain) {
		result.WithCleanupDurabilityWarning()
	}
	result.artifactInspection = recovery.ArtifactInspection()
	if encrypted := recovery.TakeEncryptedStream(); encrypted != nil {
		adoptEncryptedOutput(ctx, result, encrypted)
		return result
	}
	archive = recovery.TakeArchiveHandoff()
	if archive != nil {
		followUp := newArchiveFollowUp(archive, result.AuthenticatedComment(), result.archive)
		if followUp != nil && result.outcome == pcv3.OutcomeSuccess &&
			result.stage == pcv3.StageNone && result.code == pcv3.CodeSuccess &&
			!result.publicationAttempted && result.warningCount == 0 {
			result.archiveFollowUp = followUp
			archive = nil
			return result
		}
		result.appendCleanupError(archive.Close())
		archive = nil
	}
	retained = recovery.TakeRetainedOutput()
	if retained != nil {
		followUp := newOutputFollowUp(retained)
		if followUp == nil {
			result.appendCleanupError(cleanupRetainedExact(&retained))
			return result
		}
		result.outputFollowUp = followUp
		retained = nil
		if result.OutputFollowUp() == nil {
			cleanupErr := cleanupOutputExact(result)
			result.outputFollowUp = nil
			result.appendCleanupError(cleanupErr)
		}
	}
	return result
}

func closedFailure(
	outcome pcv3.Outcome,
	stage pcv3.Stage,
	code pcv3.Code,
	diagnostic Diagnostic,
) *Result {
	return newResult(resultData{
		outcome:    outcome,
		stage:      stage,
		code:       code,
		diagnostic: diagnostic,
	})
}

type operationOwner struct {
	mode                   Mode
	d1SuiteHint            Suite
	source                 *os.File
	splitBase              string
	splitStage             *fileops.StagedFile
	factors                *pcv3credential.FactorRequest
	target                 string
	protected              []string
	reporter               Reporter
	consent                Consent
	reporterFailed         bool
	reporterPanicked       bool
	resourceDiagnostic     Diagnostic
	resourceCause          pcv3resource.Cause
	workspaceReleaseFailed bool
	closed                 bool
}

func takeOperationRequest(request *Request) *operationOwner {
	owner := &operationOwner{}
	if request == nil {
		return owner
	}
	owner.mode = request.Mode
	owner.d1SuiteHint = request.D1SuiteHint
	owner.source = request.Source
	owner.splitBase = request.SplitBase
	owner.factors = request.Factors
	owner.target = request.Target
	owner.protected = append([]string(nil), request.Protected...)
	owner.reporter = request.Reporter
	owner.consent = request.Consent

	request.Mode = 0
	request.D1SuiteHint = 0
	request.Source = nil
	request.SplitBase = ""
	request.Factors = nil
	request.Target = ""
	for index := range request.Protected {
		request.Protected[index] = ""
	}
	request.Protected = nil
	request.Reporter = nil
	request.Consent = nil
	return owner
}

func (owner *operationOwner) takeFactors() *pcv3credential.FactorRequest {
	if owner == nil {
		return nil
	}
	factors := owner.factors
	owner.factors = nil
	return factors
}

func (owner *operationOwner) validProtected() bool {
	if owner == nil {
		return false
	}
	for _, path := range owner.protected {
		if path == "" {
			return false
		}
	}
	return true
}

func (owner *operationOwner) validRoleAndConsent() bool {
	if owner == nil {
		return false
	}
	switch owner.mode {
	case ModeForceUnverifiedNormal:
		return owner.consent != nil
	case ModeForceUnverifiedD1:
		return owner.consent != nil
	default:
		return owner.consent == nil
	}
}

func (owner *operationOwner) outputProtected() []string {
	if owner == nil {
		return nil
	}
	protected := append([]string(nil), owner.protected...)
	if owner.source != nil && owner.source.Name() != "" {
		protected = append(protected, owner.source.Name())
	}
	return protected
}

func (owner *operationOwner) report(code StatusCode, args ...uint64) (ok bool) {
	if owner == nil || owner.reporterFailed || owner.reporterPanicked {
		return false
	}
	if owner.reporter == nil {
		return true
	}
	reporter := owner.reporter
	var callbackErr error
	defer func() {
		if recovered := recover(); recovered != nil {
			owner.reporterPanicked = true
			owner.reporter = nil
			ok = false
		}
	}()
	status := Status{code: code}
	if len(args) > len(status.args) {
		owner.reporterFailed = true
		owner.reporter = nil
		return false
	}
	for _, arg := range args {
		status.args[status.argCount] = arg
		status.argCount++
	}
	callbackErr = reporter(status)
	if callbackErr != nil {
		owner.reporterFailed = true
		owner.reporter = nil
		return false
	}
	return true
}

func (owner *operationOwner) reportFailure() *Result {
	diagnostic := DiagnosticCallbackFailure
	if owner != nil && owner.reporterPanicked {
		diagnostic = DiagnosticCallbackPanic
	}
	result := closedFailure(
		pcv3.OutcomeOperationFailed,
		pcv3.StageCredentialPolicy,
		pcv3.CodeOperationFailed,
		diagnostic,
	)
	result.appendWarning(WarningCallbackFailure)
	return result
}

func (owner *operationOwner) finishReportedResult(result *Result) *Result {
	if owner == nil {
		return result
	}
	if owner.reporterFailed || owner.reporterPanicked {
		failure := owner.reportFailure()
		failure.appendCleanupError(cleanupOutputExact(result))
		failure.appendCleanupError(cleanupArchiveExact(result))
		return failure
	}
	if result != nil && owner.resourceDiagnostic != DiagnosticNone &&
		result.outcome == pcv3.OutcomeOperationFailed &&
		result.stage == pcv3.StageCredentialPolicy && !result.publicationAttempted {
		result.diagnostic = owner.resourceDiagnostic
		result.resourceCause = owner.resourceCause
	}
	return result
}

func (owner *operationOwner) close() bool {
	if owner == nil || owner.closed {
		return false
	}
	owner.closed = true
	failed := safeCloseFactors(owner.factors)
	owner.factors = nil
	if safeCloseSource(owner.source) {
		failed = true
	}
	owner.source = nil
	if owner.splitStage != nil && owner.splitStage.Cleanup() != nil {
		failed = true
	}
	owner.splitStage = nil
	owner.reporter = nil
	owner.consent = nil
	owner.resourceDiagnostic = DiagnosticNone
	owner.resourceCause = pcv3resource.CauseNone
	owner.mode = 0
	owner.d1SuiteHint = 0
	owner.splitBase = ""
	owner.target = ""
	for index := range owner.protected {
		owner.protected[index] = ""
	}
	owner.protected = nil
	return failed
}

func safeCloseFactors(factors *pcv3credential.FactorRequest) (failed bool) {
	if factors == nil {
		return false
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			failed = true
		}
	}()
	closeErr := factors.Close()
	return closeErr != nil || factors.CleanupIncomplete()
}

func safeCloseSource(source *os.File) (failed bool) {
	if source == nil {
		return false
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			failed = true
		}
	}()
	return source.Close() != nil
}
