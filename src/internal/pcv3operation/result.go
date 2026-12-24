package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3recovery"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
)

const (
	maxResultArgs     = 4
	maxResultWarnings = 8
)

// CompletionClass is derived from the closed semantic, publication, warning,
// and live-capability tuple. It is not an independent success flag.
type CompletionClass uint8

const (
	CompletionUnknown CompletionClass = iota
	CompletionRefused
	CompletionNoOutput
	CompletionClean
	CompletionWarning
	CompletionArchivePending
	CompletionDurabilityUncertain
	CompletionPublicationIndeterminate
	CompletionStreamPending
)

// Warning is a bounded, non-sensitive operation warning.
type Warning uint8

const (
	WarningAuthenticatedDegraded Warning = iota + 1
	WarningForcePartial
	WarningForceUnverified
	WarningDurabilityUncertain
	WarningPublicationIndeterminate
	WarningCleanupIncomplete
	WarningCallbackFailure
	WarningCleanupDurabilityUncertain
	WarningArchiveSubset
	WarningArchiveMetadata
	WarningArchiveReadback
)

// Diagnostic is a fixed, non-sensitive diagnostic class. Raw errors, paths,
// credentials, and callback text are never retained by Result.
type Diagnostic uint8

const (
	DiagnosticNone Diagnostic = iota
	DiagnosticInvalidRequest
	DiagnosticRoutingRefusal
	DiagnosticCredentialPolicy
	DiagnosticCancellation
	DiagnosticCoreFailure
	DiagnosticCallbackFailure
	DiagnosticCallbackPanic
	diagnosticReserved
	DiagnosticResourceBusy
	DiagnosticResourceInsufficient
	DiagnosticResourceUnknown
	DiagnosticResourceLimit
	DiagnosticD1ProfileRequired
)

// ErrInvalidPresentation rejects a malformed authority-free result snapshot.
// It deliberately carries no field value or caller-controlled text.
var ErrInvalidPresentation = errors.New("pcv3 operation: invalid presentation")

// PresentationSpec contains only closed, non-sensitive result axes. It cannot
// carry paths, callbacks, errors, credentials, or operation capabilities.
// ArchivePending describes a nonterminal state; it grants no archive authority.
type PresentationSpec struct {
	Outcome               pcv3.Outcome
	Stage                 pcv3.Stage
	Code                  pcv3.Code
	ForceProvenance       pcv3.ForceProvenance
	D1BootstrapProvenance pcv3.D1BootstrapProvenance
	DetailStage           pcv3.Stage
	PublicationAttempted  bool
	PublicationState      pcv3publication.State
	PublicationStage      pcv3.Stage
	PublicationCode       pcv3publication.Code
	Args                  []uint64
	Warnings              []Warning
	Diagnostic            Diagnostic
	ArchivePending        bool
	StreamState           StreamState
}

// Presentation is an authority-free, defensively owned result snapshot for
// native surfaces. Its zero value is an unknown completion and grants nothing.
type Presentation struct {
	archive               fileops.ArchiveSummary
	outcome               pcv3.Outcome
	stage                 pcv3.Stage
	code                  pcv3.Code
	forceProvenance       pcv3.ForceProvenance
	d1BootstrapProvenance pcv3.D1BootstrapProvenance
	detailStage           pcv3.Stage
	publicationAttempted  bool
	publicationState      pcv3publication.State
	publicationStage      pcv3.Stage
	publicationCode       pcv3publication.Code
	args                  [maxResultArgs]uint64
	argCount              uint8
	warnings              [maxResultWarnings]Warning
	warningCount          uint8
	diagnostic            Diagnostic
	archivePending        bool
	streamState           StreamState
}

// NewPresentation validates and owns one authority-free presentation tuple.
func NewPresentation(spec PresentationSpec) (Presentation, error) {
	if len(spec.Args) > maxResultArgs || len(spec.Warnings) > maxResultWarnings ||
		!validWarningSlice(spec.Warnings) {
		return Presentation{}, ErrInvalidPresentation
	}
	result := newResult(resultData{
		outcome:               spec.Outcome,
		stage:                 spec.Stage,
		code:                  spec.Code,
		forceProvenance:       spec.ForceProvenance,
		d1BootstrapProvenance: spec.D1BootstrapProvenance,
		detailStage:           spec.DetailStage,
		publicationAttempted:  spec.PublicationAttempted,
		publicationState:      spec.PublicationState,
		publicationStage:      spec.PublicationStage,
		publicationCode:       spec.PublicationCode,
		args:                  spec.Args,
		warnings:              spec.Warnings,
		diagnostic:            spec.Diagnostic,
	})
	presentation := presentationFromResult(result, spec.ArchivePending)
	presentation.streamState = spec.StreamState
	if presentation.CompletionClass() == CompletionUnknown {
		return Presentation{}, ErrInvalidPresentation
	}
	return presentation, nil
}

func validWarningSlice(warnings []Warning) bool {
	var seen [WarningArchiveReadback + 1]bool
	for _, warning := range warnings {
		if warning < WarningAuthenticatedDegraded || warning > WarningArchiveReadback ||
			seen[warning] {
			return false
		}
		seen[warning] = true
	}
	return true
}

// archiveFollowUpState is implemented only by operation-owned, Go-minted
// follow-up state.
type archiveFollowUpState interface {
	live() bool
	extract(context.Context, *os.Root, func(ArchiveSummary) error) *Result
	close() *Result
}

// ArchiveFollowUp is an opaque operation-scoped capability. A zero value has
// no authority. Its effect methods are introduced with the archive lifecycle.
type ArchiveFollowUp struct {
	state archiveFollowUpState
}

// Result is the closed native operation result. Semantic and publication
// truth remain independent; completion is computed rather than stored.
type Result struct {
	archive                     fileops.ArchiveSummary
	cancellationDeadline        bool
	writeOutput                 bool
	writeLifecycleComplete      bool
	splitOutputUncertain        bool
	outcome                     pcv3.Outcome
	stage                       pcv3.Stage
	code                        pcv3.Code
	authenticatedComment        string
	credentialMismatch          FactorRequirements
	credentialMismatchSupplied  uint16
	credentialMismatchAvailable bool
	forceProvenance             pcv3.ForceProvenance
	d1BootstrapProvenance       pcv3.D1BootstrapProvenance
	detailStage                 pcv3.Stage
	publicationAttempted        bool
	publicationState            pcv3publication.State
	publicationStage            pcv3.Stage
	publicationCode             pcv3publication.Code
	args                        [maxResultArgs]uint64
	argCount                    uint8
	warnings                    [maxResultWarnings]Warning
	warningCount                uint8
	diagnostic                  Diagnostic
	resourceCause               pcv3resource.Cause
	workspaceCleanupOnly        bool
	archiveFollowUp             *ArchiveFollowUp
	outputFollowUp              *OutputFollowUp
	encryptedOutput             *EncryptedOutput
	artifactInspection          *pcv3recovery.ArtifactInspection
}

type resultData struct {
	outcome               pcv3.Outcome
	stage                 pcv3.Stage
	code                  pcv3.Code
	forceProvenance       pcv3.ForceProvenance
	d1BootstrapProvenance pcv3.D1BootstrapProvenance
	detailStage           pcv3.Stage
	publicationAttempted  bool
	publicationState      pcv3publication.State
	publicationStage      pcv3.Stage
	publicationCode       pcv3publication.Code
	args                  []uint64
	warnings              []Warning
	diagnostic            Diagnostic
}

func newResult(data resultData) *Result {
	result := &Result{
		outcome:               data.outcome,
		stage:                 data.stage,
		code:                  data.code,
		forceProvenance:       data.forceProvenance,
		d1BootstrapProvenance: data.d1BootstrapProvenance,
		detailStage:           data.detailStage,
		publicationAttempted:  data.publicationAttempted,
		publicationState:      data.publicationState,
		publicationStage:      data.publicationStage,
		publicationCode:       data.publicationCode,
		diagnostic:            data.diagnostic,
	}
	for _, arg := range data.args {
		result.appendArg(arg)
	}
	for _, warning := range data.warnings {
		result.appendWarning(warning)
	}
	switch result.outcome {
	case pcv3.OutcomeAuthenticatedDegraded:
		result.appendWarning(WarningAuthenticatedDegraded)
	case pcv3.OutcomeForcePartial:
		result.appendWarning(WarningForcePartial)
	case pcv3.OutcomeForceUnverified:
		result.appendWarning(WarningForceUnverified)
	}
	switch result.publicationState {
	case pcv3publication.StatePublishedDurabilityUncertain:
		result.appendWarning(WarningDurabilityUncertain)
	case pcv3publication.StatePublicationIndeterminate:
		result.appendWarning(WarningPublicationIndeterminate)
	}
	return result
}

func (result *Result) appendArg(arg uint64) {
	if result == nil || int(result.argCount) >= len(result.args) {
		return
	}
	result.args[result.argCount] = arg
	result.argCount++
}

func (result *Result) appendWarning(warning Warning) {
	if result == nil || warning == 0 {
		return
	}
	for index := range result.warningCount {
		if result.warnings[index] == warning {
			return
		}
	}
	if int(result.warningCount) >= len(result.warnings) {
		return
	}
	result.warnings[result.warningCount] = warning
	result.warningCount++
}

func (result *Result) Outcome() pcv3.Outcome {
	if result == nil {
		return 0
	}
	return result.outcome
}

func (result *Result) Stage() pcv3.Stage {
	if result == nil {
		return 0
	}
	return result.stage
}

func (result *Result) Code() pcv3.Code {
	if result == nil {
		return 0
	}
	return result.code
}

// AuthenticatedComment returns public PCV3 metadata released by the reader
// only after successful authentication. It is deliberately absent from the
// authority-free Presentation snapshot.
func (result *Result) AuthenticatedComment() string {
	if result == nil {
		return ""
	}
	return result.authenticatedComment
}

// CredentialPolicyMismatch is non-authoritative detail for the exact retained
// Normal tuple refusal. Other diagnostics and presentation snapshots cannot
// release or reconstruct it.
func (result *Result) CredentialPolicyMismatch() (FactorRequirements, uint16, bool) {
	if result == nil || !result.credentialMismatchAvailable || result.diagnostic != DiagnosticCredentialPolicy ||
		result.outcome != pcv3.OutcomeOperationFailed || result.stage != pcv3.StageCredentialPolicy ||
		result.code != pcv3.CodeOperationFailed || result.publicationAttempted {
		return FactorRequirements{}, 0, false
	}
	return result.credentialMismatch, result.credentialMismatchSupplied, true
}

func (result *Result) ForceProvenance() pcv3.ForceProvenance {
	if result == nil {
		return pcv3.ForceProvenanceNone
	}
	return result.forceProvenance
}

func (result *Result) D1BootstrapProvenance() pcv3.D1BootstrapProvenance {
	if result == nil {
		return pcv3.D1BootstrapProvenanceNone
	}
	return result.d1BootstrapProvenance
}

func (result *Result) DetailStage() pcv3.Stage {
	if result == nil {
		return pcv3.StageNone
	}
	return result.detailStage
}

func (result *Result) PublicationAttempted() bool {
	return result != nil && result.publicationAttempted
}

func (result *Result) PublicationState() pcv3publication.State {
	if result == nil {
		return 0
	}
	return result.publicationState
}

func (result *Result) PublicationStage() pcv3.Stage {
	if result == nil {
		return pcv3.StageNone
	}
	return result.publicationStage
}

func (result *Result) PublicationCode() pcv3publication.Code {
	if result == nil {
		return 0
	}
	return result.publicationCode
}

func (result *Result) Args() []uint64 {
	if result == nil || result.argCount == 0 {
		return nil
	}
	args := make([]uint64, result.argCount)
	copy(args, result.args[:result.argCount])
	return args
}

func (result *Result) Warnings() []Warning {
	if result == nil || result.warningCount == 0 {
		return nil
	}
	warnings := make([]Warning, result.warningCount)
	copy(warnings, result.warnings[:result.warningCount])
	return warnings
}

func (result *Result) Diagnostic() Diagnostic {
	if result == nil {
		return DiagnosticNone
	}
	return result.diagnostic
}

// The restart requirement survives cancellation and a failed archive readback.
// It never grants permission to split, publish or delete anything.
func (result *Result) retainRestartCause(cause pcv3resource.Cause) {
	if result != nil && terminalResourceCause(result.stage, cause) == pcv3resource.CauseWorkspaceRelease {
		result.resourceCause = pcv3resource.CauseWorkspaceRelease
	}
}

// ResourceCause returns the path-free support code for a refusal or required restart.
func (result *Result) ResourceCause() string {
	if result == nil || (result.resourceCause != pcv3resource.CauseWorkspaceRelease &&
		result.diagnostic != DiagnosticResourceUnknown &&
		result.diagnostic != DiagnosticResourceInsufficient) {
		return ""
	}
	return result.resourceCause.String()
}

// Presentation returns a detached snapshot. A live archive is represented
// only as a non-authoritative pending axis; its follow-up remains on Result.
func (result *Result) Presentation() Presentation {
	return presentationFromResult(result, result.hasActiveArchiveFollowUp())
}

// ArchiveSummary reports only aggregate counts, never member names or hashes.
func (result *Result) ArchiveSummary() fileops.ArchiveSummary {
	if result == nil {
		return fileops.ArchiveSummary{}
	}
	return result.archive
}

// IsWriteOutput reports that the operation created an encrypted output.
func (result *Result) IsWriteOutput() bool { return result != nil && result.writeOutput }

func (presentation Presentation) ArchiveSummary() fileops.ArchiveSummary { return presentation.archive }

// A pending archive is a one-shot capability. Keep its confirmation data
// separate until an action consumes it. Presentation warnings cannot mint or
// revoke a still-required handoff.
func (result *Result) finishArchive(summary fileops.ArchiveSummary) {
	result.archive = summary
	if summary.Subset {
		result.appendWarning(WarningArchiveSubset)
	}
	if summary.MetadataDifferences > 0 {
		result.appendWarning(WarningArchiveMetadata)
	}
	if summary.Readback != fileops.ReadbackNotRequested && summary.Readback != fileops.ReadbackMatch {
		result.appendWarning(WarningArchiveReadback)
	}
}

// ArtifactInspection returns only immutable, path-free metadata minted by the
// recovery core for a durably published Force artifact. It grants no file,
// save, delete, or plaintext authority and is deliberately absent from
// Presentation.
func (result *Result) ArtifactInspection() *pcv3recovery.ArtifactInspection {
	if result == nil || !result.publicationAttempted ||
		result.publicationState != pcv3publication.StatePublishedDurable ||
		(result.outcome != pcv3.OutcomeForcePartial &&
			result.outcome != pcv3.OutcomeForceUnverified) {
		return nil
	}
	return result.artifactInspection
}

func presentationFromResult(result *Result, archivePending bool) Presentation {
	if result == nil {
		return Presentation{}
	}
	return Presentation{
		archive:               result.archive,
		outcome:               result.outcome,
		stage:                 result.stage,
		code:                  result.code,
		forceProvenance:       result.forceProvenance,
		d1BootstrapProvenance: result.d1BootstrapProvenance,
		detailStage:           result.detailStage,
		publicationAttempted:  result.publicationAttempted,
		publicationState:      result.publicationState,
		publicationStage:      result.publicationStage,
		publicationCode:       result.publicationCode,
		args:                  result.args,
		argCount:              result.argCount,
		warnings:              result.warnings,
		warningCount:          result.warningCount,
		diagnostic:            result.diagnostic,
		archivePending:        archivePending,
		streamState:           result.encryptedOutput.State(),
	}
}

func (presentation Presentation) Outcome() pcv3.Outcome { return presentation.outcome }

func (presentation Presentation) Stage() pcv3.Stage { return presentation.stage }

func (presentation Presentation) Code() pcv3.Code { return presentation.code }

func (presentation Presentation) ForceProvenance() pcv3.ForceProvenance {
	return presentation.forceProvenance
}

func (presentation Presentation) D1BootstrapProvenance() pcv3.D1BootstrapProvenance {
	return presentation.d1BootstrapProvenance
}

func (presentation Presentation) DetailStage() pcv3.Stage { return presentation.detailStage }

func (presentation Presentation) PublicationAttempted() bool {
	return presentation.publicationAttempted
}

func (presentation Presentation) PublicationState() pcv3publication.State {
	return presentation.publicationState
}

func (presentation Presentation) PublicationStage() pcv3.Stage {
	return presentation.publicationStage
}

func (presentation Presentation) PublicationCode() pcv3publication.Code {
	return presentation.publicationCode
}

func (presentation Presentation) Args() []uint64 {
	if presentation.argCount == 0 || int(presentation.argCount) > len(presentation.args) {
		return nil
	}
	args := make([]uint64, presentation.argCount)
	copy(args, presentation.args[:presentation.argCount])
	return args
}

func (presentation Presentation) Warnings() []Warning {
	if presentation.warningCount == 0 ||
		int(presentation.warningCount) > len(presentation.warnings) {
		return nil
	}
	warnings := make([]Warning, presentation.warningCount)
	copy(warnings, presentation.warnings[:presentation.warningCount])
	return warnings
}

func (presentation Presentation) Diagnostic() Diagnostic { return presentation.diagnostic }

// ArchivePending reports presentation state only. It is never permission to
// extract or close an archive; those effects require Result.ArchiveFollowUp.
func (presentation Presentation) ArchivePending() bool { return presentation.archivePending }

// ArchiveFollowUp returns authority only for the exact live, fully
// authenticated, not-yet-published archive tuple.
func (result *Result) ArchiveFollowUp() *ArchiveFollowUp {
	if !result.hasLiveArchiveFollowUp() {
		return nil
	}
	return result.archiveFollowUp
}

// OutputFollowUp returns authority only for an exact live retained output with
// durable publication, or ciphertext with an uncertain directory barrier. Only
// this live capability permits retry after a failed ciphertext SaveTo;
// presentation cannot mint or restore it. Uncertain writes never permit source
// deletion.
func (result *Result) OutputFollowUp() *OutputFollowUp {
	if !result.hasLiveOutputFollowUp() {
		return nil
	}
	return result.outputFollowUp
}

func (result *Result) hasActiveArchiveFollowUp() bool {
	return result != nil && result.archiveFollowUp != nil &&
		result.archiveFollowUp.state != nil && result.archiveFollowUp.state.live()
}

func (result *Result) hasLiveArchiveFollowUp() bool {
	return result.hasActiveArchiveFollowUp() &&
		result.CompletionClass() == CompletionArchivePending
}

func (result *Result) hasLiveOutputFollowUp() bool {
	if result == nil || result.outputFollowUp == nil || !result.outputFollowUp.live() ||
		result.hasActiveArchiveFollowUp() || !result.publicationAttempted ||
		!validSemanticPresentation(result.outcome, result.stage, result.code) {
		return false
	}
	durable := result.publicationState == pcv3publication.StatePublishedDurable &&
		result.publicationStage == pcv3.StageNone && result.publicationCode == pcv3publication.CodePublishedDurable
	uncertainWrite := result.writeOutput && result.publicationState == pcv3publication.StatePublishedDurabilityUncertain &&
		result.publicationStage == pcv3.StageDirectorySync && result.publicationCode == pcv3publication.CodeDurabilityUncertain
	if !durable && !uncertainWrite {
		return false
	}

	switch result.outcome {
	case pcv3.OutcomeSuccess, pcv3.OutcomeAuthenticatedDegraded,
		pcv3.OutcomeForcePartial, pcv3.OutcomeForceUnverified:
		return true
	default:
		return false
	}
}

// CompletionClass computes one presentation class from authoritative axes.
func (result *Result) CompletionClass() CompletionClass {
	return result.Presentation().CompletionClass()
}

// CompletionClass derives presentation from the complete closed tuple. It is
// never accepted from a caller as a second success flag.
func (presentation Presentation) CompletionClass() CompletionClass {
	if !presentation.valid() {
		return CompletionUnknown
	}
	if presentation.archivePending {
		return CompletionArchivePending
	}
	switch presentation.streamState {
	case StreamPending:
		return CompletionStreamPending
	case StreamComplete:
		if presentation.outcome == pcv3.OutcomeSuccess && presentation.warningCount == 0 {
			return CompletionClean
		}
		return CompletionWarning
	case StreamFailed:
		return CompletionNoOutput
	}
	switch presentation.publicationState {
	case pcv3publication.StatePublicationIndeterminate:
		return CompletionPublicationIndeterminate
	case pcv3publication.StatePublishedDurabilityUncertain:
		return CompletionDurabilityUncertain
	case pcv3publication.StatePublishedDurable:
		if presentation.outcome == pcv3.OutcomeSuccess &&
			presentation.warningCount == 0 {
			return CompletionClean
		}
		return CompletionWarning
	}
	if presentation.outcome == pcv3.OutcomeUnsupportedRoutingPreKDF ||
		(presentation.outcome == pcv3.OutcomeOperationFailed &&
			(presentation.stage == pcv3.StageCredentialPolicy ||
				presentation.stage == pcv3.StageCancellation)) {
		return CompletionRefused
	}
	return CompletionNoOutput
}

func (presentation Presentation) valid() bool {
	if presentation.argCount > maxResultArgs ||
		presentation.warningCount > maxResultWarnings ||
		presentation.diagnostic > DiagnosticD1ProfileRequired ||
		presentation.forceProvenance > pcv3.ForceProvenanceUnverified ||
		presentation.d1BootstrapProvenance > pcv3.D1BootstrapProvenanceMatching ||
		presentation.detailStage > pcv3.StageResourceBudget ||
		!validSemanticPresentation(
			presentation.outcome, presentation.stage, presentation.code,
		) || !validDiagnosticPresentation(presentation) ||
		!validPresentationWarnings(presentation) ||
		!validPublicationPresentation(presentation) {
		return false
	}
	if presentation.streamState != StreamNone {
		if presentation.streamState > StreamFailed || presentation.archivePending ||
			presentation.publicationAttempted || presentation.publicationState != 0 ||
			presentation.publicationStage != pcv3.StageNone || presentation.publicationCode != 0 {
			return false
		}
		switch presentation.outcome {
		case pcv3.OutcomeSuccess, pcv3.OutcomeAuthenticatedDegraded,
			pcv3.OutcomeForcePartial, pcv3.OutcomeForceUnverified:
			return true
		default:
			return false
		}
	}
	if !presentation.archivePending {
		return true
	}
	return presentation.outcome == pcv3.OutcomeSuccess &&
		presentation.stage == pcv3.StageNone &&
		presentation.code == pcv3.CodeSuccess &&
		!presentation.publicationAttempted &&
		presentation.publicationState == 0 &&
		presentation.publicationStage == pcv3.StageNone &&
		presentation.publicationCode == 0 &&
		presentation.warningCount == 0
}

func validDiagnosticPresentation(presentation Presentation) bool {
	switch presentation.diagnostic {
	case DiagnosticD1ProfileRequired:
		return presentation.outcome == pcv3.OutcomeOperationFailed && presentation.stage == pcv3.StageD1Bootstrap && presentation.code == pcv3.CodeOperationFailed && !presentation.publicationAttempted
	case DiagnosticResourceLimit:
		return presentation.outcome == pcv3.OutcomeOperationFailed && presentation.stage == pcv3.StageResourceBudget && presentation.code == pcv3.CodeOperationFailed && !presentation.publicationAttempted
	case DiagnosticResourceBusy, DiagnosticResourceInsufficient,
		DiagnosticResourceUnknown:
		return presentation.outcome == pcv3.OutcomeOperationFailed &&
			presentation.stage == pcv3.StageCredentialPolicy &&
			!presentation.publicationAttempted
	default:
		return true
	}
}

func validSemanticPresentation(outcome pcv3.Outcome, stage pcv3.Stage, code pcv3.Code) bool {
	if stage > pcv3.StageResourceBudget ||
		(outcome == pcv3.OutcomeSuccess) != (stage == pcv3.StageNone) {
		return false
	}
	if stage == pcv3.StageResourceBudget && outcome != pcv3.OutcomeOperationFailed {
		return false
	}
	var expected pcv3.Code
	switch outcome {
	case pcv3.OutcomeUnsupportedRoutingPreKDF:
		expected = pcv3.CodeUnsupported
	case pcv3.OutcomeInvalidStructurePreKDF:
		expected = pcv3.CodeInvalidStructure
	case pcv3.OutcomeOperationFailed:
		expected = pcv3.CodeOperationFailed
	case pcv3.OutcomeCredentialsOrDamage:
		expected = pcv3.CodeCredentialsOrDamage
	case pcv3.OutcomeAuthenticatedDegraded:
		expected = pcv3.CodeAuthenticatedDegraded
	case pcv3.OutcomeAmbiguousVolume:
		expected = pcv3.CodeAmbiguousVolume
	case pcv3.OutcomeSuccess:
		expected = pcv3.CodeSuccess
	case pcv3.OutcomeAuthenticationFailed:
		expected = pcv3.CodeAuthenticationFailed
	case pcv3.OutcomeForcePartial:
		expected = pcv3.CodeForcePartial
	case pcv3.OutcomeForceUnverified:
		expected = pcv3.CodeForceUnverified
	default:
		return false
	}
	return code == expected
}

func validPresentationWarnings(presentation Presentation) bool {
	var seen [WarningArchiveReadback + 1]bool
	for index := range presentation.warningCount {
		warning := presentation.warnings[index]
		if warning < WarningAuthenticatedDegraded || warning > WarningArchiveReadback ||
			seen[warning] {
			return false
		}
		seen[warning] = true
	}
	return seen[WarningAuthenticatedDegraded] ==
		(presentation.outcome == pcv3.OutcomeAuthenticatedDegraded) &&
		seen[WarningForcePartial] ==
			(presentation.outcome == pcv3.OutcomeForcePartial) &&
		seen[WarningForceUnverified] ==
			(presentation.outcome == pcv3.OutcomeForceUnverified) &&
		seen[WarningDurabilityUncertain] ==
			(presentation.publicationState == pcv3publication.StatePublishedDurabilityUncertain) &&
		seen[WarningPublicationIndeterminate] ==
			(presentation.publicationState == pcv3publication.StatePublicationIndeterminate)
}

func validPublicationPresentation(presentation Presentation) bool {
	if !presentation.publicationAttempted {
		return presentation.publicationState == 0 &&
			presentation.publicationStage == pcv3.StageNone &&
			presentation.publicationCode == 0
	}
	switch presentation.publicationState {
	case pcv3publication.StateNotPublished:
		return presentation.publicationStage > pcv3.StageNone &&
			presentation.publicationStage <= pcv3.StageDirectorySync &&
			presentation.publicationCode >= pcv3publication.CodeInvalidRequest &&
			presentation.publicationCode <= pcv3publication.CodeAtomicFailed
	case pcv3publication.StatePublishedDurable:
		return presentation.publicationStage == pcv3.StageNone &&
			presentation.publicationCode == pcv3publication.CodePublishedDurable
	case pcv3publication.StatePublishedDurabilityUncertain:
		return presentation.publicationStage == pcv3.StageDirectorySync &&
			presentation.publicationCode == pcv3publication.CodeDurabilityUncertain
	case pcv3publication.StatePublicationIndeterminate:
		return presentation.publicationStage == pcv3.StageOutputPublication &&
			presentation.publicationCode == pcv3publication.CodePublicationIndeterminate
	default:
		return false
	}
}

func (result *Result) hasWarning(warning Warning) bool {
	if result == nil {
		return false
	}
	for index := range result.warningCount {
		if result.warnings[index] == warning {
			return true
		}
	}
	return false
}

// Unwrap exposes only fixed cleanup sentinels; no raw cleanup error is
// stored or formatted.
func (result *Result) Unwrap() error {
	var err error
	if result.hasWarning(WarningCleanupIncomplete) {
		err = pcv3publication.ErrCleanupIncomplete
	}
	if result.hasWarning(WarningCleanupDurabilityUncertain) {
		err = errors.Join(err, pcv3publication.ErrCleanupDurabilityUncertain)
	}
	return err
}

func (result *Result) Error() string {
	if result == nil {
		return "pcv3 operation: unavailable"
	}
	switch result.CompletionClass() {
	case CompletionClean:
		if result.encryptedOutput != nil {
			return "pcv3 operation: stream completed"
		}
		return "pcv3 operation: published durable"
	case CompletionWarning:
		if result.encryptedOutput != nil {
			return "pcv3 operation: stream completed with warning"
		}
		return "pcv3 operation: published with warning"
	case CompletionStreamPending:
		return "pcv3 operation: stream pending"
	case CompletionArchivePending:
		return "pcv3 operation: archive follow-up pending"
	case CompletionDurabilityUncertain:
		return "pcv3 operation: published with uncertain durability"
	case CompletionPublicationIndeterminate:
		return "pcv3 operation: publication indeterminate"
	case CompletionRefused:
		return "pcv3 operation: refused"
	case CompletionNoOutput:
		return "pcv3 operation: no output"
	default:
		return "pcv3 operation: unavailable"
	}
}

func (result *Result) String() string { return result.Error() }

func (result *Result) GoString() string { return result.Error() }

func (result *Result) Format(state fmt.State, verb rune) {
	value := result.Error()
	if verb == 'q' {
		value = strconv.Quote(value)
	}
	_, _ = io.WriteString(state, value)
}

// SourceDeletionAllowed is derived from the complete runner-owned write lifecycle.
// Frontend-created presentations and incomplete, warning or retained outputs never
// authorize deletion of source data.
func (result *Result) SourceDeletionAllowed() bool {
	return result != nil && result.writeLifecycleComplete && result.writeOutput &&
		result.CompletionClass() == CompletionClean && result.warningCount == 0 &&
		result.outputFollowUp == nil
}

// WithCleanupWarning can only revoke deletion eligibility. Native lifecycle
// owners call it when cleanup outside the borrowed-source runner fails.
func (result *Result) WithCleanupWarning() {
	if result == nil {
		return
	}
	result.writeLifecycleComplete = false
	result.appendWarning(WarningCleanupIncomplete)
}

// WithCleanupDurabilityWarning revokes deletion eligibility without claiming
// that an operation-owned temporary file is still present.
func (result *Result) WithCleanupDurabilityWarning() {
	if result == nil {
		return
	}
	result.writeLifecycleComplete = false
	result.appendWarning(WarningCleanupDurabilityUncertain)
}

func (result *Result) appendCleanupError(err error) {
	incomplete, uncertain := cleanupErrorFacts(err)
	if incomplete {
		result.WithCleanupWarning()
	}
	if uncertain {
		result.WithCleanupDurabilityWarning()
	}
}

func cleanupErrorFacts(err error) (incomplete, uncertain bool) {
	if err == nil {
		return false, false
	}
	uncertain = errors.Is(err, pcv3publication.ErrCleanupDurabilityUncertain)
	incomplete = errors.Is(err, pcv3publication.ErrCleanupIncomplete) || !uncertain
	return incomplete, uncertain
}

// Is preserves the cancellation sentinel without retaining or exposing a raw
// callback, credential, filesystem, or platform error.
func (result *Result) Is(target error) bool {
	if result == nil || result.diagnostic != DiagnosticCancellation {
		return false
	}
	if result.cancellationDeadline {
		return target == context.DeadlineExceeded
	}
	return target == context.Canceled
}

// SplitOutputUncertain reports verified complete chunks kept alongside the full
// ciphertext because their final directory durability could not be confirmed.
func (result *Result) SplitOutputUncertain() bool {
	return result != nil && result.splitOutputUncertain
}
