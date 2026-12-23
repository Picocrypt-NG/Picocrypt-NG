package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// NormalGroupRequest transfers one explicit recursive encryption selection.
// Every member uses the same complete factor set, suite and settings. There is
// no decrypt, archive, split, D1, deletion or credential-resume authority.
type NormalGroupRequest struct {
	Files         []string
	Identities    []fileops.ZIPInputIdentity
	Suite         Suite
	PayloadBodyRS bool
	Comment       []byte
	Factors       *FactorRequest
	Reporter      Reporter
}

func (NormalGroupRequest) String() string           { return "pcv3operation.NormalGroupRequest([REDACTED])" }
func (request NormalGroupRequest) GoString() string { return request.String() }
func (request NormalGroupRequest) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, request.String())
}

// NormalGroupResult records the cleanly published prefix in Saved. FailedAt is the zero-based file
// index for a member failure, or -1 for success or a group-wide refusal.
// Result describes the terminal group outcome. LastPublication preserves the
// most recent member's durable, uncertain, or indeterminate publication.
type NormalGroupResult struct {
	Saved           int
	FailedAt        int
	Result          *Result
	LastPublication *Result
}

// RunNormalGroup checks target vacancy before deriving the group key. Earlier
// durable publications survive a later failure. A retry starts a new group.
// Linux desktop cleanup requires a file identity for each keyfile it protects.
func RunNormalGroup(ctx context.Context, request *NormalGroupRequest) NormalGroupResult {
	return runNormalGroupWithSeams(ctx, request, operationSeams{admitter: pcv3resource.NewPlatformAdmitter()})
}

func runNormalGroupWithSeams(ctx context.Context, request *NormalGroupRequest, seams operationSeams) (out NormalGroupResult) {
	out.FailedAt = -1
	var owned NormalGroupRequest
	var keyfilePins []*os.File
	if request != nil {
		owned = *request
		*request = NormalGroupRequest{}
	}
	owner := &operationOwner{reporter: owned.Reporter}
	defer func() {
		if recover() != nil {
			out.Result = writeFailure(pcv3.StageCredentialPolicy, DiagnosticCallbackPanic)
		}
		if out.Result == nil {
			out.Result = writeFailure(pcv3.StageCredentialPolicy, DiagnosticCoreFailure)
		}
		out.Result.retainRestartCause(owner.resourceCause)
		clear(owned.Comment)
		if safeCloseFactors(owned.Factors) || owner.workspaceReleaseFailed {
			out.Result.WithCleanupWarning()
		}
		for _, pin := range keyfilePins {
			if safeCloseSource(pin) {
				out.Result.WithCleanupWarning()
			}
		}
		if out.Result.diagnostic == DiagnosticCancellation && ctx != nil {
			out.Result.cancellationDeadline = errors.Is(ctx.Err(), context.DeadlineExceeded)
		}
	}()
	suite, valid := pcv3.NormalGroupSuite(owned.Suite, owned.Comment)
	if !valid || ctx == nil || seams.admitter == nil || owned.Factors == nil || len(owned.Factors.Keyfiles) > MaxKeyfiles ||
		len(owned.Files) == 0 || len(owned.Files) != len(owned.Identities) {
		out.Result = writeFailure(pcv3.StageCredentialPolicy, DiagnosticInvalidRequest)
		return out
	}
	if ctx.Err() != nil {
		out.Result = writeFailure(pcv3.StageCancellation, DiagnosticCancellation)
		return out
	}

	// Bound the selection copies and the set of already issued 32-byte IDs.
	budget := fileops.NewZIPResourceBudget()
	if uint64(len(owned.Files)) > budget.LimitBytes()/256 ||
		budget.Reserve(uint64(len(owned.Files))*256) != nil {
		out.Result = writeFailure(pcv3.StageResourceBudget, DiagnosticResourceLimit)
		return out
	}
	if _, err := fileops.CaptureZIPInputs(owned.Files, owned.Identities); err != nil {
		out.Result = writeFailure(pcv3.StageInputIO, DiagnosticInvalidRequest)
		return out
	}
	owned.Files = slices.Clone(owned.Files)
	owned.Identities = slices.Clone(owned.Identities)
	comment := slices.Clone(owned.Comment)
	clear(owned.Comment)
	owned.Comment = comment
	var protected []string
	linuxCleanup := linuxDesktopCleanupSupported()
	for _, keyfile := range owned.Factors.Keyfiles {
		file := keyfile.BorrowFile()
		if file == nil {
			if linuxCleanup {
				out.Result = writeFailure(pcv3.StageCredentialPolicy, DiagnosticInvalidRequest)
				return out
			}
			continue
		}
		protected = append(protected, file.Name())
		if linuxCleanup {
			// Credential validation closes the reader before Argon2id. Keep
			// the open identity for subsequent stage cleanup.
			pin, err := duplicateDesktopCleanupInput(file)
			if err != nil {
				out.Result = desktopCleanupFailure()
				return out
			}
			keyfilePins = append(keyfilePins, pin)
		}
	}
	if !owner.report(StatusCheckingRequest) {
		out.Result = owner.reportFailure()
		return out
	}
	targets := make(map[string]struct{}, len(owned.Files))
	for i := range owned.Files {
		if ctx.Err() != nil {
			out.Result = writeFailure(pcv3.StageCancellation, DiagnosticCancellation)
			return out
		}
		target, err := filepath.Abs(owned.Files[i] + ".pcv")
		_, repeated := targets[target]
		if err != nil || repeated {
			out.FailedAt, out.Result = i, writeFailure(pcv3.StageInputIO, DiagnosticInvalidRequest)
			return out
		}
		if budget.Reserve(uint64(len(target))) != nil {
			out.Result = writeFailure(pcv3.StageResourceBudget, DiagnosticResourceLimit)
			return out
		}
		targets[target] = struct{}{}
		source, _, failure := owned.openGroupInput(i)
		if failure != nil {
			out.FailedAt, out.Result = i, failure
			return out
		}
		if safeCloseSource(source) {
			out.FailedAt, out.Result = i, desktopCleanupFailure()
			return out
		}
		// Also detect occupied directories and dangling links. Publication
		// still checks vacancy and commits without replacement.
		_, err = os.Lstat(target) //nolint:gosec // Metadata-only check of the selected output path.
		if !errors.Is(err, os.ErrNotExist) {
			failure := writeFailure(pcv3.StageOutputPublication, DiagnosticCoreFailure)
			failure.publicationState = pcv3publication.StateNotPublished
			failure.publicationStage = pcv3.StageOutputPublication
			failure.publicationCode = pcv3publication.CodeStageFailure
			if err == nil {
				failure.publicationCode = pcv3publication.CodeDestinationExists
			}
			out.FailedAt, out.Result = i, failure
			return out
		}
	}
	if !owner.report(StatusCheckingFactors) {
		out.Result = owner.reportFailure()
		return out
	}
	admitter := reportingAdmitter{owner: owner, next: seams.admitter}
	err := pcv3credential.WithNormalGroup(ctx, suite, owned.Factors, len(owned.Files), admitter, func(i int, member *pcv3credential.Owner) bool {
		out.FailedAt = i
		if !owner.report(StatusPreparingInput, uint64(i+1), uint64(len(owned.Files))) { //nolint:gosec // i ranges over the bounded selection.
			out.Result = owner.reportFailure()
			return false
		}
		out.Result = owned.writeGroupFile(ctx, i, protected, keyfilePins, member, seams)
		switch out.Result.PublicationState() {
		case pcv3publication.StatePublishedDurable, pcv3publication.StatePublishedDurabilityUncertain, pcv3publication.StatePublicationIndeterminate:
			out.LastPublication = out.Result
		}
		if out.Result.CompletionClass() != CompletionClean {
			return false
		}
		out.Saved++
		out.FailedAt = -1
		return true
	})
	if err == nil || out.FailedAt >= 0 || out.Saved == len(owned.Files) {
		return out
	}
	switch {
	case owner.reporterFailed || owner.reporterPanicked:
		out.Result = owner.reportFailure()
	case ctx.Err() != nil:
		out.Result = writeFailure(pcv3.StageCancellation, DiagnosticCancellation)
	case owner.resourceDiagnostic != DiagnosticNone:
		out.Result = writeFailure(pcv3.StageCredentialPolicy, owner.resourceDiagnostic)
		out.Result.resourceCause = owner.resourceCause
	default:
		var pipeline *pcv3credential.PipelineError
		if errors.As(err, &pipeline) {
			switch pipeline.Stage {
			case pcv3credential.PipelineStageVolumeID, pcv3credential.PipelineStageVolumeKey,
				pcv3credential.PipelineStageKeyDerivation, pcv3credential.PipelineStageOwner:
				out.FailedAt = out.Saved
			}
		}
		if pipeline != nil && pipeline.Code == pcv3credential.PipelineErrorEntropy {
			out.Result = writeFailure(pcv3.StageRNG, DiagnosticCoreFailure)
		} else {
			out.Result = writeFailure(pcv3.StageCredentialPolicy, DiagnosticCredentialPolicy)
		}
	}
	return out
}

// NormalGroupInputPathEligible excludes volume and chunk names before opening
// a potential group member. The operation also checks the opened file's type.
func NormalGroupInputPathEligible(path string) bool {
	return path != "" && !fileops.IsSplitChunkPath(path) && !strings.EqualFold(filepath.Ext(path), ".pcv")
}

// Check the whole selection before Argon2id and recheck each actual source.
// Explicit grouping must never turn an auto-routed read into another write.
func (request *NormalGroupRequest) openGroupInput(index int) (*os.File, uint64, *Result) {
	path := request.Files[index]
	if !NormalGroupInputPathEligible(path) {
		return nil, 0, writeFailure(pcv3.StageInputIO, DiagnosticInvalidRequest)
	}
	source, err := request.Identities[index].Open()
	if err != nil {
		return nil, 0, writeFailure(pcv3.StageInputIO, DiagnosticInvalidRequest)
	}
	info, err := source.Stat()
	if err == nil && info.Mode().IsRegular() && info.Size() >= 0 {
		route, err := Probe(source, info.Size())
		if err == nil && route == RouteLegacyEligible {
			return source, uint64(info.Size()), nil //nolint:gosec // Non-negative regular file size above.
		}
	}
	failure := writeFailure(pcv3.StageInputIO, DiagnosticInvalidRequest)
	if safeCloseSource(source) {
		failure.WithCleanupWarning()
	}
	return nil, 0, failure
}

func (request *NormalGroupRequest) writeGroupFile(ctx context.Context, i int, keyfilePaths []string, keyfilePins []*os.File, member *pcv3credential.Owner, seams operationSeams) (result *Result) {
	source, length, failure := request.openGroupInput(i)
	if failure != nil {
		return failure
	}
	defer func() {
		if safeCloseSource(source) {
			result.WithCleanupWarning()
		}
	}()
	path := request.Files[i]
	// Protect the destination directory itself during Linux orphan inspection:
	// siblings later in the selection must not be retired as abandoned stages.
	paths := []string{filepath.Dir(path), request.Identities[i].ReadPath()}
	write := &WriteRequest{
		Mode: WriteModeNormal, Suite: request.Suite, PayloadKind: PayloadKindRaw,
		PayloadBodyRS: request.PayloadBodyRS, PlaintextLength: length,
		Source: source, SourceFile: source, SourcePath: path, Target: path + ".pcv",
		Protected: paths, Comment: slices.Clone(request.Comment), Reporter: request.Reporter,
	}
	return runWriteMember(ctx, write, ExecutionOptions{LinuxDesktopCleanup: true, DesktopProtectedFiles: keyfilePins}, seams, member, keyfilePaths)
}
