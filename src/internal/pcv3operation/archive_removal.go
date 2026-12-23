package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"os"
)

// Only the explicit source-removal route pays for a second KDF and complete
// authenticated read. Never extract the plaintext. Before splitting, bind the
// checked archive to the exact retained ciphertext used by the split writer.
func verifyCreatedArchive(ctx context.Context, request *WriteRequest, retained *pcv3publication.RetainedFile, result *Result, seams operationSeams) (bool, Diagnostic) {
	src, err := fileops.OpenRegularReadNoSymlink(request.Target)
	if err != nil {
		return false, DiagnosticCoreFailure
	}
	info, err := src.Stat()
	if err != nil {
		if src.Close() != nil {
			result.WithCleanupWarning()
		}
		return false, DiagnosticCoreFailure
	}
	factors := request.RemovalFactors
	request.RemovalFactors = nil
	var actual fileops.ArchiveSummary
	if request.Mode == WriteModeD1 {
		checked := verifyD1WithAdmitter(ctx, &D1VerifyRequest{Source: src, Factors: factors}, seams.admitter)
		if !result.recordReadbackCleanup(checked.CleanupIncomplete(), checked.workspaceCleanupOnly, checked.Diagnostic(), checked.resourceCause) {
			return false, DiagnosticCoreFailure
		}
		if !checked.Verified() || checked.Registry() != D1CheckPassed {
			if checked.Front() == D1CheckFailed || checked.Tail() == D1CheckFailed || checked.Pair() == D1CheckFailed ||
				checked.Payload() == D1CheckFailed || checked.Registry() == D1CheckFailed {
				return false, DiagnosticCoreFailure
			}
			return false, checked.Diagnostic()
		}
		actual = checked.ArchiveSummary()
	} else {
		checked := runWithSeamsAndOptions(ctx, &Request{Mode: ModeReadNormal, Source: src, Target: request.Target, Factors: factors}, seams, ExecutionOptions{EncryptedStream: true})
		actual = checked.ArchiveSummary()
		pending := checked.CompletionClass() == CompletionStreamPending && len(checked.Warnings()) == 0
		streamFailure := cleanupEncryptedOutput(checked)
		incomplete := streamFailure || checked.hasWarning(WarningCleanupIncomplete)
		if !result.recordReadbackCleanup(incomplete, checked.workspaceCleanupOnly && !streamFailure, checked.Diagnostic(), checked.resourceCause) {
			return false, DiagnosticCoreFailure
		}
		if !pending {
			return false, checked.Diagnostic()
		}
	}
	if actual.Subset || actual.Files+actual.Directories == 0 || actual != request.ArchiveSummary {
		return false, DiagnosticCoreFailure
	}
	now, err := os.Lstat(request.Target)
	return err == nil && os.SameFile(info, now) && retained.ConfirmsPublished(ctx, info), DiagnosticNone
}

// A prior operation may already have disabled reservations. Preserve the cause
// even when this readback never allocated memory or cannot proceed to splitting.
func (result *Result) recordReadbackCleanup(incomplete, onlyWorkspace bool, diagnostic Diagnostic, cause pcv3resource.Cause) bool {
	result.retainRestartCause(cause)
	priorCleanupFailure := result.hasWarning(WarningCleanupIncomplete) || result.hasWarning(WarningCleanupDurabilityUncertain)
	if !incomplete {
		return !priorCleanupFailure || diagnostic == DiagnosticNone
	}
	result.WithCleanupWarning()
	return !priorCleanupFailure && onlyWorkspace && diagnostic == DiagnosticResourceUnknown && cause == pcv3resource.CauseWorkspaceRelease
}
