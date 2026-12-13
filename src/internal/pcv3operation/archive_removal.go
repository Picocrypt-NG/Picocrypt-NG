package pcv3operation

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"os"
)

// Only the explicit source-removal route pays for a second KDF and complete
// authenticated read. Never extract the plaintext. Before splitting, bind the
// checked archive to the exact retained ciphertext used by the split writer.
func verifyCreatedArchive(ctx context.Context, request *WriteRequest, retained *pcv3publication.RetainedFile, result *Result) bool {
	src, err := fileops.OpenRegularReadNoSymlink(request.Target)
	if err != nil {
		return false
	}
	info, err := src.Stat()
	if err != nil {
		if src.Close() != nil {
			result.WithCleanupWarning()
		}
		return false
	}
	factors := request.RemovalFactors
	request.RemovalFactors = nil
	var actual fileops.ArchiveSummary
	if request.Mode == WriteModeD1 {
		checked := VerifyD1(ctx, &D1VerifyRequest{Source: src, Factors: factors})
		if checked.CleanupIncomplete() {
			result.WithCleanupWarning()
		}
		if !checked.Verified() || checked.Registry() != D1CheckPassed {
			return false
		}
		actual = checked.ArchiveSummary()
	} else {
		checked := RunWithOptions(ctx, &Request{Mode: ModeReadNormal, Source: src, Target: request.Target, Factors: factors}, ExecutionOptions{EncryptedStream: true})
		actual = checked.ArchiveSummary()
		pending := checked.CompletionClass() == CompletionStreamPending && len(checked.Warnings()) == 0
		if cleanupEncryptedOutput(checked) || checked.hasWarning(WarningCleanupIncomplete) {
			result.WithCleanupWarning()
			return false
		}
		if !pending {
			return false
		}
	}
	if actual.Subset || actual.Files+actual.Directories == 0 || actual != request.ArchiveSummary {
		return false
	}
	now, err := os.Lstat(request.Target)
	return err == nil && os.SameFile(info, now) && retained.ConfirmsPublished(ctx, info)
}
