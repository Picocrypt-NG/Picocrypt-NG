package pcv3operation

import (
	"Picocrypt-NG/internal/kdfgate"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"context"
)

// WorkspaceRestartRequired is a path-free cause returned by CheckResources
// after Windows could not confirm the release of a KDF reservation.
const WorkspaceRestartRequired = string(pcv3resource.CauseWorkspaceRelease)

// CheckResources observes the current headroom for the fixed PCV3 KDF with
// the same process-wide lease as an operation. It derives no key and grants
// no authority to a later operation.
func CheckResources(ctx context.Context) (Diagnostic, string) {
	if ctx == nil || ctx.Err() != nil {
		return DiagnosticCancellation, ""
	}
	release, err := kdfgate.Acquire(ctx)
	if err != nil {
		return DiagnosticResourceBusy, ""
	}
	defer release()

	profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
	decision, cause, _ := pcv3resource.AdmitKDFWithCause(ctx, pcv3resource.NewPlatformAdmitter(), profile)
	if ctx.Err() != nil {
		return DiagnosticCancellation, ""
	}
	return resourceDiagnosticForAdmission(decision), cause.String()
}
