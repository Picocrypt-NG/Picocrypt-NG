package pcv3operation

import (
	"Picocrypt-NG/internal/argon2"
	"Picocrypt-NG/internal/kdfgate"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"context"
	"errors"
)

// WorkspaceRestartRequired is a path-free cause returned by CheckResources
// after Windows could not confirm the release of a workspace or memory probe.
const WorkspaceRestartRequired = string(pcv3resource.CauseWorkspaceRelease)

var probeReleaseFailed = pcv3resource.ProbeReleaseFailed

// ZIP readers return a closed outcome rather than the underlying platform
// error. Preserve a permanent probe refusal when the KDF had already succeeded.
func terminalResourceCause(stage Stage, cause pcv3resource.Cause) pcv3resource.Cause {
	if (stage == StageResourceBudget || stage == StageCancellation) && probeReleaseFailed() {
		return pcv3resource.CauseWorkspaceRelease
	}
	return cause
}

// MemoryRequiresRestart recognizes admission and derivation release failures,
// including failures joined with cancellation.
func MemoryRequiresRestart(err error) bool {
	return errors.Is(err, argon2.ErrWorkspaceRelease) || errors.Is(err, pcv3resource.ErrProbeRelease)
}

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
		if cause == pcv3resource.CauseWorkspaceRelease {
			return DiagnosticCancellation, WorkspaceRestartRequired
		}
		return DiagnosticCancellation, ""
	}
	return resourceDiagnosticForAdmission(decision), cause.String()
}
