package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
)

// Bound the transient OS charge even when the process already has a large
// private footprint. Larger job envelopes remain unverified.
const maxWindowsJobProbeBytes = 2 * pcv3credential.FixedKDFMemoryKiB * 1024

func verifyWindowsJobCommit(
	ctx context.Context,
	sample Snapshot,
	requested uint64,
	probe func(context.Context, uint64) Cause,
) Snapshot {
	// Keep the timestamp of the original counters. Waiting on the OS cannot
	// grant a new lifetime to an old physical-memory observation.
	required, ok := checkedAdd(requested, sample.codeOwnedReserve)
	cause := CauseWindowsJobLimits
	if ctx != nil && ctx.Err() == nil && sample.state == snapshotStateReady && requested != 0 && ok {
		switch {
		case required > sample.effectiveAvailable:
			cause = CauseInsufficient
		case required <= maxWindowsJobProbeBytes:
			cause = probe(ctx, required)
		}
	}
	if ctx != nil && ctx.Err() != nil && cause != CauseWorkspaceRelease {
		cause = CauseObservationUnavailable
	}
	switch cause {
	case CauseNone:
		sample.effectiveAvailable = required
		return sample
	case CauseInsufficient:
		sample.state = snapshotStateInsufficient
	default:
		sample.state = snapshotStateUnknown
	}
	sample.unavailableCause = cause
	sample.effectiveAvailable = 0
	sample.codeOwnedReserve = 0
	return sample
}
