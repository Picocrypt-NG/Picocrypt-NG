// Package pcv3resource owns native working-memory and fixed-profile KDF admission.
package pcv3resource

import (
	"Picocrypt-NG/internal/argon2"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"errors"
	"math"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

const (
	currentSnapshotVersion uint8 = 1
	maximumSnapshotAge           = 5 * time.Second
)

var workspaceReleaseFailed = argon2.WorkspaceReleaseFailed

type snapshotSource uint8

const (
	snapshotSourceUnknown snapshotSource = iota
	snapshotSourceLinux
	snapshotSourceDarwin
	snapshotSourceWindows
	snapshotSourceAndroid
)

type snapshotState uint8

const (
	snapshotStateUnknown snapshotState = iota
	snapshotStateReady
	snapshotStateUnsupported
	snapshotStateUnconfigured
	snapshotStateInsufficient
)

// Cause is a path-free support diagnostic. It carries no admission authority.
type Cause string

const (
	CauseNone                   Cause = ""
	CauseObservationUnavailable Cause = "memory-observation-unavailable"
	CauseAddressSpaceUnverified Cause = "address-space-unverified"
	CauseLinuxCgroupUnverified  Cause = "linux-cgroup-unverified"
	CauseWindowsSystemMemory    Cause = "windows-system-memory-unverified"
	CauseWindowsProcessMemory   Cause = "windows-process-memory-unverified"
	CauseWindowsJobLimits       Cause = "windows-job-limits-unverified"
	CauseWorkspaceRelease       Cause = "workspace-release-unconfirmed-restart-required"
	CauseInsufficient           Cause = "insufficient-memory"
)

func (cause Cause) String() string {
	switch cause {
	case CauseNone, CauseObservationUnavailable, CauseAddressSpaceUnverified,
		CauseLinuxCgroupUnverified, CauseWindowsSystemMemory, CauseWindowsProcessMemory,
		CauseWindowsJobLimits, CauseWorkspaceRelease, CauseInsufficient:
		return string(cause)
	default:
		return string(CauseObservationUnavailable)
	}
}

// Snapshot is one bounded, immutable resource observation. Its fields are
// private so platform providers can supply facts but external callers cannot
// alter policy terms or attach filesystem/frontend authority.
type Snapshot struct {
	version            uint8
	source             snapshotSource
	state              snapshotState
	sequence           uint64
	observedAt         time.Time
	effectiveAvailable uint64
	platformThreshold  uint64
	codeOwnedReserve   uint64
	platformLowMemory  bool
	unavailableCause   Cause
}

type snapshotProvider interface {
	Snapshot(context.Context) Snapshot
}

// Some platforms can prove headroom only for a specific allocation size.
func (admitter *resourceAdmitter) snapshotForRequest(ctx context.Context, bytes uint64) Snapshot {
	if sized, ok := admitter.provider.(interface {
		snapshotForRequest(context.Context, uint64) Snapshot
	}); ok {
		return sized.snapshotForRequest(ctx, bytes)
	}
	return admitter.provider.Snapshot(ctx)
}

// kdfSnapshotProvider is implemented only when a platform's frozen policy is
// profile-specific. It keeps profile selection in Go while retaining the same
// resourceAdmitter decision and arithmetic path for every platform.
type kdfSnapshotProvider interface {
	snapshotForKDF(context.Context, pcv3credential.KDFProfile) Snapshot
}

type addressSpacePreflightProvider interface {
	preflightAddressSpace(context.Context, uint64) error
}

type resourceAdmitter struct {
	mu           sync.Mutex
	provider     snapshotProvider
	lastSequence uint64
}

var snapshotSequence atomic.Uint64

var _ pcv3credential.Admitter = (*resourceAdmitter)(nil)

func newSnapshot(
	source snapshotSource,
	state snapshotState,
	effectiveAvailable uint64,
	platformThreshold uint64,
	codeOwnedReserve uint64,
) Snapshot {
	return newSnapshotAt(
		source,
		state,
		effectiveAvailable,
		platformThreshold,
		codeOwnedReserve,
		false,
		time.Now(),
	)
}

func newSnapshotAt(
	source snapshotSource,
	state snapshotState,
	effectiveAvailable uint64,
	platformThreshold uint64,
	codeOwnedReserve uint64,
	platformLowMemory bool,
	observedAt time.Time,
) Snapshot {
	return Snapshot{
		version:            currentSnapshotVersion,
		source:             source,
		state:              state,
		sequence:           snapshotSequence.Add(1),
		observedAt:         observedAt,
		effectiveAvailable: effectiveAvailable,
		platformThreshold:  platformThreshold,
		codeOwnedReserve:   codeOwnedReserve,
		platformLowMemory:  platformLowMemory,
	}
}

func newAdmitter(provider snapshotProvider) *resourceAdmitter {
	return &resourceAdmitter{provider: provider}
}

// NewPlatformAdmitter binds the package-owned native resource provider to the
// fixed-profile admission policy. Callers receive only the decision interface;
// platform observations and policy terms remain private to this package.
func NewPlatformAdmitter() pcv3credential.Admitter {
	return newAdmitter(newPlatformSnapshotProvider())
}

// AdmitKDFWithCause runs the same native gate and returns an optional support code.
func AdmitKDFWithCause(ctx context.Context, admitter pcv3credential.Admitter, profile pcv3credential.KDFProfile) (pcv3credential.KDFAdmission, Cause, error) {
	if native, ok := admitter.(*resourceAdmitter); ok {
		decision, cause := native.admitKDF(ctx, profile)
		return decision, cause, nil
	}
	decision, err := admitter.AdmitKDF(ctx, profile)
	return decision, CauseNone, err
}

// AdmitKDF obtains one new provider observation and returns only a resource
// decision. It never changes, retries, or substitutes the selected profile.
func (admitter *resourceAdmitter) AdmitKDF(
	ctx context.Context,
	profile pcv3credential.KDFProfile,
) (pcv3credential.KDFAdmission, error) {
	decision, _ := admitter.admitKDF(ctx, profile)
	return decision, nil
}

func (admitter *resourceAdmitter) admitKDF(
	ctx context.Context,
	profile pcv3credential.KDFProfile,
) (pcv3credential.KDFAdmission, Cause) {
	if admitter == nil || admitter.provider == nil || ctx == nil {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable
	}

	admitter.mu.Lock()
	defer admitter.mu.Unlock()

	// Cancellation stops new observations, but cannot clear a prior release failure.
	if workspaceReleaseFailed() {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseWorkspaceRelease
	}
	if ctx.Err() != nil {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable
	}
	kdfKiB := uint64(profile.MemoryKiB)
	if kdfKiB > math.MaxUint64/1024 {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable
	}
	kdfBytes := kdfKiB * 1024
	if provider, ok := admitter.provider.(addressSpacePreflightProvider); ok {
		if err := provider.preflightAddressSpace(ctx, kdfBytes); err != nil {
			if ctx.Err() == nil && errors.Is(err, errWorkingMemoryInsufficient) {
				return pcv3credential.KDFAdmissionDeniedInsufficient, CauseInsufficient
			}
			return pcv3credential.KDFAdmissionDeniedUnknown, CauseAddressSpaceUnverified
		}
	}
	// Earlier legacy operations can leave an unreachable Argon2 workspace in
	// the Go heap. Return it to the OS before observing headroom and resident
	// memory. Admission still uses one fresh snapshot and the unchanged fixed
	// profile; this does not retry a refusal or discount live allocations.
	debug.FreeOSMemory()

	var snapshot Snapshot
	if provider, ok := admitter.provider.(kdfSnapshotProvider); ok {
		snapshot = provider.snapshotForKDF(ctx, profile)
	} else {
		snapshot = admitter.snapshotForRequest(ctx, kdfBytes)
	}
	// A failed probe release disables all later probes in this process.
	// Expiring a sample can invalidate its headroom, never the refusal.
	if snapshot.unavailableCause == CauseWorkspaceRelease {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseWorkspaceRelease
	}
	if ctx.Err() != nil || !admitter.acceptFreshSnapshot(snapshot) {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable
	}
	if snapshot.state == snapshotStateInsufficient && profile.MemoryKiB != 0 {
		return pcv3credential.KDFAdmissionDeniedInsufficient, CauseInsufficient
	}
	if snapshot.state != snapshotStateReady || snapshot.codeOwnedReserve == 0 ||
		profile.MemoryKiB == 0 {
		cause := snapshot.unavailableCause
		if cause == CauseNone {
			cause = CauseObservationUnavailable
		}
		return pcv3credential.KDFAdmissionDeniedUnknown, cause
	}
	if snapshot.platformLowMemory {
		return pcv3credential.KDFAdmissionDeniedInsufficient, CauseInsufficient
	}

	required, ok := checkedAdd(kdfBytes, snapshot.platformThreshold)
	if !ok {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable
	}
	required, ok = checkedAdd(required, snapshot.codeOwnedReserve)
	if !ok {
		return pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable
	}
	if snapshot.effectiveAvailable < required {
		return pcv3credential.KDFAdmissionDeniedInsufficient, CauseInsufficient
	}
	return pcv3credential.KDFAdmissionGranted, CauseNone
}

func (admitter *resourceAdmitter) acceptFreshSnapshot(snapshot Snapshot) bool {
	if snapshot.version != currentSnapshotVersion ||
		snapshot.source <= snapshotSourceUnknown ||
		snapshot.source > snapshotSourceAndroid ||
		snapshot.sequence == 0 || snapshot.sequence <= admitter.lastSequence ||
		snapshot.observedAt.IsZero() {
		return false
	}

	now := time.Now()
	if now.Before(snapshot.observedAt) || now.Sub(snapshot.observedAt) > maximumSnapshotAge {
		return false
	}
	admitter.lastSequence = snapshot.sequence
	return true
}

func checkedAdd(left, right uint64) (uint64, bool) {
	if left > math.MaxUint64-right {
		return 0, false
	}
	return left + right, true
}
