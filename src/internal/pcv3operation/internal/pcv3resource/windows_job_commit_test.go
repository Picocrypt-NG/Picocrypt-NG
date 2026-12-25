package pcv3resource

import (
	"context"
	"testing"
)

func TestWindowsJobFailedReleaseSurvivesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sample := newSnapshot(snapshotSourceWindows, snapshotStateReady, 2<<30, 0, 64<<20)
	got := verifyWindowsJobCommit(ctx, sample, 1<<30, func(context.Context, uint64) Cause {
		cancel()
		return CauseWorkspaceRelease
	})
	if got.state != snapshotStateUnknown || got.effectiveAvailable != 0 || got.unavailableCause != CauseWorkspaceRelease {
		t.Fatal("cancellation concealed the process-wide restart requirement of a failed memory probe")
	}
}

func TestWindowsJobCommitObservationUsesExactPolicyEnvelope(t *testing.T) {
	const mib = uint64(1 << 20)
	for _, tc := range []struct {
		name                        string
		request, available, reserve uint64
		probeResult                 Cause
		wantCall                    bool
		wantState                   snapshotState
		wantCause                   Cause
	}{
		{"KDF plus footprint", 1024 * mib, 2048 * mib, 128 * mib, CauseNone, true, snapshotStateReady, CauseNone},
		{"ZIP plus footprint", 256 * mib, 2048 * mib, 128 * mib, CauseNone, true, snapshotStateReady, CauseNone},
		{"passive headroom short by one", 1024 * mib, 1152*mib - 1, 128 * mib, CauseNone, false, snapshotStateInsufficient, CauseInsufficient},
		{"OS commit limit", 256 * mib, 2048 * mib, 128 * mib, CauseInsufficient, true, snapshotStateInsufficient, CauseInsufficient},
		{"OS proof unavailable", 256 * mib, 2048 * mib, 128 * mib, CauseWindowsJobLimits, true, snapshotStateUnknown, CauseWindowsJobLimits},
		{"unsized", 0, 2048 * mib, 128 * mib, CauseNone, false, snapshotStateUnknown, CauseWindowsJobLimits},
		{"unbounded active charge", 1 << 30, 8 << 30, (1 << 30) + 1, CauseNone, false, snapshotStateUnknown, CauseWindowsJobLimits},
		{"overflow", 1, ^uint64(0), ^uint64(0), CauseNone, false, snapshotStateUnknown, CauseWindowsJobLimits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := newSnapshot(snapshotSourceWindows, snapshotStateReady, tc.available, 0, tc.reserve)
			called := false
			got := verifyWindowsJobCommit(context.Background(), input, tc.request, func(_ context.Context, bytes uint64) Cause {
				if called || bytes != tc.request+tc.reserve {
					t.Fatalf("invalid charge: called=%t bytes=%d", called, bytes)
				}
				called = true
				return tc.probeResult
			})
			if called != tc.wantCall || got.state != tc.wantState || got.unavailableCause != tc.wantCause {
				t.Fatalf("charge=%t, snapshot=%+v", called, got)
			}
			if tc.wantState == snapshotStateReady {
				if got.effectiveAvailable != tc.request+tc.reserve || got.codeOwnedReserve != tc.reserve || got.observedAt != input.observedAt {
					t.Fatalf("observation claimed more headroom or freshness than proved: %+v", got)
				}
			} else if got.effectiveAvailable != 0 || got.codeOwnedReserve != 0 {
				t.Fatalf("failed proof exposed memory: %+v", got)
			}
		})
	}
}
