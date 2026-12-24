package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"testing"
	"time"
)

type scriptedSnapshotProvider struct {
	snapshots []Snapshot
	calls     int
}

type cancelledProbe struct{ cancel context.CancelFunc }

func (p cancelledProbe) Snapshot(context.Context) Snapshot {
	snapshot := newSnapshot(snapshotSourceWindows, snapshotStateUnknown, 0, 0, 0)
	snapshot.unavailableCause = CauseWorkspaceRelease
	p.cancel()
	return snapshot
}

func TestKDFCancellationPreservesFailedJobProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	decision, cause, err := AdmitKDFWithCause(ctx, newAdmitter(cancelledProbe{cancel}), pcv3credential.KDFProfile{MemoryKiB: 1 << 20})
	if err != nil || decision != pcv3credential.KDFAdmissionDeniedUnknown || cause != CauseWorkspaceRelease {
		t.Fatalf("cancelled job probe: %v, %q, %v", decision, cause, err)
	}
}

func TestUnconfirmedWorkspaceReleaseOverridesFreshHeadroom(t *testing.T) {
	previous := workspaceReleaseFailed
	workspaceReleaseFailed = func() bool { return true }
	t.Cleanup(func() { workspaceReleaseFailed = previous })
	ready := newSnapshot(snapshotSourceWindows, snapshotStateReady, 2<<30, 0, 32<<20)
	provider := &scriptedSnapshotProvider{snapshots: []Snapshot{ready}}
	decision, cause, err := AdmitKDFWithCause(t.Context(), newAdmitter(provider), pcv3credential.KDFProfile{MemoryKiB: 1 << 20})
	if err != nil || decision != pcv3credential.KDFAdmissionDeniedUnknown || cause.String() != "workspace-release-unconfirmed-restart-required" || provider.calls != 0 {
		t.Fatalf("recheck after a failed release = %v, %q, %v", decision, cause, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	decision, cause, err = AdmitKDFWithCause(ctx, newAdmitter(provider), pcv3credential.KDFProfile{MemoryKiB: 1 << 20})
	if err != nil || decision != pcv3credential.KDFAdmissionDeniedUnknown || cause != CauseWorkspaceRelease || provider.calls != 0 {
		t.Fatalf("cancellation before admission lost the restart requirement: %v, %q, %v", decision, cause, err)
	}
}

func TestResourceAdmissionReportsMissingObservationWithoutGrantingKDF(t *testing.T) {
	profile := pcv3credential.KDFProfile{MemoryKiB: 1 << 20}
	missing := newSnapshot(snapshotSourceLinux, snapshotStateUnconfigured, 0, 0, 0)
	ready := newSnapshot(snapshotSourceLinux, snapshotStateReady, 2<<30, 0, 32<<20)
	provider := &scriptedSnapshotProvider{snapshots: []Snapshot{missing, ready}}
	admitter := newAdmitter(provider)

	decision, cause, err := AdmitKDFWithCause(context.Background(), admitter, profile)
	if err != nil || decision != pcv3credential.KDFAdmissionDeniedUnknown || cause.String() != "memory-observation-unavailable" {
		t.Fatalf("first check = %v, %v, %v; want unknown observation refusal", decision, cause, err)
	}
	decision, cause, err = AdmitKDFWithCause(context.Background(), admitter, profile)
	if err != nil || decision != pcv3credential.KDFAdmissionGranted || cause != CauseNone || provider.calls != 2 {
		t.Fatalf("fresh check = %v, %v, %v after %d samples; want a grant from second observation", decision, cause, err, provider.calls)
	}
}

func (provider *scriptedSnapshotProvider) Snapshot(context.Context) Snapshot {
	provider.calls++
	if provider.calls > len(provider.snapshots) {
		return Snapshot{}
	}
	return provider.snapshots[provider.calls-1]
}

func TestFixedProfileAdmissionCheckedArithmetic(t *testing.T) {
	profile := pcv3credential.KDFProfile{
		ID:            0x01,
		Argon2Version: 0x13,
		Time:          4,
		MemoryKiB:     1048576,
		Parallelism:   4,
		SaltBytes:     16,
		OutputBytes:   32,
	}
	now := time.Now()
	ready := Snapshot{
		version:            currentSnapshotVersion,
		source:             snapshotSourceLinux,
		state:              snapshotStateReady,
		sequence:           1,
		observedAt:         now,
		effectiveAvailable: 1124073472,
		platformThreshold:  16777216,
		codeOwnedReserve:   33554432,
		platformLowMemory:  false,
	}

	tests := []struct {
		name     string
		profile  pcv3credential.KDFProfile
		snapshot Snapshot
		want     pcv3credential.KDFAdmission
	}{
		{
			name:     "equality admits",
			profile:  profile,
			snapshot: ready,
			want:     pcv3credential.KDFAdmissionGranted,
		},
		{
			name:    "desktop zero threshold equality admits",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.effectiveAvailable = 1107296256
				value.platformThreshold = 0
				return value
			}(),
			want: pcv3credential.KDFAdmissionGranted,
		},
		{
			name:    "one byte short denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.effectiveAvailable = 1124073471
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:    "KDF plus threshold overflow denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.effectiveAvailable = 18446744073709551615
				value.platformThreshold = 18446744072635809792
				value.codeOwnedReserve = 1
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "reserve addition overflow denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.effectiveAvailable = 18446744073709551615
				value.platformThreshold = 0
				value.codeOwnedReserve = 18446744073709551615
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "zero reserve denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.codeOwnedReserve = 0
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "unknown state denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.state = snapshotStateUnknown
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "unsupported state denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.state = snapshotStateUnsupported
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "unconfigured state denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.state = snapshotStateUnconfigured
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "platform low memory denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.platformLowMemory = true
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:    "stale observation denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.observedAt = now.Add(-maximumSnapshotAge - time.Second)
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "future observation denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.observedAt = now.Add(time.Second)
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "unknown source denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.source = snapshotSourceUnknown
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "unknown snapshot version denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.version++
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "zero sequence denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.sequence = 0
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name:    "zero observation time denies",
			profile: profile,
			snapshot: func() Snapshot {
				value := ready
				value.observedAt = time.Time{}
				return value
			}(),
			want: pcv3credential.KDFAdmissionDeniedUnknown,
		},
		{
			name: "zero KDF memory denies",
			profile: func() pcv3credential.KDFProfile {
				value := profile
				value.MemoryKiB = 0
				return value
			}(),
			snapshot: ready,
			want:     pcv3credential.KDFAdmissionDeniedUnknown,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			provider := &scriptedSnapshotProvider{snapshots: []Snapshot{test.snapshot}}
			admission, err := newAdmitter(provider).AdmitKDF(context.Background(), test.profile)
			if err != nil {
				t.Fatalf("AdmitKDF returned unexpected error: %v", err)
			}
			if admission != test.want {
				t.Fatalf("AdmitKDF = %v; want %v", admission, test.want)
			}
			if provider.calls != 1 {
				t.Fatalf("snapshot provider calls = %d; want 1", provider.calls)
			}
		})
	}
}

// This uses the production admission policy with platform-shaped observations,
// not a grant-only fake admitter. Profile 3 must retain the same 1-GiB boundary
// on every provider path; this does not claim native-platform observations.
func TestD1FixedProfileAdmissionUsesSameMemoryBoundaryOnAllProviderSources(t *testing.T) {
	profile := pcv3credential.KDFProfile{ID: pcv3credential.D1FixedKDFProfileID, Argon2Version: 0x13, Time: 8, MemoryKiB: 1048576, Parallelism: 8, SaltBytes: 16, OutputBytes: 32}
	for _, source := range []snapshotSource{snapshotSourceLinux, snapshotSourceDarwin, snapshotSourceWindows, snapshotSourceAndroid} {
		for _, short := range []bool{false, true} {
			available := uint64(1<<30) + 32<<20
			want := pcv3credential.KDFAdmissionGranted
			if short {
				available--
				want = pcv3credential.KDFAdmissionDeniedInsufficient
			}
			provider := &scriptedSnapshotProvider{snapshots: []Snapshot{{version: currentSnapshotVersion, source: source, state: snapshotStateReady, sequence: 1, observedAt: time.Now(), effectiveAvailable: available, codeOwnedReserve: 32 << 20}}}
			decision, err := newAdmitter(provider).AdmitKDF(context.Background(), profile)
			if err != nil || decision != want || provider.calls != 1 {
				t.Fatalf("source=%v short=%v decision=%v want=%v calls=%d err=%v", source, short, decision, want, provider.calls, err)
			}
		}
	}
}

func TestResourceAdmitterObtainsFreshSnapshot(t *testing.T) {
	profile := pcv3credential.KDFProfile{MemoryKiB: 1048576}
	now := time.Now()
	fresh := Snapshot{
		version:            currentSnapshotVersion,
		source:             snapshotSourceLinux,
		state:              snapshotStateReady,
		sequence:           100,
		observedAt:         now,
		effectiveAvailable: 1107296256,
		codeOwnedReserve:   33554432,
	}
	insufficient := fresh
	insufficient.sequence = 101
	insufficient.effectiveAvailable = 1107296255

	provider := &scriptedSnapshotProvider{snapshots: []Snapshot{fresh, insufficient}}
	admitter := newAdmitter(provider)
	first, err := admitter.AdmitKDF(context.Background(), profile)
	if err != nil || first != pcv3credential.KDFAdmissionGranted {
		t.Fatalf("first AdmitKDF = %v, %v; want granted, nil", first, err)
	}
	second, err := admitter.AdmitKDF(context.Background(), profile)
	if err != nil || second != pcv3credential.KDFAdmissionDeniedInsufficient {
		t.Fatalf("second AdmitKDF = %v, %v; want denied, nil", second, err)
	}
	if provider.calls != 2 {
		t.Fatalf("snapshot provider calls = %d; want one fresh call per admission", provider.calls)
	}

	reusedProvider := &scriptedSnapshotProvider{snapshots: []Snapshot{fresh, fresh}}
	reusedAdmitter := newAdmitter(reusedProvider)
	first, err = reusedAdmitter.AdmitKDF(context.Background(), profile)
	if err != nil || first != pcv3credential.KDFAdmissionGranted {
		t.Fatalf("first reuse probe = %v, %v; want granted, nil", first, err)
	}
	second, err = reusedAdmitter.AdmitKDF(context.Background(), profile)
	if err != nil || second != pcv3credential.KDFAdmissionDeniedUnknown {
		t.Fatalf("reused observation = %v, %v; want denied, nil", second, err)
	}
	if reusedProvider.calls != 2 {
		t.Fatalf("reused provider calls = %d; want 2", reusedProvider.calls)
	}
}
