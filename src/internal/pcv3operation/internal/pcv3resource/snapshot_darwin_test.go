//go:build darwin && cgo

package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

const darwinTestMiB = uint64(1 << 20)

func validDarwinSnapshotFacts() darwinSnapshotFacts {
	return darwinSnapshotFacts{
		observedAt:        time.Now(),
		observed:          true,
		freePages:         1_048_576,
		pageSize:          4_096,
		physicalFootprint: 384 * darwinTestMiB,
		virtualSize:       1_024 * darwinTestMiB,
	}
}

func TestDarwinSnapshotNormalizationUsesMinimumApplicableHeadroom(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*darwinSnapshotFacts)
		want   uint64
	}{
		{
			name: "immediately free physical pages",
			want: 4_096 * darwinTestMiB,
		},
		{
			name: "finite process address-space headroom",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.addressLimited = true
				facts.addressLimit = 3_072 * darwinTestMiB
			},
			want: 2_048 * darwinTestMiB,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := validDarwinSnapshotFacts()
			if test.mutate != nil {
				test.mutate(&facts)
			}

			snapshot := snapshotFromDarwinFacts(facts)
			if snapshot.source != snapshotSourceDarwin || snapshot.state != snapshotStateReady {
				t.Fatalf("snapshot source/state = %v/%v; want Darwin/ready", snapshot.source, snapshot.state)
			}
			if snapshot.effectiveAvailable != test.want {
				t.Fatalf("effective available = %d; want checked minimum %d", snapshot.effectiveAvailable, test.want)
			}
			if snapshot.platformThreshold != 0 {
				t.Fatalf("platform threshold = %d; want zero for conservative desktop headroom", snapshot.platformThreshold)
			}
			if snapshot.codeOwnedReserve != 384*darwinTestMiB {
				t.Fatalf("code-owned reserve = %d; want same-snapshot physical footprint %d", snapshot.codeOwnedReserve, 384*darwinTestMiB)
			}
		})
	}
}

func TestDarwinSnapshotNormalizationFailsClosedOnUncertainFacts(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*darwinSnapshotFacts)
	}{
		{
			name: "native API failure",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.observed = false
			},
		},
		{
			name: "zero native page size",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.pageSize = 0
			},
		},
		{
			name: "free-page multiplication overflow",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.freePages = math.MaxUint64
				facts.pageSize = 2
			},
		},
		{
			name: "zero current-process physical footprint",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.physicalFootprint = 0
			},
		},
		{
			name: "zero process virtual size",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.virtualSize = 0
			},
		},
		{
			name: "address limit value without active limit",
			mutate: func(facts *darwinSnapshotFacts) {
				facts.addressLimit = 1
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := validDarwinSnapshotFacts()
			test.mutate(&facts)
			snapshot := snapshotFromDarwinFacts(facts)
			if snapshot.source != snapshotSourceDarwin || snapshot.state != snapshotStateUnknown {
				t.Fatalf("snapshot source/state = %v/%v; want Darwin/unknown", snapshot.source, snapshot.state)
			}
			if snapshot.effectiveAvailable != 0 || snapshot.platformThreshold != 0 || snapshot.codeOwnedReserve != 0 {
				t.Fatalf("failed snapshot exposed facts: available=%d threshold=%d reserve=%d", snapshot.effectiveAvailable, snapshot.platformThreshold, snapshot.codeOwnedReserve)
			}
		})
	}
}

func TestDarwinAdmissionCountsNonSpeculativeFileCacheHeadroom(t *testing.T) {
	tests := []struct {
		name             string
		freePages        uint64
		speculativePages uint64
		externalPages    uint64
		addressLimit     uint64
		wantAvailable    uint64
		wantAdmission    pcv3credential.KDFAdmission
	}{
		{
			name:             "desktop macOS state admits unchanged one GiB profile via file cache",
			freePages:        25_000,
			speculativePages: 15_000,
			externalPages:    300_000,
			wantAvailable:    1_269_760_000,
			wantAdmission:    pcv3credential.KDFAdmissionGranted,
		},
		{
			name:             "zero file cache supplies no extra headroom",
			freePages:        254_907,
			speculativePages: 0,
			externalPages:    0,
			wantAvailable:    1_044_099_072,
			wantAdmission:    pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:             "speculative pages are not double counted across free and external counts",
			freePages:        254_907,
			speculativePages: 100_000,
			externalPages:    100_000,
			wantAvailable:    1_044_099_072,
			wantAdmission:    pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:             "Mach fallback does not retain pages missing from the later external count",
			freePages:        254_907,
			speculativePages: 120_000,
			externalPages:    100_000,
			wantAvailable:    962_179_072,
			wantAdmission:    pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:             "finite address space still refuses cached headroom",
			freePages:        254_907,
			speculativePages: 10_000,
			externalPages:    140_128,
			addressLimit:     2_147_483_648,
			wantAvailable:    1_073_741_824,
			wantAdmission:    pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:             "exact profile plus footprint boundary grants",
			freePages:        254_907,
			speculativePages: 10_000,
			externalPages:    33_621,
			wantAvailable:    1_140_850_688,
			wantAdmission:    pcv3credential.KDFAdmissionGranted,
		},
		{
			name:             "one page below profile plus footprint refuses",
			freePages:        254_907,
			speculativePages: 10_000,
			externalPages:    33_620,
			wantAvailable:    1_140_846_592,
			wantAdmission:    pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:             "file-backed headroom does not require positive free pages",
			externalPages:    300_000,
			speculativePages: 0,
			wantAvailable:    1_228_800_000,
			wantAdmission:    pcv3credential.KDFAdmissionGranted,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := darwinSnapshotFacts{
				observedAt:        time.Now(),
				observed:          true,
				freePages:         test.freePages,
				speculativePages:  test.speculativePages,
				externalPages:     test.externalPages,
				pageSize:          4_096,
				physicalFootprint: 64 * darwinTestMiB,
				virtualSize:       1_024 * darwinTestMiB,
				addressLimit:      test.addressLimit,
				addressLimited:    test.addressLimit != 0,
			}
			snapshot := kdfSnapshotFromDarwinFacts(facts)
			if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != test.wantAvailable {
				t.Fatalf("KDF snapshot state/headroom = %v/%d; want ready/%d", snapshot.state, snapshot.effectiveAvailable, test.wantAvailable)
			}
			if snapshot.platformThreshold != 0 || snapshot.codeOwnedReserve != 64*darwinTestMiB {
				t.Fatalf("KDF threshold/reserve = %d/%d; want unchanged zero/64 MiB", snapshot.platformThreshold, snapshot.codeOwnedReserve)
			}
			admitter := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshot}})
			decision, err := admitter.AdmitKDF(context.Background(), pcv3credential.KDFProfile{MemoryKiB: 1_048_576})
			if err != nil || decision != test.wantAdmission {
				t.Fatalf("fixed one GiB admission = %v/%v; want %v/nil", decision, err, test.wantAdmission)
			}
		})
	}
}

func TestDarwinWorkingMemoryAdmissionUsesFileBackedAndReusableHeadroom(t *testing.T) {
	const pageSize = uint64(16_384)
	t.Run("low raw free count with sufficient file cache admits ZIP working memory", func(t *testing.T) {
		// Models macOS steady state where free_count sits near vm_page_free_target
		// (~64 MiB) while spare RAM lives in file-backed cache.
		facts := darwinSnapshotFacts{
			observedAt:        time.Now(),
			observed:          true,
			freePages:         64 * darwinTestMiB / pageSize,
			speculativePages:  48 * darwinTestMiB / pageSize,
			externalPages:     512 * darwinTestMiB / pageSize,
			pageSize:          pageSize,
			physicalFootprint: 64 * darwinTestMiB,
			virtualSize:       1_024 * darwinTestMiB,
		}
		snapshot := snapshotFromDarwinFacts(facts)
		wantAvailable := 528 * darwinTestMiB // 64 + (512 - 48) MiB
		if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != wantAvailable {
			t.Fatalf("ZIP snapshot state/headroom = %v/%d; want ready/%d", snapshot.state, snapshot.effectiveAvailable, wantAvailable)
		}
		admitter := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshot}})
		if err := admitter.admitWorkingMemory(context.Background(), 256*darwinTestMiB); err != nil {
			t.Fatalf("ZIP working-memory admission = %v; want nil", err)
		}
	})

	t.Run("insufficient free and file-backed headroom still refuses", func(t *testing.T) {
		facts := darwinSnapshotFacts{
			observedAt:        time.Now(),
			observed:          true,
			freePages:         64 * darwinTestMiB / pageSize,
			speculativePages:  48 * darwinTestMiB / pageSize,
			externalPages:     240 * darwinTestMiB / pageSize,
			pageSize:          pageSize,
			physicalFootprint: 64 * darwinTestMiB,
			virtualSize:       1_024 * darwinTestMiB,
		}
		snapshot := snapshotFromDarwinFacts(facts)
		wantAvailable := 256 * darwinTestMiB // 64 + (240 - 48) MiB < 256 + 64 MiB
		if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != wantAvailable {
			t.Fatalf("ZIP snapshot state/headroom = %v/%d; want ready/%d", snapshot.state, snapshot.effectiveAvailable, wantAvailable)
		}
		admitter := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshot}})
		if err := admitter.admitWorkingMemory(context.Background(), 256*darwinTestMiB); !errors.Is(err, errWorkingMemoryInsufficient) {
			t.Fatalf("ZIP working-memory admission = %v; want %v", err, errWorkingMemoryInsufficient)
		}
	})

	t.Run("released Go heap after KDF can admit subsequent ZIP working memory", func(t *testing.T) {
		facts := darwinSnapshotFacts{
			observedAt:        time.Now(),
			observed:          true,
			freePages:         64 * darwinTestMiB / pageSize,
			speculativePages:  32 * darwinTestMiB / pageSize,
			externalPages:     64 * darwinTestMiB / pageSize,
			pageSize:          pageSize,
			physicalFootprint: 64 * darwinTestMiB,
			residentBytes:     576 * darwinTestMiB,
			reusableBytes:     512 * darwinTestMiB,
			releasedHeapBytes: 512 * darwinTestMiB,
			virtualSize:       2_048 * darwinTestMiB,
		}
		snapshot := snapshotFromDarwinFacts(facts)
		if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 512*darwinTestMiB {
			t.Fatalf("ZIP snapshot state/headroom = %v/%d; want ready/%d", snapshot.state, snapshot.effectiveAvailable, 512*darwinTestMiB)
		}
		admitter := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshot}})
		if err := admitter.admitWorkingMemory(context.Background(), 256*darwinTestMiB); err != nil {
			t.Fatalf("ZIP working-memory admission with released heap = %v; want nil", err)
		}
	})
}

func TestDarwinSnapshotFailsClosedOnOverflow(t *testing.T) {
	tests := []struct {
		name          string
		freePages     uint64
		externalPages uint64
	}{
		{name: "free plus non-speculative file page addition", freePages: math.MaxUint64, externalPages: 1},
		{name: "combined page multiplication", freePages: 1, externalPages: math.MaxUint64 / 4_096},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := validDarwinSnapshotFacts()
			facts.freePages = test.freePages
			facts.externalPages = test.externalPages
			for _, snapshot := range []Snapshot{snapshotFromDarwinFacts(facts), kdfSnapshotFromDarwinFacts(facts)} {
				if snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
					t.Fatalf("overflow snapshot state/headroom/reserve = %v/%d/%d; want unknown/0/0", snapshot.state, snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
				}
			}
		})
	}
}

func TestDarwinNativeSnapshotsCarryFreshAdmissionFacts(t *testing.T) {
	provider := darwinSnapshotProvider{}
	profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
	for _, test := range []struct {
		name    string
		observe func(context.Context) Snapshot
	}{
		{name: "ZIP", observe: provider.Snapshot},
		{name: "KDF", observe: func(ctx context.Context) Snapshot {
			return provider.snapshotForKDF(ctx, profile)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot := test.observe(t.Context())
			if snapshot.source != snapshotSourceDarwin || snapshot.state != snapshotStateReady ||
				snapshot.codeOwnedReserve == 0 || !newAdmitter(nil).acceptFreshSnapshot(snapshot) {
				t.Errorf("native snapshot lacks verified admission facts: %+v", snapshot)
			}
		})
	}
}

func TestDarwinSnapshotsRejectCancelledObservation(t *testing.T) {
	provider := darwinSnapshotProvider{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, ctx} {
		for _, snapshot := range []Snapshot{
			provider.Snapshot(ctx),
			provider.snapshotForKDF(ctx, pcv3credential.KDFProfile{MemoryKiB: 1_048_576}),
		} {
			if snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
				t.Fatalf("cancelled snapshot state/headroom/reserve = %v/%d/%d; want unknown/0/0", snapshot.state, snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
			}
		}
	}
}
