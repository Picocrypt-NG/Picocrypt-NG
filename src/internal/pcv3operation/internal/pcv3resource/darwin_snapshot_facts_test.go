package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"errors"
	"math"
	"testing"
	"time"
)

func TestDarwinKDFAdmissionCanReuseReleasedGoHeap(t *testing.T) {
	const (
		mib = uint64(1 << 20)
		gib = 1024 * mib
	)
	facts := darwinSnapshotFacts{
		observed:          true,
		freePages:         64 * mib / 4096,
		speculativePages:  32 * mib / 4096,
		externalPages:     288 * mib / 4096,
		pageSize:          4096,
		physicalFootprint: 64 * mib,
		residentBytes:     gib + 64*mib,
		reusableBytes:     gib,
		releasedHeapBytes: gib,
		virtualSize:       4 * gib,
	}
	tests := []struct {
		name      string
		mutate    func(*darwinSnapshotFacts)
		headroom  uint64
		admission pcv3credential.KDFAdmission
	}{
		{
			name: "released heap alone can cover the next derivation and reserve",
			mutate: func(f *darwinSnapshotFacts) {
				f.reusableBytes = gib + 64*mib
				f.releasedHeapBytes = gib + 64*mib
			},
			headroom:  gib + 64*mib,
			admission: pcv3credential.KDFAdmissionGranted,
		},
		{
			name:      "released workspace alone cannot cover the reserve",
			headroom:  gib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name: "distinct live pages cover the KDF and reserve after page grabs",
			mutate: func(f *darwinSnapshotFacts) {
				f.liveFreeObserved = true
				f.liveFreePages = 100 * mib / f.pageSize
				f.pageGrabs = 36 * mib / f.pageSize
			},
			headroom:  gib + 64*mib,
			admission: pcv3credential.KDFAdmissionGranted,
		},
		{
			name: "live free and live external pages combine with reusable heap after page grabs",
			mutate: func(f *darwinSnapshotFacts) {
				f.liveFreeObserved = true
				f.liveExternalObserved = true
				f.liveFreePages = 40 * mib / f.pageSize
				f.liveExternalPages = 256 * mib / f.pageSize
				f.pageGrabs = 32 * mib / f.pageSize
			},
			headroom:  gib + 264*mib,
			admission: pcv3credential.KDFAdmissionGranted,
		},
		{
			name: "inconsistent reusable ledger gets no credit even with live free and external counts",
			mutate: func(f *darwinSnapshotFacts) {
				f.reusableBytes = f.residentBytes + f.pageSize
				f.liveFreeObserved = true
				f.liveExternalObserved = true
				f.liveFreePages = 64 * mib / f.pageSize
				f.liveExternalPages = 300 * mib / f.pageSize
				f.pageGrabs = 14 * mib / f.pageSize
			},
			headroom:  350 * mib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name: "free and reusable observations can describe the same pages",
			mutate: func(f *darwinSnapshotFacts) {
				f.freePages = 600 * mib / f.pageSize
				f.reusableBytes = 512 * mib
				f.liveFreeObserved = true
				f.liveFreePages = 600 * mib / f.pageSize
				f.pageGrabs = 512 * mib / f.pageSize
			},
			headroom:  856 * mib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name: "page grabs exhaust the observed free pages",
			mutate: func(f *darwinSnapshotFacts) {
				f.liveFreeObserved = true
				f.liveFreePages = 64 * mib / f.pageSize
				f.pageGrabs = 128 * mib / f.pageSize
			},
			headroom:  gib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:      "reusable memory is bounded by Go heap releases",
			mutate:    func(f *darwinSnapshotFacts) { f.releasedHeapBytes = 512 * mib },
			headroom:  512 * mib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name:      "inconsistent reusable ledger supplies no credit",
			mutate:    func(f *darwinSnapshotFacts) { f.reusableBytes = f.residentBytes + f.pageSize },
			headroom:  320 * mib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
		{
			name: "address space still bounds available memory",
			mutate: func(f *darwinSnapshotFacts) {
				f.addressLimited = true
				f.addressLimit = f.virtualSize + gib
			},
			headroom:  gib,
			admission: pcv3credential.KDFAdmissionDeniedInsufficient,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sample := facts
			sample.observedAt = time.Now()
			if test.mutate != nil {
				test.mutate(&sample)
			}
			snapshot := kdfSnapshotFromDarwinFacts(sample)
			if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != test.headroom {
				t.Fatalf("state/headroom = %v/%d; want ready/%d", snapshot.state, snapshot.effectiveAvailable, test.headroom)
			}
			if snapshot.codeOwnedReserve != 64*mib {
				t.Fatalf("reserve = %d; want unchanged 64 MiB", snapshot.codeOwnedReserve)
			}
			admitter := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshot}})
			got, err := admitter.AdmitKDF(t.Context(), pcv3credential.KDFProfile{MemoryKiB: 1_048_576})
			if err != nil || got != test.admission {
				t.Fatalf("production KDF admission = %v/%v; want %v/nil", got, err, test.admission)
			}
		})
	}

	sample := facts
	sample.observedAt = time.Now()
	if snapshot := snapshotFromDarwinFacts(sample); snapshot.effectiveAvailable != gib {
		t.Fatalf("working-memory snapshot headroom = %d; want reusable heap %d", snapshot.effectiveAvailable, gib)
	}
	sample.reusableBytes = sample.residentBytes + sample.pageSize
	if snapshot := snapshotFromDarwinFacts(sample); snapshot.effectiveAvailable != 320*mib {
		t.Fatalf("inconsistent reusable ledger in working-memory snapshot = %d; want free+file %d", snapshot.effectiveAvailable, 320*mib)
	}
	overflow := facts
	overflow.observedAt = time.Now()
	overflow.liveFreeObserved = true
	overflow.liveExternalObserved = true
	overflow.liveFreePages = math.MaxUint64
	overflow.liveExternalPages = 1
	if snapshot := snapshotFromDarwinFacts(overflow); snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 {
		t.Fatalf("live pool overflow = %+v; want unknown/0", snapshot)
	}
}

func TestDarwinPolicyUsesLiveHeadroomInsteadOfLargerCachedMachEstimate(t *testing.T) {
	const mib = uint64(1 << 20)
	facts := darwinSnapshotFacts{
		observed: true, observedAt: time.Now(), pageSize: 16_384,
		freePages: 128, externalPages: 128 * 1024,
		liveFreeObserved: true, liveFreePages: 2_048,
		liveExternalObserved: true, liveExternalPages: 6_144,
		physicalFootprint: 64 * mib, virtualSize: 2_048 * mib,
	}
	snapshot := snapshotFromDarwinFacts(facts)
	if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 128*mib {
		t.Fatalf("snapshot state/headroom = %v/%d; want ready/128 MiB from live counts", snapshot.state, snapshot.effectiveAvailable)
	}
	zip := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshot}})
	if err := zip.admitWorkingMemory(t.Context(), 256*mib); !errors.Is(err, errWorkingMemoryInsufficient) {
		t.Errorf("ZIP memory admission = %v; want insufficient memory", err)
	}
	kdf := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{kdfSnapshotFromDarwinFacts(facts)}})
	profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
	if decision, cause := kdf.admitKDF(t.Context(), profile); decision != pcv3credential.KDFAdmissionDeniedInsufficient || cause != CauseInsufficient {
		t.Errorf("KDF admission = %v/%q; want insufficient memory", decision, cause)
	}
}

func TestDarwinDistinguishesZeroLiveFilePagesFromAnUnreadableCounter(t *testing.T) {
	facts := darwinSnapshotFacts{
		observed: true, observedAt: time.Now(), pageSize: 4096,
		freePages: 1024, externalPages: 4096, liveFreeObserved: true,
		physicalFootprint: 32 << 20, virtualSize: 2 << 30,
	}
	if snapshot := snapshotFromDarwinFacts(facts); snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 20<<20 {
		t.Errorf("snapshot without live file pages = %+v; want ready/20 MiB from Mach", snapshot)
	}
	facts.liveExternalObserved = true
	if snapshot := snapshotFromDarwinFacts(facts); snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 0 {
		t.Errorf("snapshot with observed zero live file pages = %+v; want ready/0", snapshot)
	}
	facts.liveFreeObserved = false
	if snapshot := snapshotFromDarwinFacts(facts); snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 {
		t.Errorf("snapshot without a complete live bracket = %+v; want unknown/0", snapshot)
	}
}

func TestDarwinMachFallbackUsesTheCurrentExternalCount(t *testing.T) {
	facts := darwinSnapshotFacts{
		observed: true, observedAt: time.Now(), pageSize: 4096,
		freePages: 120, speculativePages: 100, externalPages: 60,
		physicalFootprint: 32 << 20, virtualSize: 2 << 30,
	}
	if snapshot := snapshotFromDarwinFacts(facts); snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 80*4096 {
		t.Errorf("snapshot = %+v; want 20 raw free + 60 external pages", snapshot)
	}
	facts.speculativePages = 121
	if snapshot := snapshotFromDarwinFacts(facts); snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
		t.Errorf("snapshot = %+v; want unknown without credited headroom when speculative exceeds Mach free", snapshot)
	}
}

func TestDarwinAdmissionReportsVerifiedZeroHeadroom(t *testing.T) {
	tests := []struct {
		name   string
		change func(*darwinSnapshotFacts)
	}{
		{"no free, file-backed, or reusable pages", func(f *darwinSnapshotFacts) {
			f.freePages = 0
		}},
		{"at the address-space limit", func(f *darwinSnapshotFacts) {
			f.addressLimited = true
			f.addressLimit = f.virtualSize
		}},
		{"above a lowered address-space limit", func(f *darwinSnapshotFacts) {
			f.addressLimited = true
			f.addressLimit = f.virtualSize - f.pageSize
		}},
		{"zero address-space limit", func(f *darwinSnapshotFacts) {
			f.addressLimited = true
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := darwinSnapshotFacts{
				observed: true, observedAt: time.Now(), freePages: 1 << 20,
				pageSize: 4096, physicalFootprint: 32 << 20, virtualSize: 2 << 30,
			}
			test.change(&facts)
			kdf := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{kdfSnapshotFromDarwinFacts(facts)}})
			profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
			if decision, cause := kdf.admitKDF(t.Context(), profile); decision != pcv3credential.KDFAdmissionDeniedInsufficient || cause != CauseInsufficient {
				t.Errorf("KDF admission = %v/%q; want insufficient memory", decision, cause)
			}
			zip := newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{snapshotFromDarwinFacts(facts)}})
			if err := zip.admitWorkingMemory(t.Context(), 256<<20); !errors.Is(err, errWorkingMemoryInsufficient) {
				t.Errorf("ZIP memory admission = %v; want insufficient memory", err)
			}
		})
	}
}

func TestDarwinBothMemoryChecksPreserveTheAgeOfTheHostFacts(t *testing.T) {
	facts := darwinSnapshotFacts{
		observed: true, observedAt: time.Now().Add(-maximumSnapshotAge - time.Second),
		freePages: 1 << 20, pageSize: 4096, physicalFootprint: 32 << 20, virtualSize: 2 << 30,
	}
	for _, sample := range []Snapshot{snapshotFromDarwinFacts(facts), kdfSnapshotFromDarwinFacts(facts)} {
		if sample.state != snapshotStateReady || newAdmitter(nil).acceptFreshSnapshot(sample) {
			t.Errorf("valid Darwin facts aged beyond the freshness window became usable: %+v", sample)
		}
	}
}
