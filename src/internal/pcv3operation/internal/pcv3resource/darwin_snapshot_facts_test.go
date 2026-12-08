package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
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
	overflow.liveFreePages = math.MaxUint64
	overflow.liveExternalPages = 1
	if snapshot := snapshotFromDarwinFacts(overflow); snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 {
		t.Fatalf("live pool overflow = %+v; want unknown/0", snapshot)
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
