//go:build windows

package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"errors"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/windows"
)

const windowsTestMiB = uint64(1 << 20)

func validWindowsSnapshotFacts() windowsSnapshotFacts {
	return windowsSnapshotFacts{
		observed: true,
		status: memoryStatusEx{
			memoryLoad:        50,
			totalPhysical:     16_384 * windowsTestMiB,
			availablePhysical: 4_096 * windowsTestMiB,
			totalCommit:       24_576 * windowsTestMiB,
			availableCommit:   6_144 * windowsTestMiB,
			totalVirtual:      131_072 * windowsTestMiB,
			availableVirtual:  8_192 * windowsTestMiB,
		},
		privateCommit: 256 * windowsTestMiB,
	}
}

func TestWindowsMemoryReadDelayCountsTowardsAdmissionFreshness(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delay     time.Duration
		wantKDF   pcv3credential.KDFAdmission
		wantCause Cause
		wantZIP   error
	}{
		{"fresh", maximumSnapshotAge, pcv3credential.KDFAdmissionGranted, CauseNone, nil},
		{"stale", maximumSnapshotAge + time.Nanosecond, pcv3credential.KDFAdmissionDeniedUnknown, CauseObservationUnavailable, errWorkingMemoryUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				facts := validWindowsSnapshotFacts()
				observer := windowsSnapshotObserver{
					jobMembership: func() (bool, bool) { return true, true },
					memoryStatus: func() (memoryStatusEx, bool) {
						time.Sleep(tc.delay)
						return facts.status, true
					},
					privateCommit: func() (uint64, bool) { return facts.privateCommit, true },
					alloc:         func(uintptr, uintptr, uint32, uint32) (uintptr, error) { return 1, nil },
					free:          func(uintptr, uintptr, uint32) error { return nil },
				}
				admitter := func(requested uint64) *resourceAdmitter {
					sample := observer.observe(t.Context(), requested)
					return newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{sample}})
				}
				profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
				got, cause := admitter(uint64(profile.MemoryKiB)*1024).admitKDF(t.Context(), profile)
				if got != tc.wantKDF || cause != tc.wantCause {
					t.Errorf("KDF after %s reading memory = %v, %v; want %v, %v", tc.delay, got, cause, tc.wantKDF, tc.wantCause)
				}
				const zipBytes = 256 << 20
				if err := admitter(zipBytes).admitWorkingMemory(t.Context(), zipBytes); !errors.Is(err, tc.wantZIP) {
					t.Errorf("ZIP after %s reading memory = %v; want %v", tc.delay, err, tc.wantZIP)
				}
			})
		})
	}
}

func TestWindowsSnapshotRejectsJobMembershipChangeDuringMemoryReads(t *testing.T) {
	facts := validWindowsSnapshotFacts()
	outsideJob := true
	observer := windowsSnapshotObserver{
		jobMembership: func() (bool, bool) { return !outsideJob, true },
		memoryStatus:  func() (memoryStatusEx, bool) { return facts.status, true },
		privateCommit: func() (uint64, bool) {
			outsideJob = false
			return facts.privateCommit, true
		},
	}
	snapshot := observer.observe(context.Background(), 1<<20)
	if snapshot.state != snapshotStateUnknown ||
		snapshot.unavailableCause != CauseWindowsJobLimits ||
		snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
		t.Fatalf("snapshot after membership changed = %+v; want unknown job limits without usable memory facts", snapshot)
	}
}

func TestWindowsSnapshotNormalizationUsesMinimumApplicableHeadroom(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*windowsSnapshotFacts)
		want   uint64
	}{
		{
			name: "immediately available physical memory",
			want: 4_096 * windowsTestMiB,
		},
		{
			name: "available commit",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.status.availableCommit = 3_072 * windowsTestMiB
			},
			want: 3_072 * windowsTestMiB,
		},
		{
			name: "calling process virtual address headroom",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.status.availableVirtual = 2_048 * windowsTestMiB
			},
			want: 2_048 * windowsTestMiB,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := validWindowsSnapshotFacts()
			if test.mutate != nil {
				test.mutate(&facts)
			}

			snapshot := snapshotFromWindowsFacts(facts, time.Now())
			if snapshot.source != snapshotSourceWindows || snapshot.state != snapshotStateReady {
				t.Fatalf("snapshot source/state = %v/%v; want Windows/ready", snapshot.source, snapshot.state)
			}
			if snapshot.effectiveAvailable != test.want {
				t.Fatalf("effective available = %d; want checked minimum %d", snapshot.effectiveAvailable, test.want)
			}
			if snapshot.platformThreshold != 0 {
				t.Fatalf("platform threshold = %d; want zero for conservative desktop headroom", snapshot.platformThreshold)
			}
			if snapshot.codeOwnedReserve != 256*windowsTestMiB {
				t.Fatalf("code-owned reserve = %d; want same-snapshot private commit %d", snapshot.codeOwnedReserve, 256*windowsTestMiB)
			}
		})
	}
}

func TestWindowsSnapshotNormalizationFailsClosedOnUncertainFacts(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*windowsSnapshotFacts)
	}{
		{
			name: "native API failure",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.observed = false
			},
		},
		{
			name: "invalid memory load",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.status.memoryLoad = 101
			},
		},
		{
			name: "physical availability exceeds total",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.status.availablePhysical = facts.status.totalPhysical + 1
			},
		},
		{
			name: "commit availability exceeds total",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.status.availableCommit = facts.status.totalCommit + 1
			},
		},
		{
			name: "virtual availability exceeds address space",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.status.availableVirtual = facts.status.totalVirtual + 1
			},
		},
		{
			name: "zero current-process footprint",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.privateCommit = 0
			},
		},
		{
			name: "overflow-sized footprint exceeds finite commit limit",
			mutate: func(facts *windowsSnapshotFacts) {
				facts.privateCommit = math.MaxUint64
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			facts := validWindowsSnapshotFacts()
			test.mutate(&facts)
			snapshot := snapshotFromWindowsFacts(facts, time.Now())
			if snapshot.source != snapshotSourceWindows || snapshot.state != snapshotStateUnknown {
				t.Fatalf("snapshot source/state = %v/%v; want Windows/unknown", snapshot.source, snapshot.state)
			}
			if snapshot.effectiveAvailable != 0 || snapshot.platformThreshold != 0 || snapshot.codeOwnedReserve != 0 {
				t.Fatalf("failed snapshot exposed facts: available=%d threshold=%d reserve=%d", snapshot.effectiveAvailable, snapshot.platformThreshold, snapshot.codeOwnedReserve)
			}
		})
	}
}

func TestWindowsZeroHeadroomRefusesKDFAndZIPWithoutJobProbe(t *testing.T) {
	profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
	for _, test := range []struct {
		name string
		zero func(*memoryStatusEx)
	}{
		{"physical", func(s *memoryStatusEx) { s.availablePhysical = 0 }},
		{"commit", func(s *memoryStatusEx) { s.availableCommit = 0 }},
		{"address-space", func(s *memoryStatusEx) { s.availableVirtual = 0 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			facts := validWindowsSnapshotFacts()
			test.zero(&facts.status)
			for _, inJob := range []bool{false, true} {
				observer := windowsSnapshotObserver{
					jobMembership: func() (bool, bool) { return inJob, true },
					memoryStatus:  func() (memoryStatusEx, bool) { return facts.status, true },
					privateCommit: func() (uint64, bool) { return facts.privateCommit, true },
					alloc: func(uintptr, uintptr, uint32, uint32) (uintptr, error) {
						t.Fatal("a confirmed zero headroom must not start a commit probe")
						return 0, nil
					},
				}
				admitter := func(requested uint64) *resourceAdmitter {
					return newAdmitter(&scriptedSnapshotProvider{snapshots: []Snapshot{observer.observe(t.Context(), requested)}})
				}
				if got, cause := admitter(uint64(profile.MemoryKiB)*1024).admitKDF(t.Context(), profile); got != pcv3credential.KDFAdmissionDeniedInsufficient || cause != CauseInsufficient {
					t.Errorf("KDF in Job=%t gave %v/%q; want insufficient memory", inJob, got, cause)
				}
				const zipBytes = 1 << 20
				if err := admitter(zipBytes).admitWorkingMemory(t.Context(), zipBytes); !errors.Is(err, errWorkingMemoryInsufficient) {
					t.Errorf("ZIP in Job=%t gave %v; want insufficient memory", inJob, err)
				}
			}
		})
	}
}

func windowsProcessOutsideJob() bool {
	member, known := windowsJobMembership()
	return known && !member
}

func TestWindowsJobCommitReleaseFailureRefusesFurtherCharges(t *testing.T) {
	const requested = uint64(96 << 20)
	facts := validWindowsSnapshotFacts()
	calls, frees := 0, 0
	observer := windowsSnapshotObserver{
		jobMembership: func() (bool, bool) { return true, true },
		memoryStatus:  func() (memoryStatusEx, bool) { return facts.status, true },
		privateCommit: func() (uint64, bool) { return facts.privateCommit, true },
		alloc: func(addr, size uintptr, typ, prot uint32) (uintptr, error) {
			calls++
			if addr != 0 || uint64(size) != requested+facts.privateCommit || typ != windows.MEM_RESERVE|windows.MEM_COMMIT || prot != windows.PAGE_READWRITE {
				t.Fatalf("unexpected allocation: %d / %d / %#x / %#x", addr, size, typ, prot)
			}
			return 0x12340000, nil
		},
		free: func(addr, size uintptr, typ uint32) error {
			frees++
			if addr != 0x12340000 || size != 0 || typ != windows.MEM_RELEASE {
				t.Fatalf("unexpected release: %#x / %d / %#x", addr, size, typ)
			}
			return windows.ERROR_INVALID_ADDRESS
		},
	}
	for range 2 {
		if got := observer.observe(context.Background(), requested); got.state != snapshotStateUnknown ||
			got.unavailableCause != CauseWorkspaceRelease || got.effectiveAvailable != 0 {
			t.Fatalf("unreleased charge granted or misdiagnosed: %v", got)
		}
	}
	if calls != 1 || frees != 1 {
		t.Fatalf("unreleased charge allowed another attempt: allocations=%d releases=%d", calls, frees)
	}
}

func TestWindowsJobCommitOnlyClassifiesResourceErrorsAsInsufficient(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want Cause
	}{
		{windows.ERROR_COMMITMENT_LIMIT, CauseInsufficient},
		{windows.ERROR_NOT_ENOUGH_MEMORY, CauseInsufficient},
		{windows.ERROR_NOT_ENOUGH_QUOTA, CauseInsufficient},
		{windows.ERROR_ACCESS_DENIED, CauseWindowsJobLimits},
	} {
		probe := windowsSnapshotObserver{alloc: func(uintptr, uintptr, uint32, uint32) (uintptr, error) { return 0, tc.err }}
		if got := probe.probeLocked(context.Background(), 1<<20); got != tc.want {
			t.Errorf("%v = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestWindowsUnverifiedJobCannotUsePassiveHostHeadroom(t *testing.T) {
	for _, tc := range []struct {
		name          string
		requested     uint64
		member, known bool
	}{
		{"membership call failed", 1 << 20, false, false},
		{"no requested size inside job", 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			observer := windowsSnapshotObserver{jobMembership: func() (bool, bool) { return tc.member, tc.known }}
			got := observer.observe(context.Background(), tc.requested)
			if got.state != snapshotStateUnknown || got.unavailableCause != CauseWindowsJobLimits || got.effectiveAvailable != 0 {
				t.Fatalf("unproven job permitted admission: %+v", got)
			}
		})
	}
}

func TestWindowsOverlappingRequestsCannotObserveEachOthersCommit(t *testing.T) {
	facts := validWindowsSnapshotFacts()
	firstCharge := make(chan struct{})
	secondStarted := make(chan struct{})
	var charged atomic.Bool
	var startedSecond sync.Once
	var first sync.Once
	observer := windowsSnapshotObserver{}
	observer.jobMembership = func() (bool, bool) {
		if charged.Load() {
			startedSecond.Do(func() { close(secondStarted) })
		}
		return true, true
	}
	checkCounterRead := func(name string) {
		t.Helper()
		if observer.mu.TryLock() {
			observer.mu.Unlock()
			t.Errorf("%s read outside the job charge transaction", name)
		}
		if charged.Load() {
			t.Errorf("%s counted another request's temporary commitment", name)
		}
	}
	observer.memoryStatus = func() (memoryStatusEx, bool) {
		checkCounterRead("system memory")
		return facts.status, true
	}
	observer.privateCommit = func() (uint64, bool) {
		checkCounterRead("private commit")
		return facts.privateCommit, true
	}
	observer.alloc = func(uintptr, uintptr, uint32, uint32) (uintptr, error) {
		charged.Store(true)
		first.Do(func() {
			close(firstCharge)
			select {
			case <-secondStarted:
			case <-time.After(5 * time.Second):
				t.Error("second request did not reach the observer")
			}
		})
		return 0x12340000, nil
	}
	observer.free = func(uintptr, uintptr, uint32) error {
		charged.Store(false)
		return nil
	}
	results := make(chan Snapshot, 2)
	go func() { results <- observer.observe(t.Context(), 1<<30) }()
	select {
	case <-firstCharge:
	case <-time.After(5 * time.Second):
		t.Fatal("first request did not reach its OS charge")
	}
	go func() { results <- observer.observe(t.Context(), 256<<20) }()
	for range 2 {
		select {
		case got := <-results:
			if got.state != snapshotStateReady || got.codeOwnedReserve != facts.privateCommit {
				t.Fatalf("shared temporary charge distorted observation: %+v", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("job observation did not finish")
		}
	}
}
