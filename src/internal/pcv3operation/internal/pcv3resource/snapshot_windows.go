//go:build windows

package pcv3resource

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                    = windows.NewLazySystemDLL("kernel32.dll")
	psapi                       = windows.NewLazySystemDLL("psapi.dll")
	globalMemoryStatusEx        = kernel32.NewProc("GlobalMemoryStatusEx")
	isProcessInJob              = kernel32.NewProc("IsProcessInJob")
	getProcessMemoryInformation = psapi.NewProc("GetProcessMemoryInfo")
)

type windowsSnapshotProvider struct{}

type windowsSnapshotFacts struct {
	observed      bool
	status        memoryStatusEx
	privateCommit uint64
}

type memoryStatusEx struct {
	length                uint32
	memoryLoad            uint32
	totalPhysical         uint64
	availablePhysical     uint64
	totalCommit           uint64
	availableCommit       uint64
	totalVirtual          uint64
	availableVirtual      uint64
	availableExtendedVirt uint64
}

type processMemoryCountersEx struct {
	size                       uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
	privateUsage               uintptr
}

func newPlatformSnapshotProvider() snapshotProvider {
	return windowsSnapshotProvider{}
}

func (p windowsSnapshotProvider) Snapshot(ctx context.Context) Snapshot {
	return p.snapshotForRequest(ctx, 0)
}

func (windowsSnapshotProvider) snapshotForRequest(ctx context.Context, requested uint64) Snapshot {
	return nativeWindowsObserver.observe(ctx, requested)
}

type windowsSnapshotObserver struct {
	mu            sync.Mutex
	releaseFailed atomic.Bool
	jobMembership func() (bool, bool)
	memoryStatus  func() (memoryStatusEx, bool)
	privateCommit func() (uint64, bool)
	alloc         func(uintptr, uintptr, uint32, uint32) (uintptr, error)
	free          func(uintptr, uintptr, uint32) error
}

var nativeWindowsObserver = windowsSnapshotObserver{
	jobMembership: windowsJobMembership, memoryStatus: readWindowsMemoryStatus, privateCommit: readWindowsPrivateCommit,
	alloc: windows.VirtualAlloc, free: windows.VirtualFree,
}

// ProbeReleaseFailed remains true after an unconfirmed Windows Job charge release.
func ProbeReleaseFailed() bool { return nativeWindowsObserver.releaseFailed.Load() }

func (observer *windowsSnapshotObserver) observe(ctx context.Context, requested uint64) Snapshot {
	if ctx == nil || ctx.Err() != nil {
		return unavailableWindowsSnapshot(CauseObservationUnavailable)
	}
	inJob, known := observer.jobMembership()
	if !known || (inJob && requested == 0) {
		return unavailableWindowsSnapshot(CauseWindowsJobLimits)
	}
	if inJob {
		// A temporary charge raises this process's private commit and reduces
		// its available commit. Other snapshots must not observe our own probe.
		observer.mu.Lock()
		defer observer.mu.Unlock()
		if ctx.Err() != nil {
			return unavailableWindowsSnapshot(CauseObservationUnavailable)
		}
		if observer.releaseFailed.Load() {
			return unavailableWindowsSnapshot(CauseWorkspaceRelease)
		}
	}
	observedAt := time.Now()
	status, ok := observer.memoryStatus()
	if !ok {
		return unavailableWindowsSnapshot(CauseWindowsSystemMemory)
	}
	footprint, ok := observer.privateCommit()
	if !ok || footprint > status.totalCommit {
		return unavailableWindowsSnapshot(CauseWindowsProcessMemory)
	}
	// A process can join a job while Windows is collecting the memory counters.
	if currentJob, known := observer.jobMembership(); !known || currentJob != inJob {
		return unavailableWindowsSnapshot(CauseWindowsJobLimits)
	}
	snapshot := snapshotFromWindowsFacts(windowsSnapshotFacts{
		observed: ctx.Err() == nil, status: status, privateCommit: footprint,
	}, observedAt)
	if inJob && snapshot.state == snapshotStateReady {
		return verifyWindowsJobCommit(ctx, snapshot, requested, observer.probeLocked)
	}
	return snapshot
}

func unavailableWindowsSnapshot(cause Cause) Snapshot {
	snapshot := newSnapshot(snapshotSourceWindows, snapshotStateUnknown, 0, 0, 0)
	snapshot.unavailableCause = cause
	return snapshot
}

func snapshotFromWindowsFacts(facts windowsSnapshotFacts, observedAt time.Time) Snapshot {
	effective, reserve, ok := normalizeWindowsSnapshotFacts(facts)
	if !ok {
		return unavailableWindowsSnapshot(CauseObservationUnavailable)
	}
	return newSnapshotAt(snapshotSourceWindows, snapshotStateReady, effective, 0, reserve, false, observedAt)
}

func normalizeWindowsSnapshotFacts(facts windowsSnapshotFacts) (uint64, uint64, bool) {
	if !facts.observed || !validWindowsMemoryStatus(facts.status) ||
		facts.privateCommit == 0 || facts.privateCommit > facts.status.totalCommit {
		return 0, 0, false
	}

	effective := min(
		facts.status.availablePhysical,
		facts.status.availableCommit,
		facts.status.availableVirtual,
	)
	return effective, facts.privateCommit, true
}

func readWindowsMemoryStatus() (memoryStatusEx, bool) {
	var status memoryStatusEx
	status.length = uint32(unsafe.Sizeof(status))
	result, _, _ := globalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	if result == 0 || !validWindowsMemoryStatus(status) {
		return memoryStatusEx{}, false
	}
	return status, true
}

func validWindowsMemoryStatus(status memoryStatusEx) bool {
	if status.memoryLoad > 100 ||
		status.totalPhysical == 0 ||
		status.availablePhysical > status.totalPhysical ||
		status.totalCommit == 0 ||
		status.availableCommit > status.totalCommit ||
		status.totalVirtual == 0 ||
		status.availableVirtual > status.totalVirtual {
		return false
	}
	return true
}

func readWindowsPrivateCommit() (uint64, bool) {
	var counters processMemoryCountersEx
	counters.size = uint32(unsafe.Sizeof(counters))
	result, _, _ := getProcessMemoryInformation.Call(
		uintptr(windows.CurrentProcess()),
		uintptr(unsafe.Pointer(&counters)),
		uintptr(counters.size),
	)
	if result == 0 || counters.privateUsage == 0 {
		return 0, false
	}
	return uint64(counters.privateUsage), true
}

func windowsJobMembership() (inJob, known bool) {
	var member int32
	result, _, _ := isProcessInJob.Call(
		uintptr(windows.CurrentProcess()),
		0,
		uintptr(unsafe.Pointer(&member)),
	)
	return member != 0, result != 0
}

// The OS charges all applicable jobs, including ancestors with other active
// processes. Never touch the pages. A charge is only a point-in-time proof for
// this request, not a reservation for later allocations.
func (observer *windowsSnapshotObserver) probeLocked(ctx context.Context, required uint64) Cause {
	if ctx.Err() != nil || required == 0 || required > maxWindowsJobProbeBytes {
		return CauseWindowsJobLimits
	}
	address, err := observer.alloc(0, uintptr(required), windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	if err != nil {
		switch {
		case errors.Is(err, windows.ERROR_COMMITMENT_LIMIT), errors.Is(err, windows.ERROR_NOT_ENOUGH_MEMORY), errors.Is(err, windows.ERROR_NOT_ENOUGH_QUOTA):
			return CauseInsufficient
		default:
			return CauseWindowsJobLimits
		}
	}
	if err := observer.free(address, 0, windows.MEM_RELEASE); err != nil {
		// Avoid accumulating another charge if the process cannot release this one.
		observer.releaseFailed.Store(true)
		return CauseWorkspaceRelease
	}
	return CauseNone
}
