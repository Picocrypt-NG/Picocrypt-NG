//go:build windows && 386

package argon2

import (
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Decommitting Go heap pages leaves their addresses reserved. On 32-bit
// Windows that can prevent the next fixed-profile admission in the same process.
var (
	ntdll         = windows.NewLazySystemDLL("ntdll.dll")
	ntAllocate    = ntdll.NewProc("NtAllocateVirtualMemory")
	ntFree        = ntdll.NewProc("NtFreeVirtualMemory")
	reserveRegion = reserveWindowsRegion
	releaseRegion = releaseWindowsRegion
	releaseFailed atomic.Bool
)

// WorkspaceReleaseFailed reports whether the allocator has disabled further use.
func WorkspaceReleaseFailed() bool { return releaseFailed.Load() }

func allocateBlocks(count uint32) ([]block, error) {
	if count == 0 || count > workspaceChunkBlocks || WorkspaceReleaseFailed() {
		return nil, ErrWorkspace
	}
	base := reserveRegion(uintptr(count) * unsafe.Sizeof(block{}))
	if base == nil {
		return nil, ErrWorkspace
	}
	// Each region is page-aligned and contains only pointer-free blocks.
	return unsafe.Slice(base, count), nil //nolint:gosec // G103: the native region covers count blocks, capped at 4 MiB above.
}

func (workspace blockWorkspace) release() error {
	var err error
	for i, chunk := range workspace {
		workspace[i] = nil
		if !releaseRegion(&chunk[0]) {
			// Never accumulate unconfirmed reservations across operations.
			releaseFailed.Store(true)
			err = ErrWorkspaceRelease
		}
	}
	return err
}

func reserveWindowsRegion(size uintptr) *block {
	if ntAllocate.Find() != nil || ntFree.Find() != nil {
		return nil
	}
	// Receive the pointer through the native out parameter. Windows rounds
	// size up to whole pages and zero-initializes committed memory.
	var base *block
	status, _, _ := ntAllocate.Call(uintptr(windows.CurrentProcess()),
		uintptr(unsafe.Pointer(&base)), 0, uintptr(unsafe.Pointer(&size)), //nolint:gosec // G103: synchronous PVOID and SIZE_T out parameters.
		windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	if status != 0 {
		return nil
	}
	return base
}

func releaseWindowsRegion(base *block) bool {
	// MEM_RELEASE requires the original base and zero input size.
	var size uintptr
	status, _, _ := ntFree.Call(uintptr(windows.CurrentProcess()),
		uintptr(unsafe.Pointer(&base)), uintptr(unsafe.Pointer(&size)), windows.MEM_RELEASE) //nolint:gosec // G103: synchronous native call with local in/out parameters.
	return status == 0
}
