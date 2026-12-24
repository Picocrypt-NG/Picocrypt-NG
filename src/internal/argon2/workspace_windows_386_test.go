//go:build windows && 386

package argon2

import (
	"errors"
	"testing"
)

func restoreRegionHooks(t *testing.T) {
	t.Helper()
	oldReserve, oldRelease := reserveRegion, releaseRegion
	t.Cleanup(func() {
		reserveRegion, releaseRegion = oldReserve, oldRelease
		releaseFailed.Store(false)
	})
}

func TestWindowsPartialWorkspaceReleasesEveryReservation(t *testing.T) {
	restoreRegionHooks(t)
	var allocated []*block
	reserveRegion = func(size uintptr) *block {
		if len(allocated) == 2 {
			return nil
		}
		base := reserveWindowsRegion(size)
		if base != nil {
			allocated = append(allocated, base)
		}
		return base
	}
	released := 0
	releaseRegion = func(base *block) bool {
		if released >= len(allocated) || base != allocated[released] {
			t.Fatal("attempt to release an unowned region")
		}
		released++
		return releaseWindowsRegion(base)
	}
	key, err := IDKey(nil, nil, 1, 8196, 1, 32)
	if !errors.Is(err, ErrWorkspace) || key != nil || released != 2 || releaseFailed.Load() {
		t.Fatalf("partial allocation returned %v, released %d regions", err, released)
	}
}

func TestWindowsFailedReleaseDiscardsKeyAndBlocksFurtherReservations(t *testing.T) {
	restoreRegionHooks(t)
	reservations, releases := 0, 0
	reserveRegion = func(size uintptr) *block {
		reservations++
		return reserveWindowsRegion(size)
	}
	var chunks blockWorkspace
	releaseRegion = func(base *block) bool {
		if releases >= len(chunks) || base != &chunks[releases][0] {
			t.Fatal("release lost the original reservation")
		}
		for i := range chunks[releases] {
			if chunks[releases][i] != (block{}) {
				t.Fatal("workspace released before clearing")
			}
		}
		chunks[releases] = nil
		releases++
		if !releaseWindowsRegion(base) {
			t.Fatal("native release failed")
		}
		// Simulate failure after freeing the actual pages to avoid a test leak.
		return releases != 1
	}
	key, err := deriveKey(argon2id, nil, nil, nil, nil, 1, 8196, 1, 32, func(w blockWorkspace) func() {
		chunks = append(blockWorkspace(nil), w...)
		return nil
	})
	if !errors.Is(err, ErrWorkspaceRelease) || !WorkspaceReleaseFailed() || key != nil || releases != 3 {
		t.Fatalf("release failure returned %v, attempted %d releases", err, releases)
	}
	key, err = IDKey(nil, nil, 1, 32, 1, 32)
	if !errors.Is(err, ErrWorkspace) || key != nil || reservations != 3 {
		t.Fatal("an unconfirmed release allowed a new reservation")
	}
}
