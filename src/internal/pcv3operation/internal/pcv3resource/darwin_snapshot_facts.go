package pcv3resource

import (
	"math"
	"time"
)

type darwinSnapshotFacts struct {
	observedAt           time.Time
	observed             bool
	freePages            uint64
	speculativePages     uint64
	externalPages        uint64
	pageSize             uint64
	physicalFootprint    uint64
	residentBytes        uint64
	reusableBytes        uint64
	releasedHeapBytes    uint64
	liveFreePages        uint64
	liveExternalPages    uint64
	pageGrabs            uint64
	liveFreeObserved     bool
	liveExternalObserved bool
	virtualSize          uint64
	addressLimit         uint64
	addressLimited       bool
}

func kdfSnapshotFromDarwinFacts(facts darwinSnapshotFacts) Snapshot {
	return snapshotFromDarwinFacts(facts)
}

func snapshotFromDarwinFacts(facts darwinSnapshotFacts) Snapshot {
	effective, reserve, ok := normalizeDarwinSnapshotFacts(facts)
	if !ok {
		return newSnapshotAt(snapshotSourceDarwin, snapshotStateUnknown, 0, 0, 0, false, facts.observedAt)
	}
	return newSnapshotAt(snapshotSourceDarwin, snapshotStateReady, effective, 0, reserve, false, facts.observedAt)
}

func availableDarwinPages(facts darwinSnapshotFacts) (uint64, bool) {
	// Mach folds the sampled speculative count into free_count. Recover raw
	// free pages before adding the separately sampled file-backed pages.
	if facts.speculativePages > facts.freePages {
		return 0, false
	}
	cachedPages, ok := checkedAdd(facts.freePages-facts.speculativePages, facts.externalPages)
	if !ok {
		return 0, false
	}

	// Go marks released heap pages MADV_FREE_REUSABLE. Limit the estimate
	// to both the task's resident reusable pages and Go's released heap.
	var reusablePages uint64
	if facts.reusableBytes <= facts.residentBytes {
		reusablePages = min(facts.reusableBytes, facts.releasedHeapBytes) / facts.pageSize
	}

	if !facts.liveFreeObserved {
		return max(cachedPages, reusablePages), true
	}
	livePool := facts.liveFreePages
	if facts.liveExternalObserved {
		livePool, ok = checkedAdd(livePool, facts.liveExternalPages)
		if !ok {
			return 0, false
		}
	}
	// Discount allocations recorded between the live reads. File cache and
	// reusable heap are estimates of reclaimable backing at the phase boundary.
	livePages, ok := checkedAdd(livePool-min(livePool, facts.pageGrabs), reusablePages)
	if !ok {
		return 0, false
	}
	if facts.liveExternalObserved {
		// A complete live observation supersedes the older Mach estimate.
		return livePages, true
	}
	return max(cachedPages, livePages), true
}

func normalizeDarwinSnapshotFacts(facts darwinSnapshotFacts) (uint64, uint64, bool) {
	if !facts.observed || facts.pageSize == 0 ||
		facts.physicalFootprint == 0 || facts.virtualSize == 0 ||
		(facts.liveExternalObserved && !facts.liveFreeObserved) ||
		(!facts.addressLimited && facts.addressLimit != 0) {
		return 0, 0, false
	}
	pages, ok := availableDarwinPages(facts)
	if !ok || pages > math.MaxUint64/facts.pageSize {
		return 0, 0, false
	}

	effective := pages * facts.pageSize
	if facts.addressLimited {
		effective = min(effective, facts.addressLimit-min(facts.addressLimit, facts.virtualSize))
	}
	return effective, facts.physicalFootprint, true
}
