package pcv3resource

import (
	"math"
	"time"
)

type darwinSnapshotFacts struct {
	observedAt        time.Time
	observed          bool
	freePages         uint64
	speculativePages  uint64
	externalPages     uint64
	pageSize          uint64
	physicalFootprint uint64
	residentBytes     uint64
	reusableBytes     uint64
	releasedHeapBytes uint64
	liveFreePages     uint64
	liveExternalPages uint64
	pageGrabs         uint64
	liveFreeObserved  bool
	virtualSize       uint64
	addressLimit      uint64
	addressLimited    bool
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
	// Mach's free_count already includes speculative_count, and
	// external_page_count includes speculative, active, and inactive
	// file-backed pages. Deduct speculative_count so speculative pages are
	// never counted twice. Anonymous (internal), wired, and compressed pages
	// are not counted.
	var reclaimableFilePages uint64
	if facts.externalPages > facts.speculativePages {
		reclaimableFilePages = facts.externalPages - facts.speculativePages
	}
	pages, ok := checkedAdd(facts.freePages, reclaimableFilePages)
	if !ok {
		return 0, false
	}

	// Go marks released heap pages MADV_FREE_REUSABLE. Keep a count of
	// reusable pages independently from the potentially cached Mach estimate.
	var reusablePages uint64
	if facts.pageSize != 0 && facts.reusableBytes <= facts.residentBytes {
		reusablePages = min(facts.reusableBytes, facts.releasedHeapBytes) / facts.pageSize
		pages = max(pages, reusablePages)
	}

	// XNU counts each page grab before handing it to the caller. Reading
	// uncached free pages, uncached file-backed pages, and this task's
	// reusable ledger inside one vm.pages_grabbed bracket bounds any page
	// movement across the three queues by pageGrabs. Mach's cached
	// host_statistics64 estimate stays separate.
	if facts.liveFreeObserved {
		livePool, ok := checkedAdd(facts.liveFreePages, facts.liveExternalPages)
		if !ok {
			return 0, false
		}
		if livePool > facts.pageGrabs {
			stillLive := livePool - facts.pageGrabs
			if combined, ok := checkedAdd(stillLive, reusablePages); ok {
				pages = max(pages, combined)
			}
		}
	}
	return pages, true
}

func normalizeDarwinSnapshotFacts(facts darwinSnapshotFacts) (uint64, uint64, bool) {
	pages, ok := availableDarwinPages(facts)
	if !ok || !facts.observed || pages == 0 || facts.pageSize == 0 ||
		pages > math.MaxUint64/facts.pageSize ||
		facts.physicalFootprint == 0 || facts.virtualSize == 0 ||
		(!facts.addressLimited && facts.addressLimit != 0) {
		return 0, 0, false
	}

	effective := pages * facts.pageSize
	if facts.addressLimited {
		if facts.addressLimit == 0 || facts.virtualSize >= facts.addressLimit {
			return 0, 0, false
		}
		effective = min(effective, facts.addressLimit-facts.virtualSize)
	}
	if effective == 0 {
		return 0, 0, false
	}
	return effective, facts.physicalFootprint, true
}
