//go:build darwin && cgo

package pcv3resource

/*
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <mach/task_info.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/resource.h>
#include <sys/sysctl.h>

typedef struct {
	uint64_t free_pages;
	uint64_t speculative_pages;
	uint64_t external_pages;
	uint64_t page_size;
	uint64_t physical_footprint;
	uint64_t resident_bytes;
	uint64_t reusable_bytes;
	uint64_t live_free_pages;
	uint64_t live_external_pages;
	uint64_t page_grabs;
	bool live_free_observed;
	bool live_external_observed;
	uint64_t virtual_size;
	uint64_t address_limit;
	int address_limited;
} pcv3_darwin_snapshot;

static bool pcv3_read_sysctl(const char *name, void *value, size_t size) {
	size_t length = size;
	return sysctlbyname(name, value, &length, NULL, 0) == 0 && length == size;
}

static int pcv3_read_darwin_snapshot(pcv3_darwin_snapshot *out) {
	if (out == NULL) {
		return 0;
	}

	host_t host = mach_host_self();
	vm_size_t page_size = 0;
	vm_statistics64_data_t memory;
	mach_msg_type_number_t memory_count = HOST_VM_INFO64_COUNT;
	kern_return_t status = host_page_size(host, &page_size);
	if (status == KERN_SUCCESS) {
		status = host_statistics64(
			host,
			HOST_VM_INFO64,
			(host_info64_t)&memory,
			&memory_count
		);
	}
	mach_port_deallocate(mach_task_self(), host);
	if (status != KERN_SUCCESS || memory_count < HOST_VM_INFO64_REV1_COUNT ||
		page_size == 0 ||
		(uint64_t)memory.free_count > UINT64_MAX / (uint64_t)page_size) {
		return 0;
	}

	uint64_t grabs_before = 0, grabs_after = 0;
	unsigned int live_free_pages = 0;
	unsigned int live_external_pages = 0;
	bool live_free_observed =
		pcv3_read_sysctl("vm.pages_grabbed", &grabs_before, sizeof(grabs_before)) &&
		pcv3_read_sysctl("vm.page_free_count", &live_free_pages, sizeof(live_free_pages));
	task_vm_info_data_t task_memory;
	mach_msg_type_number_t task_count = TASK_VM_INFO_COUNT;
	status = task_info(
		mach_task_self(),
		TASK_VM_INFO,
		(task_info_t)&task_memory,
		&task_count
	);
	if (status != KERN_SUCCESS || task_count < TASK_VM_INFO_REV1_COUNT ||
		task_memory.phys_footprint == 0 || task_memory.virtual_size == 0) {
		return 0;
	}

	bool live_external_observed = live_free_observed &&
		pcv3_read_sysctl("vm.page_pageable_external_count", &live_external_pages, sizeof(live_external_pages));
	if (live_free_observed &&
		pcv3_read_sysctl("vm.pages_grabbed", &grabs_after, sizeof(grabs_after)) &&
		grabs_after >= grabs_before) {
		out->live_free_pages = live_free_pages;
		out->live_external_pages = live_external_observed ? live_external_pages : 0;
		out->page_grabs = grabs_after - grabs_before;
		out->live_free_observed = true;
		out->live_external_observed = live_external_observed;
	}

	struct rlimit address_space;
	if (getrlimit(RLIMIT_AS, &address_space) != 0) {
		return 0;
	}

	out->free_pages = (uint64_t)memory.free_count;
	out->speculative_pages = (uint64_t)memory.speculative_count;
	out->external_pages = (uint64_t)memory.external_page_count;
	out->page_size = (uint64_t)page_size;
	out->physical_footprint = (uint64_t)task_memory.phys_footprint;
	out->resident_bytes = (uint64_t)task_memory.resident_size;
	out->reusable_bytes = (uint64_t)task_memory.reusable;
	out->virtual_size = (uint64_t)task_memory.virtual_size;
	out->address_limited = address_space.rlim_cur != RLIM_INFINITY;
	out->address_limit = out->address_limited ? (uint64_t)address_space.rlim_cur : 0;
	return 1;
}
*/
import "C"

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"runtime"
	"time"
)

type darwinSnapshotProvider struct{}

func newPlatformSnapshotProvider() snapshotProvider {
	return darwinSnapshotProvider{}
}

func (darwinSnapshotProvider) Snapshot(ctx context.Context) Snapshot {
	return snapshotFromDarwinFacts(observeDarwinSnapshotFacts(ctx))
}

func (darwinSnapshotProvider) snapshotForKDF(
	ctx context.Context,
	_ pcv3credential.KDFProfile,
) Snapshot {
	facts := observeDarwinSnapshotFacts(ctx)
	return kdfSnapshotFromDarwinFacts(facts)
}

func observeDarwinSnapshotFacts(ctx context.Context) darwinSnapshotFacts {
	if ctx == nil || ctx.Err() != nil {
		return darwinSnapshotFacts{}
	}
	started := time.Now()
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	facts := readDarwinSnapshotFacts(ctx)
	facts.observedAt = started
	facts.releasedHeapBytes = memory.HeapReleased
	return facts
}

func readDarwinSnapshotFacts(ctx context.Context) darwinSnapshotFacts {
	if ctx == nil || ctx.Err() != nil {
		return darwinSnapshotFacts{}
	}

	var facts C.pcv3_darwin_snapshot
	if C.pcv3_read_darwin_snapshot(&facts) == 0 {
		return darwinSnapshotFacts{}
	}

	return darwinSnapshotFacts{
		observed:             ctx.Err() == nil,
		freePages:            uint64(facts.free_pages),
		speculativePages:     uint64(facts.speculative_pages),
		externalPages:        uint64(facts.external_pages),
		pageSize:             uint64(facts.page_size),
		physicalFootprint:    uint64(facts.physical_footprint),
		residentBytes:        uint64(facts.resident_bytes),
		reusableBytes:        uint64(facts.reusable_bytes),
		liveFreePages:        uint64(facts.live_free_pages),
		liveExternalPages:    uint64(facts.live_external_pages),
		pageGrabs:            uint64(facts.page_grabs),
		liveFreeObserved:     bool(facts.live_free_observed),
		liveExternalObserved: bool(facts.live_external_observed),
		virtualSize:          uint64(facts.virtual_size),
		addressLimit:         uint64(facts.address_limit),
		addressLimited:       facts.address_limited != 0,
	}
}
