//go:build linux && !android

package pcv3resource

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxLinuxFactBytes  = 64 << 10
	maxMountInfoBytes  = 1 << 20
	maxCgroupPathDepth = 64
	maxLinuxPathBytes  = 4096
	// Linux cgroup v1 represents an unlimited memory limit with a page-aligned
	// value close to MaxInt64. Values this large cannot constrain a process on
	// a supported address space and are omitted rather than treated as zero.
	v1UnlimitedLimit = uint64(1) << 60
)

type linuxSnapshotProvider struct {
	procRootPath       string
	filesystemRootPath string
	mountID            func(context.Context, *os.Root, *os.File) (uint64, bool)
}

type linuxProcessMemory struct {
	virtual  uint64
	resident uint64
}

type linuxMemoryLimit struct {
	finite bool
	bytes  uint64
}

type linuxMemoryLimits struct {
	addressSpace linuxMemoryLimit
	data         linuxMemoryLimit
}

func (limit linuxMemoryLimit) fitsWorkspace(requested uint64) bool {
	if !limit.finite {
		return true
	}
	pageSize := os.Getpagesize()
	if pageSize < 1 {
		return false
	}
	return requested <= limit.bytes-limit.bytes%uint64(pageSize)
}

type linuxCgroupKind uint8

const (
	linuxCgroupNone linuxCgroupKind = iota
	linuxCgroupV1
	linuxCgroupV2
)

type linuxCgroupSelection struct {
	kind       linuxCgroupKind
	membership string
}

type linuxMount struct {
	id                uint64
	kind              linuxCgroupKind
	device            string
	root              string
	mountPoint        string
	encodedMountPoint string
}

func newPlatformSnapshotProvider() snapshotProvider {
	return linuxSnapshotProvider{
		procRootPath:       "/proc",
		filesystemRootPath: "/",
		mountID:            readLinuxMountID,
	}
}

// Heap scavenging releases physical pages, not their virtual mappings. Refuse
// a workspace that exceeds the process limits before forcing GC.
// Passing this check grants nothing; the full fresh snapshot still follows GC.
func (provider linuxSnapshotProvider) preflightAddressSpace(ctx context.Context, bytes uint64) error {
	if ctx == nil || provider.procRootPath == "" || bytes == 0 {
		return errWorkingMemoryUnknown
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	procRoot, err := os.OpenRoot(provider.procRootPath)
	if err != nil {
		return errWorkingMemoryUnknown
	}
	contents, limitsOK := readLinuxFact(ctx, procRoot, "self/limits", maxLinuxFactBytes)
	limits, parsed := parseLinuxMemoryLimits(contents)
	var process linuxProcessMemory
	var processOK bool
	if limitsOK && parsed && limits.addressSpace.finite {
		status, statusOK := readLinuxFact(ctx, procRoot, "self/status", maxLinuxFactBytes)
		process, processOK = parseLinuxProcessMemory(status)
		processOK = processOK && statusOK
	}
	closeErr := procRoot.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if closeErr != nil || !limitsOK || !parsed || (limits.addressSpace.finite && !processOK) {
		return errWorkingMemoryUnknown
	}
	if !limits.data.fitsWorkspace(bytes) ||
		(limits.addressSpace.finite && limits.addressSpace.bytes-min(limits.addressSpace.bytes, process.virtual) < bytes) {
		return errWorkingMemoryInsufficient
	}
	return nil
}

func (provider linuxSnapshotProvider) Snapshot(ctx context.Context) Snapshot {
	return provider.snapshotForRequest(ctx, 0)
}

func (provider linuxSnapshotProvider) snapshotForRequest(ctx context.Context, requested uint64) Snapshot {
	observedAt := time.Now()
	available, reserve, cause := provider.observe(ctx, requested, readLinuxFact)
	state := snapshotStateUnconfigured
	switch cause {
	case CauseNone:
		state = snapshotStateReady
	case CauseInsufficient:
		state = snapshotStateInsufficient
	}
	snapshot := newSnapshotAt(snapshotSourceLinux, state, available, 0, reserve, false, observedAt)
	snapshot.unavailableCause = cause
	return snapshot
}

func (provider linuxSnapshotProvider) observe(
	ctx context.Context,
	requested uint64,
	readFact func(context.Context, *os.Root, string, int64) ([]byte, bool),
) (available, reserve uint64, cause Cause) {
	if ctx == nil || ctx.Err() != nil || provider.procRootPath == "" ||
		provider.filesystemRootPath == "" {
		return 0, 0, CauseObservationUnavailable
	}

	procRoot, err := os.OpenRoot(provider.procRootPath)
	if err != nil {
		return 0, 0, CauseObservationUnavailable
	}
	var cgroupRoot *os.Root
	defer func() {
		err := procRoot.Close()
		if cgroupRoot != nil {
			// Keep the verified mount pinned through the topology rereads.
			err = errors.Join(err, cgroupRoot.Close())
		}
		if err != nil && (cause == CauseNone || cause == CauseInsufficient) {
			available, reserve, cause = 0, 0, CauseLinuxCgroupUnverified
		}
	}()
	meminfo, ok := readFact(ctx, procRoot, "meminfo", maxLinuxFactBytes)
	if !ok {
		return 0, 0, CauseObservationUnavailable
	}
	status, ok := readFact(ctx, procRoot, "self/status", maxLinuxFactBytes)
	if !ok {
		return 0, 0, CauseObservationUnavailable
	}
	limits, ok := readFact(ctx, procRoot, "self/limits", maxLinuxFactBytes)
	if !ok {
		return 0, 0, CauseAddressSpaceUnverified
	}
	cgroup, ok := readFact(ctx, procRoot, "self/cgroup", maxLinuxFactBytes)
	if !ok {
		return 0, 0, CauseLinuxCgroupUnverified
	}
	mountinfo, ok := readFact(ctx, procRoot, "self/mountinfo", maxMountInfoBytes)
	if !ok {
		return 0, 0, CauseLinuxCgroupUnverified
	}

	memAvailable, _, ok := parseLinuxMeminfo(meminfo)
	if !ok {
		return 0, 0, CauseObservationUnavailable
	}
	process, ok := parseLinuxProcessMemory(status)
	if !ok {
		return 0, 0, CauseObservationUnavailable
	}
	memoryLimits, ok := parseLinuxMemoryLimits(limits)
	if !ok {
		return 0, 0, CauseAddressSpaceUnverified
	}
	filesystemRoot, err := os.OpenRoot(provider.filesystemRootPath)
	if err != nil {
		return 0, 0, CauseLinuxCgroupUnverified
	}
	selection, cgroupRoot, ok := selectLinuxMemoryCgroup(cgroup, mountinfo, func(mount linuxMount) *os.Root {
		return provider.openCgroupMount(ctx, procRoot, filesystemRoot, mount)
	})
	if err := filesystemRoot.Close(); err != nil || !ok {
		return 0, 0, CauseLinuxCgroupUnverified
	}

	effective := memAvailable
	if limit := memoryLimits.addressSpace; limit.finite {
		effective = min(effective, limit.bytes-min(limit.bytes, process.virtual))
	}
	if cgroupRoot != nil {
		cgroupHeadroom, constrained, valid := readLinuxCgroupHeadroom(
			ctx,
			cgroupRoot,
			selection,
		)
		if !valid || ctx.Err() != nil {
			return 0, 0, CauseLinuxCgroupUnverified
		}
		if constrained {
			effective = min(effective, cgroupHeadroom)
			if cgroupHeadroom == 0 {
				cause = CauseInsufficient
			}
		}
	}
	// Discard the counters if either description changed while sampling them.
	currentMounts, ok := readFact(ctx, procRoot, "self/mountinfo", maxMountInfoBytes)
	if !ok || !bytes.Equal(mountinfo, currentMounts) {
		return 0, 0, CauseLinuxCgroupUnverified
	}
	currentCgroup, ok := readFact(ctx, procRoot, "self/cgroup", maxLinuxFactBytes)
	if !ok || !bytes.Equal(cgroup, currentCgroup) || ctx.Err() != nil {
		return 0, 0, CauseLinuxCgroupUnverified
	}
	// VmData includes writable mappings the workspace may reuse. Use the
	// configured data ceiling as a cap on the workspace itself.
	if !memoryLimits.data.fitsWorkspace(requested) {
		return 0, process.resident, CauseInsufficient
	}
	return effective, process.resident, cause
}

func readLinuxFact(ctx context.Context, root *os.Root, name string, maximum int64) ([]byte, bool) {
	if ctx == nil || ctx.Err() != nil || root == nil || maximum <= 0 ||
		!fs.ValidPath(name) {
		return nil, false
	}
	info, err := root.Lstat(name)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() ||
		info.Size() < 0 || info.Size() > maximum {
		return nil, false
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	opened, statErr := file.Stat()
	if statErr != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, false
	}
	contents, readErr := io.ReadAll(io.LimitReader(file, maximum+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || int64(len(contents)) > maximum ||
		len(contents) == 0 || strings.IndexByte(string(contents), 0) >= 0 ||
		ctx.Err() != nil {
		return nil, false
	}
	return contents, true
}

func parseLinuxMeminfo(contents []byte) (uint64, uint64, bool) {
	values, ok := parseUniqueLinuxKBFields(contents, "MemAvailable", "MemTotal")
	if !ok {
		return 0, 0, false
	}
	available := values["MemAvailable"]
	total := values["MemTotal"]
	if total == 0 || available > total {
		return 0, 0, false
	}
	return available, total, true
}

func parseLinuxProcessMemory(contents []byte) (linuxProcessMemory, bool) {
	values, ok := parseUniqueLinuxKBFields(contents, "VmRSS", "VmSize")
	if !ok {
		return linuxProcessMemory{}, false
	}
	result := linuxProcessMemory{
		virtual:  values["VmSize"],
		resident: values["VmRSS"],
	}
	if result.virtual == 0 || result.resident == 0 || result.resident > result.virtual {
		return linuxProcessMemory{}, false
	}
	return result, true
}

func parseUniqueLinuxKBFields(contents []byte, names ...string) (map[string]uint64, bool) {
	wanted := make(map[string]struct{}, len(names))
	for _, name := range names {
		wanted[name] = struct{}{}
	}
	values := make(map[string]uint64, len(names))
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		name := strings.TrimSuffix(fields[0], ":")
		if _, relevant := wanted[name]; !relevant {
			continue
		}
		if fields[0] != name+":" || len(fields) != 3 || fields[2] != "kB" {
			return nil, false
		}
		if _, duplicate := values[name]; duplicate {
			return nil, false
		}
		kilobytes, ok := parseLinuxDecimal(fields[1])
		if !ok || kilobytes > math.MaxUint64/1024 {
			return nil, false
		}
		values[name] = kilobytes * 1024
	}
	if len(values) != len(wanted) {
		return nil, false
	}
	return values, true
}

func parseLinuxMemoryLimits(contents []byte) (linuxMemoryLimits, bool) {
	var result linuxMemoryLimits
	var addressSeen, dataSeen bool
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "Max" {
			continue
		}
		var limit *linuxMemoryLimit
		var seen *bool
		switch {
		case fields[1] == "address" && fields[2] == "space":
			limit, seen = &result.addressSpace, &addressSeen
		case fields[1] == "data" && fields[2] == "size":
			limit, seen = &result.data, &dataSeen
		default:
			continue
		}
		if *seen || len(fields) != 6 || fields[5] != "bytes" {
			return linuxMemoryLimits{}, false
		}
		*seen = true
		softUnlimited := fields[3] == "unlimited"
		hardUnlimited := fields[4] == "unlimited"
		if softUnlimited {
			if !hardUnlimited {
				return linuxMemoryLimits{}, false
			}
			continue
		}
		soft, ok := parseLinuxDecimal(fields[3])
		if !ok {
			return linuxMemoryLimits{}, false
		}
		// Linux uses the hard data limit for new writable mappings when
		// the soft data limit is zero (for Valgrind).
		useHard := soft == 0 && limit == &result.data
		if !hardUnlimited {
			hard, ok := parseLinuxDecimal(fields[4])
			if !ok || soft > hard {
				return linuxMemoryLimits{}, false
			}
			if useHard {
				soft = hard
			}
		} else if useHard {
			continue
		}
		*limit = linuxMemoryLimit{finite: true, bytes: soft}
	}
	return result, addressSeen && dataSeen
}

func selectLinuxMemoryCgroup(
	cgroup, mountinfo []byte,
	openMount func(linuxMount) *os.Root,
) (linuxCgroupSelection, *os.Root, bool) {
	v1Path, v2Path, anyMembership, ok := parseLinuxCgroupMemberships(cgroup)
	if !ok || !anyMembership {
		return linuxCgroupSelection{}, nil, false
	}
	mounts, ok := parseLinuxMounts(mountinfo)
	if !ok {
		return linuxCgroupSelection{}, nil, false
	}
	kind := linuxCgroupV2
	membership := v2Path
	if v1Path != "" {
		kind = linuxCgroupV1
		membership = v1Path
	}
	if membership == "" {
		return linuxCgroupSelection{kind: linuxCgroupNone}, nil, true
	}
	var device string
	for _, mount := range mounts {
		if mount.kind != kind || !linuxPathContains(mount.root, membership) {
			continue
		}
		if device != "" && device != mount.device {
			return linuxCgroupSelection{}, nil, false
		}
		device = mount.device
	}
	for _, mount := range mounts {
		// A subtree alone cannot account for restrictions above its mount root.
		if mount.kind != kind || mount.root != "/" || linuxCgroupPathMasked(mount, mounts, membership) {
			continue
		}
		if root := openMount(mount); root != nil {
			return linuxCgroupSelection{kind: kind, membership: membership}, root, true
		}
	}
	return linuxCgroupSelection{}, nil, false
}

func linuxCgroupPathMasked(selected linuxMount, mounts []linuxMount, membership string) bool {
	escape := strings.NewReplacer("\\", `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`)
	leaf := escape.Replace(path.Join(selected.mountPoint, membership))
	for _, mount := range mounts {
		point := mount.encodedMountPoint
		if point == selected.encodedMountPoint || !linuxPathContains(selected.encodedMountPoint, point) {
			continue
		}
		if linuxPathContains(point, leaf) {
			return true
		}
		// A file mount can hide one counter without hiding its cgroup.
		if linuxPathContains(path.Dir(point), leaf) {
			switch path.Base(point) {
			case "cgroup.controllers", "cgroup.events", "release_agent",
				"memory.max", "memory.current", "memory.limit_in_bytes", "memory.usage_in_bytes":
				return true
			}
		}
	}
	return false
}

func (provider linuxSnapshotProvider) openCgroupMount(
	ctx context.Context,
	procRoot, filesystemRoot *os.Root,
	mount linuxMount,
) *os.Root {
	relative, ok := linuxRootRelativePath(mount.mountPoint)
	if !ok || ctx.Err() != nil || provider.mountID == nil {
		return nil
	}
	// A final "." makes the resolver open the mount point as a directory.
	root, err := filesystemRoot.OpenRoot(relative + "/.")
	if err != nil {
		return nil
	}
	dir, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil
	}
	id, known := provider.mountID(ctx, procRoot, dir)
	if err := dir.Close(); err != nil || !known || id != mount.id {
		_ = root.Close()
		return nil
	}
	return root
}

func readLinuxMountID(ctx context.Context, procRoot *os.Root, dir *os.File) (uint64, bool) {
	info, ok := readLinuxFact(ctx, procRoot, "self/fdinfo/"+strconv.FormatUint(uint64(dir.Fd()), 10), maxLinuxFactBytes)
	if !ok {
		return 0, false
	}
	var id uint64
	for _, line := range strings.Split(string(info), "\n") {
		value, found := strings.CutPrefix(line, "mnt_id:")
		if !found {
			continue
		}
		parsed, ok := parseLinuxDecimal(strings.TrimSpace(value))
		if !ok || parsed == 0 || id != 0 {
			return 0, false
		}
		id = parsed
	}
	return id, id != 0
}

func parseLinuxCgroupMemberships(contents []byte) (string, string, bool, bool) {
	var v1Path, v2Path string
	any := false
	for _, line := range strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n") {
		if line == "" {
			return "", "", false, false
		}
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			return "", "", false, false
		}
		if _, ok := parseLinuxDecimal(parts[0]); !ok {
			return "", "", false, false
		}
		membership, ok := cleanLinuxCgroupPath(parts[2])
		if !ok {
			return "", "", false, false
		}
		any = true
		if parts[1] == "" {
			if parts[0] != "0" || v2Path != "" {
				return "", "", false, false
			}
			v2Path = membership
			continue
		}
		controllers := strings.Split(parts[1], ",")
		seen := make(map[string]struct{}, len(controllers))
		for _, controller := range controllers {
			if controller == "" {
				return "", "", false, false
			}
			if _, duplicate := seen[controller]; duplicate {
				return "", "", false, false
			}
			seen[controller] = struct{}{}
		}
		if _, memory := seen["memory"]; memory {
			if v1Path != "" {
				return "", "", false, false
			}
			v1Path = membership
		}
	}
	return v1Path, v2Path, any, true
}

func parseLinuxMounts(contents []byte) ([]linuxMount, bool) {
	var mounts []linuxMount
	seen := make(map[uint64]struct{})
	for _, line := range strings.Split(strings.TrimSuffix(string(contents), "\n"), "\n") {
		mountFields, filesystemFields, ok := strings.Cut(line, " - ")
		if !ok {
			return nil, false
		}
		fields := strings.Split(mountFields, " ")
		filesystem := strings.SplitN(filesystemFields, " ", 3)
		if len(fields) < 6 || slices.Contains(fields, "") || len(filesystem) != 3 ||
			filesystem[0] == "" || filesystem[1] == "" || filesystem[2] == "" {
			return nil, false
		}
		id, ok := parseLinuxDecimal(fields[0])
		if _, duplicate := seen[id]; !ok || id == 0 || duplicate {
			return nil, false
		}
		seen[id] = struct{}{}
		kind := linuxCgroupNone
		switch filesystem[0] {
		case "cgroup2":
			kind = linuxCgroupV2
		case "cgroup":
			if linuxCommaListContains(filesystem[2], "memory") {
				kind = linuxCgroupV1
			}
		}
		if kind == linuxCgroupNone {
			mounts = append(mounts, linuxMount{encodedMountPoint: fields[4]})
			continue
		}
		major, minor, ok := strings.Cut(fields[2], ":")
		if !ok {
			return nil, false
		}
		if _, ok := parseLinuxDecimal(major); !ok {
			return nil, false
		}
		if _, ok := parseLinuxDecimal(minor); !ok {
			return nil, false
		}
		mountRoot, ok := decodeLinuxMountPath(fields[3])
		if !ok {
			return nil, false
		}
		mountPoint, ok := decodeLinuxMountPath(fields[4])
		if !ok {
			return nil, false
		}
		mounts = append(mounts, linuxMount{
			id:                id,
			kind:              kind,
			device:            fields[2],
			root:              mountRoot,
			mountPoint:        mountPoint,
			encodedMountPoint: fields[4],
		})
	}
	return mounts, true
}

func readLinuxCgroupHeadroom(
	ctx context.Context,
	root *os.Root,
	selection linuxCgroupSelection,
) (uint64, bool, bool) {
	levels, ok := linuxCgroupLevels(selection)
	if !ok || !linuxCgroupHierarchyRoot(root, levels[0], selection.kind) {
		return 0, false, false
	}
	var minimum uint64
	constrained := false
	for _, level := range levels {
		if ctx == nil || ctx.Err() != nil {
			return 0, false, false
		}
		limitName := "memory.max"
		usageName := "memory.current"
		if selection.kind == linuxCgroupV1 {
			limitName = "memory.limit_in_bytes"
			usageName = "memory.usage_in_bytes"
		}
		limitBytes, ok := readLinuxFact(ctx, root, path.Join(level, limitName), maxLinuxFactBytes)
		if !ok {
			if selection.kind == linuxCgroupV2 && linuxV2LimitFileAbsent(root, level, path.Join(level, limitName)) {
				continue
			}
			return 0, false, false
		}
		limit, finite, ok := parseLinuxCgroupLimit(limitBytes, selection.kind)
		if !ok {
			return 0, false, false
		}
		if !finite {
			continue
		}
		usageBytes, ok := readLinuxFact(ctx, root, path.Join(level, usageName), maxLinuxFactBytes)
		if !ok {
			return 0, false, false
		}
		usage, ok := parseLinuxCgroupValue(usageBytes)
		if !ok {
			return 0, false, false
		}
		// The kernel can temporarily charge more than memory.max.
		headroom := limit - min(limit, usage)
		if !constrained || headroom < minimum {
			minimum = headroom
		}
		constrained = true
	}
	return minimum, constrained, true
}

func linuxCgroupHierarchyRoot(root *os.Root, level string, kind linuxCgroupKind) bool {
	if kind == linuxCgroupV1 {
		// The v1 interface exposes release_agent only at the hierarchy root.
		info, err := root.Lstat(path.Join(level, "release_agent"))
		return err == nil && info.Mode().IsRegular()
	}
	// A namespace can expose a non-root cgroup as mount root "/". The
	// v2 core file cgroup.events exists on non-root cgroups even without a
	// delegated memory controller. Check that the core interface is visible.
	info, err := root.Lstat(path.Join(level, "cgroup.controllers"))
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	_, err = root.Lstat(path.Join(level, "cgroup.events"))
	return errors.Is(err, fs.ErrNotExist)
}

// linuxV2LimitFileAbsent reports whether the limit interface file is absent
// inside an existing cgroup v2 directory. The hierarchy root has no memory.max
// file. A descendant exposes it only when its parent delegates the memory
// controller. A missing or unreadable directory stays unverifiable.
func linuxV2LimitFileAbsent(root *os.Root, level, name string) bool {
	if root == nil {
		return false
	}
	info, err := root.Lstat(level)
	if err != nil || !info.Mode().IsDir() {
		return false
	}
	_, err = root.Lstat(name)
	return errors.Is(err, fs.ErrNotExist)
}

func linuxCgroupLevels(selection linuxCgroupSelection) ([]string, bool) {
	if selection.kind != linuxCgroupV1 && selection.kind != linuxCgroupV2 {
		return nil, false
	}
	relative, ok := linuxRootRelativePath(selection.membership)
	if !ok {
		return nil, false
	}
	levels := []string{"."}
	if relative == "." {
		return levels, true
	}
	components := strings.Split(relative, "/")
	if len(components) > maxCgroupPathDepth {
		return nil, false
	}
	current := "."
	for _, component := range components {
		if component == "" || component == "." || component == ".." {
			return nil, false
		}
		current = path.Join(current, component)
		if !fs.ValidPath(current) {
			return nil, false
		}
		levels = append(levels, current)
	}
	return levels, true
}

func parseLinuxCgroupLimit(contents []byte, kind linuxCgroupKind) (uint64, bool, bool) {
	token, ok := singleLinuxToken(contents)
	if !ok {
		return 0, false, false
	}
	if kind == linuxCgroupV2 && token == "max" {
		return 0, false, true
	}
	limit, ok := parseLinuxDecimal(token)
	if !ok {
		return 0, false, false
	}
	if kind == linuxCgroupV1 && limit >= v1UnlimitedLimit {
		return 0, false, true
	}
	return limit, true, true
}

func parseLinuxCgroupValue(contents []byte) (uint64, bool) {
	token, ok := singleLinuxToken(contents)
	if !ok {
		return 0, false
	}
	return parseLinuxDecimal(token)
}

func singleLinuxToken(contents []byte) (string, bool) {
	text := string(contents)
	text = strings.TrimSuffix(text, "\n")
	if text == "" || strings.ContainsAny(text, " \t\r\n") {
		return "", false
	}
	return text, true
}

func parseLinuxDecimal(value string) (uint64, bool) {
	if value == "" {
		return 0, false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	return parsed, err == nil
}

func linuxCommaListContains(list, wanted string) bool {
	for _, value := range strings.Split(list, ",") {
		if value == wanted {
			return true
		}
	}
	return false
}

func decodeLinuxMountPath(encoded string) (string, bool) {
	var decoded strings.Builder
	for index := 0; index < len(encoded); {
		if encoded[index] != '\\' {
			decoded.WriteByte(encoded[index])
			index++
			continue
		}
		if index+4 > len(encoded) {
			return "", false
		}
		escape := encoded[index : index+4]
		switch escape {
		case `\040`:
			decoded.WriteByte(' ')
		case `\011`:
			decoded.WriteByte('\t')
		case `\012`:
			decoded.WriteByte('\n')
		case `\134`:
			decoded.WriteByte('\\')
		default:
			return "", false
		}
		index += 4
	}
	return cleanLinuxCgroupPath(decoded.String())
}

// cleanLinuxCgroupPath validates a membership or decoded mount path. systemd
// escapes unit-name characters as literal "\xHH" sequences in the cgroupfs
// directory names themselves (for example
// "app-com.mitchellh.ghostty\x2dopen\x2dhere@….service" is the real directory
// name on disk), so a backslash is an ordinary, non-special filename
// character here — Linux paths have no escape processing, and the path is
// only ever joined under the cgroup mount point and opened via os.Root.
func cleanLinuxCgroupPath(value string) (string, bool) {
	if value == "" || len(value) > maxLinuxPathBytes || value[0] != '/' ||
		strings.ContainsAny(value, "\x00\r\n") ||
		path.Clean(value) != value {
		return "", false
	}
	if _, ok := linuxRootRelativePath(value); !ok {
		return "", false
	}
	return value, true
}

func linuxRootRelativePath(absolute string) (string, bool) {
	if absolute == "/" {
		return ".", true
	}
	if absolute == "" || absolute[0] != '/' {
		return "", false
	}
	relative := strings.TrimPrefix(absolute, "/")
	if !fs.ValidPath(relative) {
		return "", false
	}
	return relative, true
}

func linuxPathContains(parent, child string) bool {
	return parent == "/" || child == parent || strings.HasPrefix(child, parent+"/")
}
