//go:build linux && !android

package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type slowLinuxObservation struct {
	context.Context
	reads int
}

func (c *slowLinuxObservation) Err() error {
	c.reads++
	if c.reads == 2 {
		time.Sleep(maximumSnapshotAge + time.Second)
	}
	return c.Context.Err()
}

func TestLinuxSnapshotIncludesTimeSpentReadingHostFacts(t *testing.T) {
	provider := newLinuxSnapshotFixture().provider(t)
	synctest.Test(t, func(t *testing.T) {
		admitter := newAdmitter(provider)
		slow := &slowLinuxObservation{Context: t.Context()}
		sample := provider.Snapshot(slow)
		if sample.state != snapshotStateReady || slow.reads < 2 {
			t.Fatal("fixture did not complete the delayed host observation")
		}
		if admitter.acceptFreshSnapshot(sample) {
			t.Error("observation delayed beyond the freshness window was accepted")
		}
		if !admitter.acceptFreshSnapshot(provider.Snapshot(t.Context())) {
			t.Error("fresh observation after the delay was refused")
		}
	})
}

type linuxSnapshotFixture struct {
	meminfo     string
	status      string
	limits      string
	dataLimit   string
	cgroup      string
	mountinfo   string
	mountIDs    map[string]uint64
	cgroupDirs  []string
	cgroupFiles map[string]string
	cgroupLinks map[string]string
}

func TestLinuxSnapshotClosesProcRootWhenMountInfoCannotBeRead(t *testing.T) {
	provider := newLinuxSnapshotFixture().provider(t)
	if err := os.Remove(filepath.Join(provider.procRootPath, "self", "mountinfo")); err != nil {
		t.Fatal(err)
	}
	// Runtime cleanup must not conceal a missing explicit close at this boundary.
	previousGC := debug.SetGCPercent(-1)
	defer func() {
		debug.SetGCPercent(previousGC)
		runtime.GC()
	}()
	if snapshot := provider.Snapshot(context.Background()); snapshot.state != snapshotStateUnconfigured ||
		snapshot.unavailableCause != CauseLinuxCgroupUnverified {
		t.Fatalf("unreadable mount information did not fail closed: %v", snapshot.state)
	}
	if linuxTestHasDescriptor(t, provider.procRootPath) {
		t.Fatal("failed snapshot retained its proc directory descriptor")
	}
}

func linuxTestHasDescriptor(t *testing.T, name string) bool {
	t.Helper()
	want, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		target, err := os.Stat(filepath.Join("/proc/self/fd", entry.Name()))
		if err == nil && os.SameFile(want, target) {
			return true
		}
	}
	return false
}

func newLinuxSnapshotFixture() linuxSnapshotFixture {
	return linuxSnapshotFixture{
		meminfo: "MemTotal: 8192 kB\nMemAvailable: 4096 kB\n",
		status:  "Name:\tfixture\nVmSize:\t1024 kB\nVmRSS:\t256 kB\n",
		limits: "Limit                     Soft Limit           Hard Limit           Units\n" +
			"Max address space         2097152              2097152              bytes\n",
		dataLimit: "Max data size unlimited unlimited bytes\n",
		cgroup:    "0::/tenant/job\n",
		mountinfo: "36 27 0:33 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw\n",
		mountIDs:  map[string]uint64{"sys/fs/cgroup": 36},
		cgroupFiles: map[string]string{
			"sys/fs/cgroup/cgroup.controllers":        "memory\n",
			"sys/fs/cgroup/tenant/memory.max":         "max\n",
			"sys/fs/cgroup/tenant/job/memory.max":     "3145728\n",
			"sys/fs/cgroup/tenant/job/memory.current": "1048576\n",
		},
	}
}

func (fixture linuxSnapshotFixture) provider(t *testing.T) linuxSnapshotProvider {
	t.Helper()
	root := t.TempDir()
	writeLinuxSnapshotFixture(t, root, fixture)
	return linuxSnapshotProvider{
		procRootPath:       filepath.Join(root, "proc"),
		filesystemRootPath: root,
		mountID: func(_ context.Context, _ *os.Root, dir *os.File) (uint64, bool) {
			name, err := filepath.Rel(root, dir.Name())
			if err != nil {
				t.Fatal(err)
			}
			id, ok := fixture.mountIDs[name]
			return id, ok
		},
	}
}

func writeLinuxSnapshotFixture(t *testing.T, root string, fixture linuxSnapshotFixture) {
	t.Helper()
	for _, name := range fixture.cgroupDirs {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(name)), 0o700); err != nil {
			t.Fatalf("create cgroup fixture directory: %v", err)
		}
	}
	files := map[string]string{
		"proc/meminfo":        fixture.meminfo,
		"proc/self/status":    fixture.status,
		"proc/self/limits":    fixture.limits + fixture.dataLimit,
		"proc/self/cgroup":    fixture.cgroup,
		"proc/self/mountinfo": fixture.mountinfo,
	}
	for name, content := range fixture.cgroupFiles {
		files[name] = content
	}
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatalf("create fixture directory: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatalf("write fixture file: %v", err)
		}
	}
	for name, target := range fixture.cgroupLinks {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(name))); err != nil {
			t.Fatalf("create cgroup fixture symlink: %v", err)
		}
	}
}

func TestLinuxSnapshotProviderUsesMinimumApplicableHeadroom(t *testing.T) {
	provider := newLinuxSnapshotFixture().provider(t)
	snapshot := provider.Snapshot(context.Background())

	if snapshot.source != snapshotSourceLinux || snapshot.state != snapshotStateReady {
		t.Fatalf("snapshot source/state = %v/%v; want Linux/ready", snapshot.source, snapshot.state)
	}
	if snapshot.effectiveAvailable != 1048576 {
		t.Fatalf("effective available = %d; want finite RLIMIT_AS headroom 1048576", snapshot.effectiveAvailable)
	}
	if snapshot.codeOwnedReserve != 262144 {
		t.Fatalf("code-owned reserve = %d; want same-snapshot VmRSS 262144", snapshot.codeOwnedReserve)
	}
	if snapshot.platformThreshold != 0 {
		t.Fatalf("platform threshold = %d; want zero for conservative desktop headroom", snapshot.platformThreshold)
	}
}

func TestLinuxSnapshotAcceptsMountInfoFieldValues(t *testing.T) {
	tests := []struct {
		name   string
		change func(*linuxSnapshotFixture)
	}{
		{"hyphen in an unrelated mount source", func(f *linuxSnapshotFixture) {
			f.mountinfo += "37 27 0:34 / /run/scratch rw - tmpfs - rw\n"
		}},
		{"non-ASCII space in the cgroup mount point", func(f *linuxSnapshotFixture) {
			const oldMount = "sys/fs/cgroup"
			const mount = "run/cgroup\u00a0memory"
			f.mountinfo = strings.ReplaceAll(f.mountinfo, "/"+oldMount, "/"+mount)
			f.mountIDs = map[string]uint64{mount: 36}
			files := make(map[string]string, len(f.cgroupFiles))
			for name, contents := range f.cgroupFiles {
				files[mount+strings.TrimPrefix(name, oldMount)] = contents
			}
			f.cgroupFiles = files
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			test.change(&fixture)
			snapshot := fixture.provider(t).Snapshot(t.Context())
			if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 1048576 {
				t.Fatalf("snapshot state=%v, available=%d, cause=%q; want verified cgroup and 1048576 bytes of headroom",
					snapshot.state, snapshot.effectiveAvailable, snapshot.unavailableCause)
			}
		})
	}
}

func TestLinuxSnapshotDiscardsChangedCgroupFacts(t *testing.T) {
	for _, test := range []struct {
		name        string
		file        string
		change      func(*linuxSnapshotFixture)
		replacement string
	}{
		{name: "stable control"},
		{name: "membership changed", file: "self/cgroup", replacement: "0::/tenant/next\n"},
		{
			name: "mount identity changed", file: "self/mountinfo",
			replacement: "37 27 0:33 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw\n",
		},
		{
			name: "membership appeared", file: "self/cgroup", replacement: "0::/tenant/job\n",
			change: func(f *linuxSnapshotFixture) { f.cgroup = "1:cpu:/tenant\n" },
		},
		{
			name: "exhausted cgroup changed", file: "self/cgroup", replacement: "0::/tenant/next\n",
			change: func(f *linuxSnapshotFixture) {
				f.cgroupFiles["sys/fs/cgroup/tenant/job/memory.current"] = "3145728\n"
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			if test.change != nil {
				test.change(&fixture)
			}
			provider := fixture.provider(t)
			changed := false
			readFact := func(ctx context.Context, root *os.Root, name string, maximum int64) ([]byte, bool) {
				value, ok := readLinuxFact(ctx, root, name, maximum)
				if name == "self/mountinfo" && ok && test.file != "" && !changed {
					changed = true
					if err := os.WriteFile(filepath.Join(provider.procRootPath, test.file), []byte(test.replacement), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return value, ok
			}
			available, reserve, cause := provider.observe(t.Context(), 0, readFact)
			if test.file == "" {
				if cause != CauseNone || available != 1048576 || reserve != 262144 {
					t.Fatalf("stable observation = %d/%d/%q; want usable headroom", available, reserve, cause)
				}
			} else if !changed || cause != CauseLinuxCgroupUnverified || available != 0 || reserve != 0 {
				t.Fatalf("observation after changing %s = %d/%d/%q; want unverified without resource facts",
					test.file, available, reserve, cause)
			}
		})
	}
}

func TestLinuxSnapshotUsesFullHierarchyDespiteCgroupAliases(t *testing.T) {
	tests := []struct {
		name  string
		root  string
		point string
	}{
		{name: "alias of the full tree", root: "/", point: "/run/cgroups"},
		{name: "alias of the leaf", root: "/tenant/job", point: "/run/job-cgroup"},
		{name: "alias outside the observed branch", root: "/tenant/job", point: "/sys/fs/cgroup/alias"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			fixture.limits = "Max address space unlimited unlimited bytes\n"
			fixture.cgroupFiles["sys/fs/cgroup/tenant/memory.max"] = "2097152\n"
			fixture.cgroupFiles["sys/fs/cgroup/tenant/memory.current"] = "1572864\n"
			alias := "37 27 0:33 " + test.root + " " + test.point + " ro - cgroup2 cgroup2 rw\n"
			fixture.mountinfo = alias + fixture.mountinfo
			fixture.mountIDs[strings.TrimPrefix(test.point, "/")] = 37
			parent := "sys/fs/cgroup" + strings.TrimSuffix(test.root, "/") + "/"
			for name, contents := range fixture.cgroupFiles {
				if strings.HasPrefix(name, parent) {
					aliasName := strings.TrimPrefix(test.point, "/") + "/" + strings.TrimPrefix(name, parent)
					fixture.cgroupFiles[aliasName] = contents
				}
			}
			snapshot := fixture.provider(t).Snapshot(t.Context())
			if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 524288 {
				t.Fatalf("snapshot state=%v, available=%d; want ready with the parent's 524288 bytes of headroom", snapshot.state, snapshot.effectiveAvailable)
			}
		})
	}
}

func TestLinuxSnapshotUsesVerifiedFullCgroupMount(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*linuxSnapshotFixture)
	}{
		{"visible mount below a stacked ancestor", func(f *linuxSnapshotFixture) {
			f.mountinfo = "27 1 0:34 / /sys ro - sysfs sysfs ro\n" +
				"38 27 0:35 / /sys ro - tmpfs tmpfs ro\n" +
				"36 38 0:33 / /sys/fs/cgroup ro - cgroup2 cgroup2 rw\n"
		}},
		{"visible full alias when the usual path cannot be verified", func(f *linuxSnapshotFixture) {
			f.mountinfo += "37 1 0:33 / /run/cgroups ro - cgroup2 cgroup2 rw\n"
			f.mountIDs = map[string]uint64{"run/cgroups": 37}
			f.cgroupDirs = []string{"sys/fs/cgroup"}
			files := make(map[string]string, len(f.cgroupFiles))
			for name, contents := range f.cgroupFiles {
				files["run/cgroups"+strings.TrimPrefix(name, "sys/fs/cgroup")] = contents
			}
			f.cgroupFiles = files
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			fixture.limits = "Max address space unlimited unlimited bytes\n"
			fixture.cgroupFiles["sys/fs/cgroup/tenant/memory.max"] = "2097152\n"
			fixture.cgroupFiles["sys/fs/cgroup/tenant/memory.current"] = "1572864\n"
			test.change(&fixture)
			snapshot := fixture.provider(t).Snapshot(t.Context())
			if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 524288 {
				t.Fatalf("snapshot state=%v, available=%d, cause=%q; want verified parent headroom",
					snapshot.state, snapshot.effectiveAvailable, snapshot.unavailableCause)
			}
		})
	}
}

func TestLinuxMountIDRequiresOnePositiveDescriptorMountID(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	for _, test := range []struct {
		name string
		info string
		want uint64
	}{
		{"known identity", "pos:\t0\nflags:\t0100000\nmnt_id:\t36\n", 36},
		{"missing mount identity", "pos:\t0\nflags:\t0100000\n", 0},
		{"zero mount identity", "mnt_id:\t0\n", 0},
		{"malformed mount identity", "mnt_id:\t36 37\n", 0},
		{"duplicate mount identity", "mnt_id:\t36\nmnt_id:\t37\n", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := t.TempDir()
			info := filepath.Join(path, "self", "fdinfo")
			if err := os.MkdirAll(info, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(info, strconv.FormatUint(uint64(dir.Fd()), 10)), []byte(test.info), 0o600); err != nil {
				t.Fatal(err)
			}
			procRoot, err := os.OpenRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer procRoot.Close()
			if got, known := readLinuxMountID(t.Context(), procRoot, dir); got != test.want || known != (test.want != 0) {
				t.Fatalf("mount identity = %d/%t; want %d/%t", got, known, test.want, test.want != 0)
			}
		})
	}
}

func TestLinuxSnapshotKeepsVerifiedMountOpenThroughValidation(t *testing.T) {
	provider := newLinuxSnapshotFixture().provider(t)
	mount := filepath.Join(provider.filesystemRootPath, "sys/fs/cgroup")
	reads := make(map[string]int)
	readFact := func(ctx context.Context, root *os.Root, name string, maximum int64) ([]byte, bool) {
		if name == "self/mountinfo" || name == "self/cgroup" {
			reads[name]++
			if reads[name] == 2 && !linuxTestHasDescriptor(t, mount) {
				t.Errorf("verified cgroup root was closed before rereading %s", name)
			}
		}
		return readLinuxFact(ctx, root, name, maximum)
	}
	if _, _, cause := provider.observe(t.Context(), 0, readFact); cause != CauseNone || reads["self/mountinfo"] != 2 || reads["self/cgroup"] != 2 {
		t.Fatalf("stable cgroup observation cause=%q reads=%v; want both sources reread and verified", cause, reads)
	}
	if linuxTestHasDescriptor(t, mount) {
		t.Fatal("completed snapshot retained its cgroup root descriptor")
	}
}

func TestLinuxAdmissionReportsExhaustedCgroupAsInsufficient(t *testing.T) {
	tests := []struct {
		name  string
		limit string
		usage string
	}{
		{name: "at the limit", limit: "3145728\n", usage: "3145728\n"},
		{name: "above the limit", limit: "3145728\n", usage: "3149824\n"},
		{name: "zero limit", limit: "0\n", usage: "0\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			fixture.meminfo = "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n"
			fixture.limits = "Max address space unlimited unlimited bytes\n"
			fixture.cgroupFiles["sys/fs/cgroup/tenant/memory.max"] = test.limit
			fixture.cgroupFiles["sys/fs/cgroup/tenant/memory.current"] = test.usage
			fixture.cgroupFiles["sys/fs/cgroup/tenant/job/memory.max"] = "max\n"
			admitter := newAdmitter(fixture.provider(t))
			profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
			decision, cause, err := AdmitKDFWithCause(t.Context(), admitter, profile)
			if err != nil || decision != pcv3credential.KDFAdmissionDeniedInsufficient || cause != CauseInsufficient {
				t.Errorf("KDF admission=%v, cause=%q, err=%v; want insufficient memory", decision, cause, err)
			}
			if err := admitter.admitWorkingMemory(t.Context(), 1<<20); !errors.Is(err, errWorkingMemoryInsufficient) {
				t.Errorf("ZIP memory admission error=%v; want insufficient memory", err)
			}
		})
	}
}

func TestLinuxAdmissionReportsZeroHostOrAddressSpaceHeadroom(t *testing.T) {
	tests := []struct {
		name   string
		change func(*linuxSnapshotFixture)
	}{
		{"zero MemAvailable", func(f *linuxSnapshotFixture) {
			f.meminfo = "MemTotal: 8388608 kB\nMemAvailable: 0 kB\n"
		}},
		{"address space at the limit", func(f *linuxSnapshotFixture) {
			f.limits = "Max address space 1048576 2097152 bytes\n"
		}},
		{"address space above a lowered limit", func(f *linuxSnapshotFixture) {
			f.limits = "Max address space 1044480 2097152 bytes\n"
		}},
		{"zero address space limit", func(f *linuxSnapshotFixture) {
			f.limits = "Max address space 0 0 bytes\n"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			fixture.meminfo = "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n"
			fixture.limits = "Max address space unlimited unlimited bytes\n"
			fixture.cgroupFiles["sys/fs/cgroup/tenant/job/memory.max"] = "max\n"
			test.change(&fixture)
			admitter := newAdmitter(fixture.provider(t))
			profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
			if decision, cause := admitter.admitKDF(t.Context(), profile); decision != pcv3credential.KDFAdmissionDeniedInsufficient || cause != CauseInsufficient {
				t.Errorf("KDF admission = %v/%q; want insufficient memory", decision, cause)
			}
			if err := admitter.admitWorkingMemory(t.Context(), 1<<20); !errors.Is(err, errWorkingMemoryInsufficient) {
				t.Errorf("ZIP memory admission = %v; want insufficient memory", err)
			}
		})
	}
}

func TestLinuxAdmissionChecksDeclaredDataLimitWithoutChargingExistingMappings(t *testing.T) {
	tests := []struct {
		name  string
		limit string
		want  pcv3credential.KDFAdmission
		cause Cause
		zip   error
	}{
		{"unlimited", "Max data size unlimited unlimited bytes\n", pcv3credential.KDFAdmissionGranted, CauseNone, nil},
		{"cap equals workspace despite preexisting mappings", "Max data size 1073741824 2147483648 bytes\n", pcv3credential.KDFAdmissionGranted, CauseNone, nil},
		{"cap below workspace", "Max data size 1073741823 unlimited bytes\n", pcv3credential.KDFAdmissionDeniedInsufficient, CauseInsufficient, errWorkingMemoryInsufficient},
		{"zero soft and hard caps", "Max data size 0 0 bytes\n", pcv3credential.KDFAdmissionDeniedInsufficient, CauseInsufficient, errWorkingMemoryInsufficient},
		{"zero soft cap with enough hard allowance", "Max data size 0 1073741824 bytes\n", pcv3credential.KDFAdmissionGranted, CauseNone, nil},
		{"zero soft cap with unlimited hard allowance", "Max data size 0 unlimited bytes\n", pcv3credential.KDFAdmissionGranted, CauseNone, nil},
		{"missing cap", "", pcv3credential.KDFAdmissionDeniedUnknown, CauseAddressSpaceUnverified, errWorkingMemoryUnknown},
		{"contradictory cap", "Max data size 2147483648 1073741824 bytes\n", pcv3credential.KDFAdmissionDeniedUnknown, CauseAddressSpaceUnverified, errWorkingMemoryUnknown},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			fixture.meminfo = "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n"
			fixture.status = "VmSize: 2097152 kB\nVmRSS: 256 kB\nVmData: 1572864 kB\n"
			fixture.limits = "Max address space unlimited unlimited bytes\n"
			fixture.dataLimit = test.limit
			fixture.cgroupFiles["sys/fs/cgroup/tenant/job/memory.max"] = "max\n"
			admitter := newAdmitter(fixture.provider(t))
			profile := pcv3credential.KDFProfile{MemoryKiB: pcv3credential.FixedKDFMemoryKiB}
			if decision, cause := admitter.admitKDF(t.Context(), profile); decision != test.want || cause != test.cause {
				t.Errorf("KDF admission = %v/%q; want %v/%q", decision, cause, test.want, test.cause)
			}
			if err := admitter.admitWorkingMemory(t.Context(), 1<<30); !errors.Is(err, test.zip) {
				t.Errorf("ZIP memory admission = %v; want %v", err, test.zip)
			}
		})
	}
}

func TestLinuxWorkingMemoryUsesPageRoundedDataLimit(t *testing.T) {
	fixture := newLinuxSnapshotFixture()
	fixture.limits = "Max address space unlimited unlimited bytes\n"
	fixture.dataLimit = "Max data size 1048577 unlimited bytes\n"
	provider := fixture.provider(t)
	if err := provider.preflightAddressSpace(t.Context(), (1<<20)+1); !errors.Is(err, errWorkingMemoryInsufficient) {
		t.Fatalf("preflight = %v; want insufficient memory for a request beyond the last allowed page", err)
	}
}

func TestLinuxSnapshotChecksDataLimitAfterPreflight(t *testing.T) {
	fixture := newLinuxSnapshotFixture()
	fixture.limits = "Max address space unlimited unlimited bytes\n"
	provider := fixture.provider(t)
	const request = 1 << 20
	if err := provider.preflightAddressSpace(t.Context(), request); err != nil {
		t.Fatalf("preflight = %v; want unlimited process budget", err)
	}
	limits := fixture.limits + "Max data size 524288 unlimited bytes\n"
	if err := os.WriteFile(filepath.Join(provider.procRootPath, "self", "limits"), []byte(limits), 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := newAdmitter(provider).snapshotForRequest(t.Context(), request)
	if snapshot.state != snapshotStateInsufficient || snapshot.unavailableCause != CauseInsufficient {
		t.Fatalf("snapshot state=%v, cause=%q; want insufficient memory after the limit changed",
			snapshot.state, snapshot.unavailableCause)
	}
}

func TestLinuxWorkingMemoryPreflightRequiresAddressSpaceFacts(t *testing.T) {
	for _, test := range []struct {
		name   string
		bytes  uint64
		change func(*linuxSnapshotFixture)
		want   error
	}{
		{name: "exact virtual headroom", bytes: 1 << 20},
		{name: "one byte beyond virtual headroom", bytes: (1 << 20) + 1, want: errWorkingMemoryInsufficient},
		{name: "unlimited needs no process facts", bytes: 1 << 30, change: func(f *linuxSnapshotFixture) {
			f.limits = "Max address space unlimited unlimited bytes\n"
			f.status = "unavailable"
		}},
		{name: "missing address limit", bytes: 1 << 20, change: func(f *linuxSnapshotFixture) {
			f.limits = "unavailable"
		}, want: errWorkingMemoryUnknown},
		{name: "finite limit needs process facts", bytes: 1 << 20, change: func(f *linuxSnapshotFixture) {
			f.status = "unavailable"
		}, want: errWorkingMemoryUnknown},
		{name: "exhausted address space", bytes: 1 << 20, change: func(f *linuxSnapshotFixture) {
			f.limits = "Max address space 1048576 1048576 bytes\n"
		}, want: errWorkingMemoryInsufficient},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			if test.change != nil {
				test.change(&fixture)
			}
			if err := fixture.provider(t).preflightAddressSpace(context.Background(), test.bytes); !errors.Is(err, test.want) {
				t.Fatalf("preflight = %v, want %v", err, test.want)
			}
		})
	}
}

func TestLinuxWorkingMemoryPreflightDoesNotReplaceFreshPhysicalAdmission(t *testing.T) {
	fixture := newLinuxSnapshotFixture()
	fixture.limits = "Max address space unlimited unlimited bytes\n"
	provider := fixture.provider(t)
	admitter := newAdmitter(provider)
	if err := admitter.admitWorkingMemory(context.Background(), 1<<20); err != nil {
		t.Fatal("fitting working memory refused:", err)
	}
	firstSequence := admitter.lastSequence
	// The unchanged unlimited virtual limit cannot conceal newly occupied RAM.
	current := filepath.Join(provider.filesystemRootPath, "sys/fs/cgroup/tenant/job/memory.current")
	if err := os.WriteFile(current, []byte("2621440\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := admitter.admitWorkingMemory(context.Background(), 1<<20); !errors.Is(err, errWorkingMemoryInsufficient) {
		t.Fatalf("new cgroup pressure bypassed full fresh admission: %v", err)
	}
	if firstSequence == 0 || admitter.lastSequence <= firstSequence {
		t.Fatal("working-memory admission reused its earlier physical snapshot")
	}
}

func TestLinuxWorkingMemoryPreflightPreservesCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	provider := linuxSnapshotProvider{procRootPath: filepath.Join(t.TempDir(), "absent")}
	if err := provider.preflightAddressSpace(ctx, 1<<20); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled preflight attempted to obtain native facts:", err)
	}
}

func TestLinuxSnapshotProviderResolvesV1MemoryController(t *testing.T) {
	fixture := newLinuxSnapshotFixture()
	fixture.limits = "Limit Soft Limit Hard Limit Units\nMax address space unlimited unlimited bytes\n"
	fixture.cgroup = "5:memory,cpu:/slice\n"
	fixture.mountinfo = "42 27 0:38 / /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n"
	fixture.mountIDs = map[string]uint64{"sys/fs/cgroup/memory": 42}
	fixture.cgroupFiles = map[string]string{
		"sys/fs/cgroup/memory/release_agent":               "\n",
		"sys/fs/cgroup/memory/memory.limit_in_bytes":       "9223372036854771712\n",
		"sys/fs/cgroup/memory/memory.usage_in_bytes":       "1048576\n",
		"sys/fs/cgroup/memory/slice/memory.limit_in_bytes": "3145728\n",
		"sys/fs/cgroup/memory/slice/memory.usage_in_bytes": "1048576\n",
	}

	snapshot := fixture.provider(t).Snapshot(context.Background())
	if snapshot.state != snapshotStateReady {
		t.Fatalf("v1 snapshot state = %v; want ready", snapshot.state)
	}
	if snapshot.effectiveAvailable != 2097152 {
		t.Fatalf("effective available = %d; want v1 headroom 2097152", snapshot.effectiveAvailable)
	}
}

func TestLinuxSnapshotProviderAcceptsSystemdEscapedCgroupPath(t *testing.T) {
	// Desktop sessions launched from escaped app.slice units (terminals,
	// browsers) carry literal systemd "\xHH" sequences in their cgroupfs
	// directory names; admission must resolve that real path instead of
	// failing closed.
	fixture := newLinuxSnapshotFixture()
	fixture.cgroup = "0::/app.slice/app-ghostty\\x2dopen.slice/transient\\x2djob.scope\n"
	fixture.cgroupFiles = map[string]string{
		"sys/fs/cgroup/cgroup.controllers":                                                          "memory\n",
		"sys/fs/cgroup/app.slice/memory.max":                                                        "max\n",
		"sys/fs/cgroup/app.slice/app-ghostty\\x2dopen.slice/memory.max":                             "max\n",
		"sys/fs/cgroup/app.slice/app-ghostty\\x2dopen.slice/transient\\x2djob.scope/memory.max":     "3145728\n",
		"sys/fs/cgroup/app.slice/app-ghostty\\x2dopen.slice/transient\\x2djob.scope/memory.current": "1048576\n",
	}

	checkSnapshot := func(t *testing.T) {
		t.Helper()
		snapshot := fixture.provider(t).Snapshot(t.Context())
		if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable != 1048576 {
			t.Fatalf("escaped cgroup path state=%v, available=%d; want ready with 1048576 bytes of headroom", snapshot.state, snapshot.effectiveAvailable)
		}
	}
	t.Run("direct mount", checkSnapshot)
	fixture.mountinfo += `37 27 0:33 /app.slice/app-ghostty\134x2dopen.slice/transient\134x2djob.scope /run/job-cgroup ro - cgroup2 cgroup2 rw` + "\n"
	t.Run("alias of escaped cgroup", checkSnapshot)
}

func TestCleanLinuxCgroupPath(t *testing.T) {
	cases := []struct {
		name  string
		value string
		ok    bool
	}{
		{name: "plain path accepted", value: "/user.slice/user-1000.slice", ok: true},
		{name: "escaped name accepted raw", value: `/app.slice/app-ghostty\x2dopen.slice`, ok: true},
		{name: "NUL rejected", value: "/tenant/\x00x", ok: false},
		{name: "carriage return rejected", value: "/tenant/\rx", ok: false},
		{name: "newline rejected", value: "/tenant/\nx", ok: false},
		{name: "relative path rejected", value: "tenant/job", ok: false},
		{name: "dot element rejected", value: "/tenant/./job", ok: false},
		{name: "dot-dot element rejected", value: "/tenant/../job", ok: false},
		{name: "trailing slash rejected", value: "/tenant/job/", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := cleanLinuxCgroupPath(tc.value)
			if ok != tc.ok {
				t.Fatalf("cleanLinuxCgroupPath(%q) ok = %v; want %v", tc.value, ok, tc.ok)
			}
			if ok && got != tc.value {
				t.Fatalf("cleanLinuxCgroupPath(%q) = %q; want unchanged", tc.value, got)
			}
		})
	}
}

func TestLinuxSnapshotProviderToleratesAbsentV2LimitFiles(t *testing.T) {
	t.Run("root limit file absent keeps descendant limit", func(t *testing.T) {
		// Real systemd cgroup v2 layout: the root cgroup carries no resource
		// control files, descendant limits still apply.
		fixture := newLinuxSnapshotFixture()
		fixture.limits = "Limit Soft Limit Hard Limit Units\nMax address space 4194304 4194304 bytes\n"
		snapshot := fixture.provider(t).Snapshot(context.Background())
		if snapshot.source != snapshotSourceLinux || snapshot.state != snapshotStateReady {
			t.Fatalf("snapshot source/state = %v/%v; want Linux/ready", snapshot.source, snapshot.state)
		}
		if snapshot.effectiveAvailable != 2097152 {
			t.Fatalf("effective available = %d; want descendant cgroup headroom 2097152", snapshot.effectiveAvailable)
		}
		if snapshot.codeOwnedReserve != 262144 {
			t.Fatalf("code-owned reserve = %d; want same-snapshot VmRSS 262144", snapshot.codeOwnedReserve)
		}
	})
	t.Run("absent limit files mean unconstrained", func(t *testing.T) {
		fixture := newLinuxSnapshotFixture()
		fixture.cgroupDirs = []string{
			"sys/fs/cgroup",
			"sys/fs/cgroup/tenant",
			"sys/fs/cgroup/tenant/job",
		}
		for name := range fixture.cgroupFiles {
			if strings.HasSuffix(name, "memory.max") {
				delete(fixture.cgroupFiles, name)
			}
		}
		snapshot := fixture.provider(t).Snapshot(context.Background())
		if snapshot.state != snapshotStateReady {
			t.Fatalf("snapshot state = %v; want ready", snapshot.state)
		}
		if snapshot.effectiveAvailable != 1048576 {
			t.Fatalf("effective available = %d; want finite RLIMIT_AS headroom 1048576", snapshot.effectiveAvailable)
		}
	})
	t.Run("non-directory level is not an unconstrained cgroup", func(t *testing.T) {
		fixture := newLinuxSnapshotFixture()
		fixture.cgroup = "0::/tenant\n"
		fixture.cgroupFiles = map[string]string{
			"sys/fs/cgroup/cgroup.controllers": "memory\n",
			"sys/fs/cgroup/tenant":             "not a directory\n",
		}
		snapshot := fixture.provider(t).Snapshot(context.Background())
		if snapshot.source != snapshotSourceLinux || snapshot.state != snapshotStateUnconfigured {
			t.Fatalf("snapshot source/state = %v/%v; want Linux/unconfigured", snapshot.source, snapshot.state)
		}
		if snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
			t.Fatalf("non-directory cgroup level exposed resource facts: available=%d reserve=%d", snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
		}
	})
	t.Run("terminal symlink level is not an unconstrained cgroup", func(t *testing.T) {
		fixture := newLinuxSnapshotFixture()
		fixture.cgroup = "0::/tenant\n"
		fixture.cgroupDirs = []string{"sys/fs/cgroup/uncontrolled"}
		fixture.cgroupFiles = map[string]string{
			"sys/fs/cgroup/cgroup.controllers": "memory\n",
		}
		fixture.cgroupLinks = map[string]string{
			"sys/fs/cgroup/tenant": "uncontrolled",
		}
		snapshot := fixture.provider(t).Snapshot(context.Background())
		if snapshot.source != snapshotSourceLinux || snapshot.state != snapshotStateUnconfigured {
			t.Fatalf("snapshot source/state = %v/%v; want Linux/unconfigured", snapshot.source, snapshot.state)
		}
		if snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
			t.Fatalf("terminal-symlink cgroup level exposed resource facts: available=%d reserve=%d", snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
		}
	})
	t.Run("missing limit directory stays fail closed", func(t *testing.T) {
		// The whole cgroup tree absent is an anomaly, not a no-limit policy.
		fixture := newLinuxSnapshotFixture()
		fixture.cgroupFiles = map[string]string{}
		snapshot := fixture.provider(t).Snapshot(context.Background())
		if snapshot.state != snapshotStateUnconfigured {
			t.Fatalf("snapshot state = %v; want unconfigured", snapshot.state)
		}
	})
}

func TestLinuxSnapshotProviderRejectsAmbiguousOrUnreadableFacts(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*linuxSnapshotFixture)
	}{
		{
			name: "duplicate MemAvailable",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.meminfo += "MemAvailable: 1 kB\n"
			},
		},
		{
			name: "negative process footprint",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.status = "VmSize:\t1024 kB\nVmRSS:\t-1 kB\n"
			},
		},
		{
			name: "kilobyte conversion overflow",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.meminfo = "MemTotal: 18446744073709551615 kB\nMemAvailable: 18446744073709551615 kB\n"
			},
		},
		{
			name: "soft address limit above hard limit",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.limits = "Max address space 2097152 1048576 bytes\n"
			},
		},
		{
			name: "malformed cgroup usage",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.cgroupFiles["sys/fs/cgroup/tenant/job/memory.current"] = "3145728 invalid\n"
			},
		},
		{
			name: "constrained cgroup without readable usage",
			mutate: func(fixture *linuxSnapshotFixture) {
				delete(fixture.cgroupFiles, "sys/fs/cgroup/tenant/job/memory.current")
			},
		},
		{
			name: "non canonical cgroup path",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.cgroup = "0::/tenant/../outside\n"
			},
		},
		{
			name: "only a subtree is mounted",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.cgroup = "0::/tenant\n"
				fixture.mountinfo = "36 27 0:33 /tenant /sys/fs/cgroup ro - cgroup2 cgroup2 rw\n"
			},
		},
		{
			name: "namespace root is a cgroup below the hierarchy root",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.cgroupFiles["sys/fs/cgroup/cgroup.events"] = "populated 1\n"
			},
		},
		{
			name: "root directory is readable but has no cgroup core files",
			mutate: func(fixture *linuxSnapshotFixture) {
				delete(fixture.cgroupFiles, "sys/fs/cgroup/cgroup.controllers")
			},
		},
		{
			name: "file mount shadows a memory limit",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo += "38 36 0:34 /empty /sys/fs/cgroup/tenant/memory.max ro - tmpfs tmpfs ro\n"
			},
		},
		{
			name: "duplicate mount identity",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo += "36 27 0:33 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"
			},
		},
		{
			name: "unknown mount identity",
			mutate: func(fixture *linuxSnapshotFixture) {
				delete(fixture.mountIDs, "sys/fs/cgroup")
			},
		},
		{
			name: "missing mandatory mount options",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo = strings.Replace(fixture.mountinfo, " rw,nosuid,nodev,noexec - ", "  - ", 1)
			},
		},
		{
			name: "applicable mounts from different filesystems",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo += "37 27 0:34 /tenant /run/tenant-cgroup ro - cgroup2 cgroup2 rw\n"
			},
		},
		{
			name: "applicable mount covering the observed leaf",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo += "37 27 0:33 /tenant /sys/fs/cgroup/tenant/job ro - cgroup2 cgroup2 rw\n"
			},
		},
		{
			name: "other filesystem covering the observed leaf despite a cgroup alias",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo += "37 27 0:33 /tenant /run/tenant-cgroup ro - cgroup2 cgroup2 rw\n"
				fixture.mountinfo += "38 36 0:34 / /sys/fs/cgroup/tenant/job ro - tmpfs tmpfs ro\n"
				delete(fixture.cgroupFiles, "sys/fs/cgroup/tenant/job/memory.max")
				delete(fixture.cgroupFiles, "sys/fs/cgroup/tenant/job/memory.current")
				fixture.cgroupDirs = []string{"sys/fs/cgroup/tenant/job"}
			},
		},
		{
			name: "stacked mounts hide the full cgroup tree",
			mutate: func(fixture *linuxSnapshotFixture) {
				fixture.mountinfo += "37 27 0:33 /tenant /run/tenant-cgroup ro - cgroup2 cgroup2 rw\n"
				fixture.mountinfo += "27 1 0:34 / /sys ro - sysfs sysfs ro\n"
				fixture.mountinfo += "38 27 0:35 / /sys ro - tmpfs tmpfs ro\n"
				fixture.mountIDs["sys/fs/cgroup"] = 38
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newLinuxSnapshotFixture()
			test.mutate(&fixture)
			snapshot := fixture.provider(t).Snapshot(context.Background())
			if snapshot.source != snapshotSourceLinux || snapshot.state != snapshotStateUnconfigured {
				t.Fatalf("snapshot source/state = %v/%v; want Linux/unconfigured", snapshot.source, snapshot.state)
			}
			if snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
				t.Fatalf("failed snapshot exposed resource facts: available=%d reserve=%d", snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
			}
		})
	}
}

func TestDesktopResourceProvidersFailClosed(t *testing.T) {
	snapshot := newPlatformSnapshotProvider().Snapshot(context.Background())
	if snapshot.source != snapshotSourceLinux || snapshot.platformThreshold != 0 {
		t.Fatalf("production snapshot source/threshold = %v/%d; want Linux/zero", snapshot.source, snapshot.platformThreshold)
	}
	if snapshot.sequence == 0 || snapshot.observedAt.IsZero() {
		t.Fatalf("production snapshot lacks fresh observation metadata")
	}
	switch snapshot.state {
	case snapshotStateReady:
		if snapshot.codeOwnedReserve == 0 {
			t.Fatal("ready production snapshot lacks the process reserve")
		}
	case snapshotStateInsufficient:
		if snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve == 0 || snapshot.unavailableCause != CauseInsufficient {
			t.Fatalf("insufficient production snapshot is internally inconsistent: %+v", snapshot)
		}
	case snapshotStateUnconfigured:
		if snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
			t.Fatalf("fail-closed production snapshot exposed resource facts")
		}
	default:
		t.Fatalf("production Linux snapshot state = %v; want ready, insufficient, or explicit unconfigured", snapshot.state)
	}
}
