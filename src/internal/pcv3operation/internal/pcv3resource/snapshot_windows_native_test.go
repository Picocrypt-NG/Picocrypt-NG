//go:build windows

package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exercise the real observer on the execution host. The same product process
// must expose headroom outside jobs and refuse it when an unknown ancestor job
// can constrain commit. The logged facts distinguish these CI environments.
func TestWindowsNativeResourceSnapshotMatchesObservedJobBoundary(t *testing.T) {
	status, statusOK := readWindowsMemoryStatus()
	privateCommit, privateOK := readWindowsPrivateCommit()
	outsideJob := windowsProcessOutsideJob()
	snapshot := newPlatformSnapshotProvider().Snapshot(context.Background())
	t.Logf("native Windows memory: statusOK=%t privateOK=%t outsideJob=%t physical=%d commit=%d virtual=%d private=%d snapshotState=%d headroom=%d reserve=%d",
		statusOK, privateOK, outsideJob, status.availablePhysical, status.availableCommit,
		status.availableVirtual, privateCommit, snapshot.state, snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
	if snapshot.source != snapshotSourceWindows || snapshot.platformThreshold != 0 ||
		snapshot.sequence == 0 || snapshot.observedAt.IsZero() {
		t.Fatalf("native snapshot has invalid source or observation metadata: %+v", snapshot)
	}
	if outsideJob && statusOK && privateOK && privateCommit <= status.totalCommit {
		if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable == 0 || snapshot.codeOwnedReserve == 0 {
			t.Fatalf("valid native facts outside jobs must supply genuine admission headroom: %+v", snapshot)
		}
		return
	}
	if snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
		t.Fatalf("uncertain native facts must not supply admission headroom: %+v", snapshot)
	}
}

// Keep job membership confined to short-lived helper processes. In particular,
// a limit on the parent of the observed job cannot be read from its immediate job.
func TestWindowsNestedJobAdmissionFailsClosed(t *testing.T) {
	runWindowsJobCase(t, "nested")
}

func TestWindowsJobRequestAdmission(t *testing.T) {
	for _, scenario := range []string{"roomy", "process-cap", "sibling-charge"} {
		t.Run(scenario, func(t *testing.T) { runWindowsJobCase(t, scenario) })
	}
}

const (
	windowsJobCaseEnv       = "PICOCRYPT_TEST_WINDOWS_JOB_CASE"
	windowsJobHostShortfall = "insufficient measured Windows host headroom"
)

func runWindowsJobCase(t *testing.T, scenario string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.v", "-test.run=^TestWindowsJobHelper$", "-test.timeout=25s")
	cmd.Env = append(os.Environ(), windowsJobCaseEnv+"="+scenario)
	output, err := cmd.CombinedOutput()
	if err == nil && bytes.Contains(output, []byte("--- SKIP: TestWindowsJobHelper ")) &&
		bytes.Contains(output, []byte(windowsJobHostShortfall)) {
		t.Skipf("%s: %s", scenario, output)
	}
	if err != nil || !bytes.Contains(output, []byte("verified Windows job: "+scenario+"\n")) {
		t.Fatalf("%s native job scenario did not finish: %v\n%s", scenario, err, output)
	}
}

// Sample the helper's own raw OS counters before assigning any test job. A
// refusal by the admission path under test must never become a fixture skip.
func requireWindowsJobHostHeadroom(t *testing.T, workspace, siblingCommit uint64) {
	t.Helper()
	status, statusOK := readWindowsMemoryStatus()
	reserve, reserveOK := readWindowsPrivateCommit()
	if !statusOK || !reserveOK || reserve > status.totalCommit {
		t.Fatal("cannot measure Windows job fixture host prerequisites")
	}
	available := min(status.availablePhysical, status.availableCommit, status.availableVirtual)
	if available < workspace || available-workspace < reserve || status.availableCommit-workspace-reserve < siblingCommit {
		t.Skipf("%s: available=%d commit=%d workspace=%d private=%d sibling_commit=%d bytes",
			windowsJobHostShortfall, available, status.availableCommit, workspace, reserve, siblingCommit)
	}
}

func TestWindowsJobHelper(t *testing.T) {
	scenario := os.Getenv(windowsJobCaseEnv)
	if scenario == "" {
		return
	}
	admitter := newAdmitter(windowsSnapshotProvider{})
	switch scenario {
	case "roomy":
		requireWindowsJobHostHeadroom(t, pcv3credential.FixedKDFMemoryKiB*1024, 0)
		joinWindowsTestJob(t, 0, 0)
		requireWindowsKDFDecision(t, admitter, true)
		requireWindowsZIPDecision(t, admitter, 8<<20, true)
	case "nested":
		requireWindowsJobHostHeadroom(t, 8<<20, 0)
		joinWindowsTestJob(t, windows.JOB_OBJECT_LIMIT_JOB_MEMORY, 512<<20)
		joinWindowsTestJob(t, 0, 0)
		snapshot := (windowsSnapshotProvider{}).Snapshot(t.Context())
		if snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 ||
			snapshot.unavailableCause != CauseWindowsJobLimits {
			t.Fatalf("passive snapshot in nested job = %+v; want unknown without admission headroom", snapshot)
		}
		requireWindowsZIPDecision(t, admitter, 8<<20, true)
		requireWindowsKDFDecision(t, admitter, false)
		requireWindowsZIPDecision(t, admitter, 768<<20, false)
	case "process-cap":
		requireWindowsJobHostHeadroom(t, 8<<20, 0)
		joinWindowsTestJob(t, windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY, 256<<20)
		requireWindowsZIPDecision(t, admitter, 8<<20, true)
		requireWindowsKDFDecision(t, admitter, false)
		requireWindowsZIPDecision(t, admitter, 256<<20, false)
	case "sibling-charge":
		// The sibling commits another 256 MiB but never touches those pages.
		requireWindowsJobHostHeadroom(t, 256<<20, 256<<20)
		testWindowsSiblingCharge(t, admitter)
	case "hold-commit":
		var signal [1]byte
		if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil {
			t.Fatal(err)
		}
		// Commit is charged to the ancestor job without touching these pages.
		area, err := windows.VirtualAlloc(0, 256<<20, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
		if err != nil {
			t.Fatalf("charge sibling process: %v", err)
		}
		if _, err := os.Stdout.Write([]byte{'C'}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil {
			t.Fatal(err)
		}
		if err := windows.VirtualFree(area, 0, windows.MEM_RELEASE); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown job test role %q", scenario)
	}
	fmt.Printf("verified Windows job: %s\n", scenario)
}

func joinWindowsTestJob(t *testing.T, flag uint32, limit uintptr) {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(job) })
	if flag != 0 {
		limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		limits.BasicLimitInformation.LimitFlags = flag
		if flag == windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY {
			limits.ProcessMemoryLimit = limit
		} else {
			limits.JobMemoryLimit = limit
		}
		if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
			t.Fatalf("set Windows job limit: %v", err)
		}
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		t.Fatalf("assign Windows job: %v", err)
	}
	if windowsProcessOutsideJob() {
		t.Fatal("assigned test process observed outside job")
	}
}

func requireWindowsKDFDecision(t *testing.T, admitter *resourceAdmitter, grant bool) {
	t.Helper()
	decision, cause := admitter.admitKDF(t.Context(), pcv3credential.KDFProfile{
		ID: 1, Argon2Version: 0x13, Time: 4, MemoryKiB: 1 << 20, Parallelism: 4, SaltBytes: 16, OutputBytes: 32,
	})
	if grant {
		if decision != pcv3credential.KDFAdmissionGranted || cause != CauseNone {
			t.Fatalf("roomy job must admit the fixed 1 GiB KDF: decision=%v cause=%v", decision, cause)
		}
	} else if decision != pcv3credential.KDFAdmissionDeniedInsufficient && decision != pcv3credential.KDFAdmissionDeniedUnknown {
		t.Fatalf("binding job limit must refuse the fixed KDF: decision=%v cause=%v", decision, cause)
	}
}

func requireWindowsZIPDecision(t *testing.T, admitter *resourceAdmitter, bytes uint64, grant bool) {
	t.Helper()
	err := admitter.admitWorkingMemory(t.Context(), bytes)
	if grant && err != nil || !grant && !errors.Is(err, errWorkingMemoryInsufficient) && !errors.Is(err, errWorkingMemoryUnknown) {
		t.Fatalf("ZIP workspace=%d grant=%t: %v", bytes, grant, err)
	}
}

func testWindowsSiblingCharge(t *testing.T, admitter *resourceAdmitter) {
	t.Helper()
	joinWindowsTestJob(t, windows.JOB_OBJECT_LIMIT_JOB_MEMORY, 512<<20)
	// The sibling inherits only the outer job. Its charge must affect requests
	// by this process even after this process joins an unrestricted inner job.
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWindowsJobHelper$", "-test.timeout=20s")
	cmd.Env = append(os.Environ(), windowsJobCaseEnv+"=hold-commit")
	cmd.Stderr = os.Stderr
	writer, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	reader, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	expect := func(want byte) {
		t.Helper()
		var data [1]byte
		if _, err := io.ReadFull(reader, data[:]); err != nil || data[0] != want {
			t.Fatalf("sibling did not reach phase %c (got %q): %v", want, data, err)
		}
	}
	expect('R')
	joinWindowsTestJob(t, 0, 0)
	requireWindowsZIPDecision(t, admitter, 256<<20, true)
	if _, err := writer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	expect('C')
	requireWindowsZIPDecision(t, admitter, 256<<20, false)
	if _, err := writer.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("sibling cleanup: %v", err)
	}
	requireWindowsZIPDecision(t, admitter, 256<<20, true)
}
