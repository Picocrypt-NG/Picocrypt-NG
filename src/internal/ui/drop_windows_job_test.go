//go:build windows

package ui

import (
	"Picocrypt-NG/internal/app"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"fyne.io/fyne/v2"
	"golang.org/x/sys/windows"
)

// Windows launchers may place the desktop application in a job without a memory
// limit. Selecting two small files there must still reach ZIP-and-encrypt.
func TestMultiFileDropInsideWindowsJob(t *testing.T) {
	const child = "PICOCRYPT_TEST_MULTI_DROP_JOB_CHILD"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMultiFileDropInsideWindowsJob$", "-test.timeout=45s")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("multi-file drop in Windows job: %v\n%s", err, out)
		}
		return
	}

	// Job membership cannot be undone. Assign just this disposable child.
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(job)
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		t.Fatalf("assign GUI test process to job: %v", err)
	}

	a := createUIReadyDropTestApp(t, newTestFyneApp(t))
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "first.txt"), filepath.Join(dir, "second.txt")}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fyne.DoAndWait(func() {
		accepted := a.onDrop(paths)
		selection := a.State.Snapshot()
		ui := a.State.UISnapshot()
		if !accepted || ui.Mode != "encrypt" || ui.StartAction != app.StartActionZipAndEncrypt || !slices.Equal(selection.InputFiles, paths) {
			t.Errorf("multi-file drop: accepted=%t mode=%q action=%v files=%v status=%q", accepted, ui.Mode, ui.StartAction, selection.InputFiles, ui.Status.Text)
		}
	})
}
