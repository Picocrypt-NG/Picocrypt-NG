//go:build linux && !android

package volume

import (
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type desktopCleanupReporter struct {
	compressionStarted bool
	onCompression      func()
}

func (reporter *desktopCleanupReporter) SetStatus(status string) {
	if status == "Compressing files..." && !reporter.compressionStarted {
		reporter.compressionStarted = true
		if reporter.onCompression != nil {
			reporter.onCompression()
		}
	}
}

func TestDesktopArchiveReadbackUsesTheSelectedOrderedKeyfiles(t *testing.T) {
	dir := t.TempDir()
	source, output := filepath.Join(dir, "source"), filepath.Join(dir, "output.pcv")
	keyfiles := []string{filepath.Join(dir, "z.key"), filepath.Join(dir, "a.key")}
	for name, data := range map[string]string{
		source: "selected plaintext", keyfiles[0]: "first public test key", keyfiles[1]: "second public test key",
	} {
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var moveErr error
	reporter := &desktopCleanupReporter{onCompression: func() {
		for _, path := range keyfiles {
			moveErr = errors.Join(moveErr, os.Rename(path, path+".moved"))
		}
	}}
	result, err := EncryptWithResult(t.Context(), &EncryptRequest{
		VerifyBeforeRemoval: true, PCV3: true, Compress: true, Reporter: reporter,
		InputFiles: []string{source}, OnlyFiles: []string{source}, OutputFile: output,
		Password: []byte("public fixture password"), Keyfiles: keyfiles, KeyfileOrdered: true,
	}, pcv3operation.ExecutionOptions{LinuxDesktopCleanup: true})
	if !reporter.compressionStarted || moveErr != nil {
		t.Fatalf("fixture did not move both keyfiles during compression: %v", moveErr)
	}
	if err != nil || !result.SourceDeletionAllowed() || result.CompletionClass() != pcv3operation.CompletionClean {
		t.Fatalf("archive readback did not authenticate with the held ordered keyfiles: %v", err)
	}
	for name, want := range map[string]string{
		source: "selected plaintext", keyfiles[0] + ".moved": "first public test key", keyfiles[1] + ".moved": "second public test key",
	} {
		if data, err := os.ReadFile(name); err != nil || string(data) != want {
			t.Fatalf("source or keyfile changed: %v", err)
		}
	}
	for _, path := range keyfiles {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("old keyfile name was recreated: %v", err)
		}
	}
}
func (*desktopCleanupReporter) SetProgress(float32, string) {}
func (*desktopCleanupReporter) SetCanCancel(bool)           {}
func (*desktopCleanupReporter) Update()                     {}
func (*desktopCleanupReporter) IsCancelled() bool           { return false }

func TestDesktopUnprovenCleanupRefusesBeforeArchivePreparation(t *testing.T) {
	parent := t.TempDir()
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, []byte("selected plaintext"), 0o600); err != nil {
		t.Fatal(err)
	}
	foreignJournal := filepath.Join(parent, ".picocrypt-pcv3-stage.journal")
	if err := os.WriteFile(foreignJournal, []byte("unproven record"), 0o600); err != nil {
		t.Fatal(err)
	}
	reporter := &desktopCleanupReporter{}
	result, err := EncryptWithResult(context.Background(), &EncryptRequest{
		InputFiles: []string{source}, OutputFile: filepath.Join(parent, "output"),
		Password: []byte("password"), PCV3: true, Compress: true, Reporter: reporter,
	}, pcv3operation.ExecutionOptions{LinuxDesktopCleanup: true})
	if !errors.Is(err, pcv3publication.ErrCleanupIncomplete) || reporter.compressionStarted {
		t.Fatalf("unproven cleanup reached archive preparation: compression=%v result=%v err=%v", reporter.compressionStarted, result, err)
	}
	data, readErr := os.ReadFile(source)
	if readErr != nil || string(data) != "selected plaintext" {
		t.Fatalf("selected source changed: %q %v", data, readErr)
	}
}
