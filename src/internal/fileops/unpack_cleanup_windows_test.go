//go:build windows

package fileops

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUnpackWindowsCleanupRequiresOwnedStage(t *testing.T) {
	base := t.TempDir()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	const stageName = "owned-stage"
	const stageContents = "temporary extraction bytes"
	const otherName = "unrelated-file"
	const otherContents = "preserve unrelated bytes"
	stage, err := root.OpenFile(stageName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := stage.WriteString(stageContents)
	info, statErr := stage.Stat()
	if err := errors.Join(writeErr, statErr, stage.Close()); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(otherName, []byte(otherContents), 0o600); err != nil {
		t.Fatal(err)
	}

	entry := stagedUnpackEntry{stageName: otherName, outPath: filepath.Join(base, "payload.txt"), info: info}
	if cleaned, err := entry.cleanup(root); cleaned || !errors.Is(err, ErrUnpackCleanupIncomplete) || entry.stageName != otherName {
		t.Fatalf("cleaning unrelated file = %t, %v, name %q", cleaned, err, entry.stageName)
	}
	requireUnpackFileBytes(t, filepath.Join(base, otherName), []byte(otherContents))
	requireUnpackFileBytes(t, filepath.Join(base, stageName), []byte(stageContents))

	entry.stageName = stageName
	if cleaned, err := entry.cleanup(root); err != nil || !cleaned || entry.stageName != "" {
		t.Fatalf("cleaning owned stage = %t, %v, name %q", cleaned, err, entry.stageName)
	}
	if _, err := root.Lstat(stageName); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("inspect cleaned stage = %v, want absence", err)
	}
	requireUnpackFileBytes(t, filepath.Join(base, otherName), []byte(otherContents))
}
