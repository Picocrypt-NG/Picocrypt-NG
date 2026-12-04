//go:build linux || (darwin && cgo)

package fileops

import (
	"Picocrypt-NG/internal/dircustody/dircustodytest"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPlaintextWorkspaceRequiresSameFilesystem(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	info, err := parent.Stat()
	if err != nil {
		t.Fatal(err)
	}
	target := info.Sys().(*syscall.Stat_t)
	root, candidate := openPlaintextWorkspaceParent(dir, parent, target)
	if root == nil {
		t.Fatal("expected the current filesystem to accept a plaintext workspace")
	}
	defer root.Close()
	defer candidate.Close()
	otherVolume := *target
	otherVolume.Dev = ^otherVolume.Dev
	root, candidate = openPlaintextWorkspaceParent(dir, parent, &otherVolume)
	if root != nil {
		defer root.Close()
		defer candidate.Close()
		t.Fatal("accepted a plaintext workspace on a different filesystem")
	}
}

func TestPlaintextStagePreservesSelectedDestinationParent(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(shared, "result")
	stage, err := CreatePlaintextSiblingTemp(destination)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stage.Cleanup() }()
	if filepath.Dir(stage.Path()) == shared || filepath.Dir(filepath.Dir(stage.Path())) != dir {
		t.Fatalf("plaintext stage %q must be in a private child of the trusted ancestor", stage.Path())
	}
	parent, err := os.Stat(shared)
	if err != nil || !os.SameFile(parent, stage.TargetParentInfo()) {
		t.Fatalf("stage no longer tracks the destination directory: %v", err)
	}
	outputDir := filepath.Join(shared, "extract")
	reserved, err := stage.ReserveSiblingDirectory(outputDir)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := os.Lstat(outputDir)
	if err != nil || !actual.IsDir() || !os.SameFile(reserved, actual) {
		t.Fatalf("extraction root was not created at the selected destination: %v", err)
	}
}

func TestPlaintextStageCommitReportsPublishedOutputWithRetirementWarning(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(shared, "result")
	stage, err := CreatePlaintextSiblingTemp(destination)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stage.Cleanup() })
	contents := []byte("complete plaintext")
	if _, err := stage.File().Write(contents); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Dir(stage.Path())
	if workspace == shared {
		t.Fatal("expected a separate private workspace")
	}
	retained := filepath.Join(workspace, "keep")
	if err := os.WriteFile(retained, []byte("preserve this entry"), 0o600); err != nil {
		t.Fatal(err)
	}

	warning, err := stage.CommitWithCleanupWarning()
	if err != nil || !errors.Is(warning, syscall.ENOTEMPTY) {
		t.Fatalf("commit = warning %v, error %v; want published output and retirement warning", warning, err)
	}
	requireUnpackFileBytes(t, destination, contents)
	requireUnpackFileBytes(t, retained, []byte("preserve this entry"))
}
