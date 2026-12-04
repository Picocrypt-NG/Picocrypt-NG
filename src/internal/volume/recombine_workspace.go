//go:build linux || darwin

package volume

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/diskspace"
	"Picocrypt-NG/internal/fileops"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"syscall"
)

// Recombination needs named cleanup authority before legacy decryption can
// publish plaintext. Keep the existing path in trusted chunk directories and
// borrow a temporary descriptor elsewhere.
func prepareLegacyRecombineStage(inputBase, outputPath string, chunks []os.FileInfo, deniable, encryptedOutput bool) (*fileops.StagedFile, error) {
	trusted, err := legacyRecombinePathTrusted(inputBase)
	if err != nil || trusted {
		return nil, err
	}
	var needed int64
	for _, chunk := range chunks {
		if chunk == nil || chunk.Size() < 0 || chunk.Size() > math.MaxInt64-needed {
			return nil, errors.New("invalid recombined input size")
		}
		needed += chunk.Size()
	}
	// The output stage can coexist with both ciphertext files. Split input
	// bytes bound the plaintext written by legacy decryption.
	outputBytes := needed
	outputInfo, _ := os.Stat(filepath.Dir(outputPath))
	if deniable {
		// The recombined ciphertext and the unwrapped volume coexist.
		if needed > math.MaxInt64/2 {
			return nil, errors.New("invalid deniable recombined input size")
		}
		needed *= 2
	}
	tempDir := os.TempDir()
	var preferredErr error
	if outputPath != "" && filepath.Dir(outputPath) != tempDir {
		preferredDir := filepath.Dir(outputPath)
		parent, err := openLegacyWorkspaceParent(preferredDir, needed, outputBytes, outputInfo, encryptedOutput)
		if err == nil {
			return createLegacyRecombineStage(preferredDir, parent)
		}
		preferredErr = err
	}
	parent, err := openLegacyWorkspaceParent(tempDir, needed, outputBytes, outputInfo, encryptedOutput)
	if err != nil {
		return nil, errors.Join(preferredErr, err)
	}
	return createLegacyRecombineStage(tempDir, parent)
}

func prepareLegacyDeniabilityStage(volumePath string, size int64, recombined *fileops.StagedFile) (*fileops.StagedFile, error) {
	if recombined != nil {
		// Recombination has already budgeted both intermediates.
		return createLegacyDeniabilityStage(filepath.Dir(recombined.Path()), recombined.TargetParentInfo())
	}
	directory := filepath.Dir(volumePath)
	tempDir := filepath.Clean(os.TempDir())
	parent, err := openLegacyWorkspaceParent(directory, size, 0, nil, false)
	if err != nil && directory != tempDir {
		inputErr := err
		directory = tempDir
		parent, err = openLegacyWorkspaceParent(directory, size, 0, nil, false)
		if err != nil {
			return nil, errors.Join(inputErr, err)
		}
	}
	if err != nil {
		return nil, err
	}
	info, err := parent.Stat()
	if err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	stage, err := createLegacyDeniabilityStage(directory, info)
	if err := errors.Join(err, parent.Close()); err != nil {
		return nil, errors.Join(err, stage.Cleanup())
	}
	return stage, nil
}

func createLegacyDeniabilityStage(directory string, parentInfo os.FileInfo) (*fileops.StagedFile, error) {
	// The unwrapped container has a recognizable header, so apply the same
	// owner-only access checks as for an intermediate containing plaintext.
	stage, err := fileops.CreatePlaintextSiblingTemp(filepath.Join(directory, ".picocrypt-deniability"))
	if err != nil {
		return nil, err
	}
	if !os.SameFile(parentInfo, stage.TargetParentInfo()) {
		return nil, errors.Join(errors.New("deniability workspace parent changed"), stage.Cleanup())
	}
	return stage, nil
}

func legacyRecombinePathTrusted(path string) (trusted bool, retErr error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return false, err
	}
	defer func() { retErr = errors.Join(retErr, root.Close()) }()
	parent, err := root.Open(".")
	if err != nil {
		return false, err
	}
	defer func() { retErr = errors.Join(retErr, parent.Close()) }()
	if dircustody.TrustedCleanupParent(parent) {
		return true, nil
	}
	// An existing unsplit file still blocks recombination, even when the
	// temporary contents will be written elsewhere.
	if _, err := root.Lstat(filepath.Base(path)); err == nil {
		return false, fmt.Errorf("output file already exists: %s: %w", path, os.ErrExist)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return false, nil
}

func openLegacyWorkspaceParent(directory string, needed, outputBytes int64, outputInfo os.FileInfo, encryptedOutput bool) (*os.File, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	parent, err := root.Open(".")
	if err := errors.Join(err, root.Close()); err != nil {
		if parent != nil {
			err = errors.Join(err, parent.Close())
		}
		return nil, err
	}
	if !dircustody.TrustedCleanupParent(parent) {
		return nil, errors.Join(fmt.Errorf("legacy workspace has no trusted cleanup parent: %w", os.ErrPermission), parent.Close())
	}
	info, err := parent.Stat()
	if err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	if !encryptedOutput {
		needed, err = legacyRecombineWorkspaceBytes(info, outputInfo, needed, outputBytes)
		if err != nil {
			return nil, errors.Join(err, parent.Close())
		}
	}
	available, err := diskspace.AvailableFile(parent)
	if err != nil {
		return nil, errors.Join(err, parent.Close())
	}
	if available < needed {
		return nil, errors.Join(fmt.Errorf("insufficient disk space for legacy workspace: need %d bytes, have %d bytes", needed, available), parent.Close())
	}
	if encryptedOutput && legacyRecombineUsesOutputVolume(info, outputInfo) {
		if err := checkLegacyRecombineSpoolBudget(available-needed, outputBytes); err != nil {
			return nil, errors.Join(err, parent.Close())
		}
	}
	return parent, nil
}

func legacyRecombineUsesOutputVolume(workspace, output os.FileInfo) bool {
	if workspace != nil && output != nil {
		workspaceStat, workspaceOK := workspace.Sys().(*syscall.Stat_t)
		outputStat, outputOK := output.Sys().(*syscall.Stat_t)
		if workspaceOK && outputOK && workspaceStat != nil && outputStat != nil && workspaceStat.Dev != outputStat.Dev {
			return false
		}
	}
	return true
}

func legacyRecombineWorkspaceBytes(workspace, output os.FileInfo, needed, outputBytes int64) (int64, error) {
	if !legacyRecombineUsesOutputVolume(workspace, output) {
		return needed, nil
	}
	if needed > math.MaxInt64-outputBytes {
		return 0, errors.New("invalid recombined input and output size")
	}
	return needed + outputBytes, nil
}

func checkLegacyRecombineSpoolBudget(available, outputBytes int64) error {
	if outputBytes < 0 {
		return errors.New("invalid encrypted stdout output size")
	}
	physical, err := fileops.EncryptedSpoolPhysicalSize(uint64(outputBytes))
	if err != nil {
		return err
	}
	budget, err := encryptedDecryptOutputBudget(available)
	if err != nil {
		return err
	}
	if physical > budget {
		return fmt.Errorf("insufficient space for encrypted stdout after recombination: need %d bytes, budget %d bytes", physical, budget)
	}
	return nil
}

func createLegacyRecombineStage(directory string, parent *os.File) (stage *fileops.StagedFile, retErr error) {
	defer func() {
		retErr = errors.Join(retErr, parent.Close())
		if retErr != nil && stage != nil {
			retErr = errors.Join(retErr, stage.Cleanup())
			stage = nil
		}
	}()
	parentInfo, err := parent.Stat()
	if err != nil {
		return nil, err
	}
	stage, err = fileops.CreateSiblingTemp(filepath.Join(directory, ".picocrypt-recombined"))
	if err != nil {
		return nil, err
	}
	info, err := stage.File().Stat()
	if err != nil {
		return stage, err
	}
	if !os.SameFile(parentInfo, stage.TargetParentInfo()) || info.Mode().Perm() != 0o600 || !dircustody.CanRemoveName(parent, info) {
		return stage, fmt.Errorf("recombined input workspace authority is unavailable: %w", os.ErrPermission)
	}
	return stage, nil
}
