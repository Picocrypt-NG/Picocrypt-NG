package fileops

import (
	"Picocrypt-NG/internal/diskspace"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

var (
	unpackPublishFn          = publishUnpackFile
	unpackCopyFn             = io.Copy
	unpackProbeCopySpace     = diskspace.AvailableFile
	unpackRemoveCopyTargetFn = removeUnpackCopyTarget
)

// SetProviderZIPModTime only changes an open regular file. The caller must
// retain the descriptor through the call and serialize it against Close.
func SetProviderZIPModTime(file *os.File, modified time.Time) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.ErrUnsupported
	}
	if !restoreHandleTime(file, modified) {
		return errors.ErrUnsupported
	}
	return nil
}

// Use only the still-open output handle, even for an exclusive copy whose
// public name might already have been replaced.
func (entry *stagedUnpackEntry) restoreModTime(file *os.File) error {
	if entry.modified == nil {
		return nil
	}
	if entry.manifest != nil {
		entry.metadataIssue = !restoreHandleTime(file, *entry.modified)
		return nil
	}
	if err := setUnpackModTime(file, *entry.modified); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return fmt.Errorf("set modification time for %s: %w", entry.outPath, err)
	}
	return nil
}

func (entry *stagedUnpackEntry) checkStage(root *os.Root) error {
	info, err := root.Lstat(entry.stageName)
	if err != nil {
		return fmt.Errorf("inspect stage for %s: %w", entry.outPath, err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(entry.info, info) {
		return fmt.Errorf("stage path changed before publishing %s", entry.outPath)
	}
	return nil
}

func publishStagedUnpackEntry(
	workspace *unpackWorkspace, dirs *unpackDirectories, entry *stagedUnpackEntry, cancel CancelFunc,
) (published bool, durabilityErr, retErr error) {
	parentName, targetName := filepath.Dir(entry.targetName), filepath.Base(entry.targetName)
	targetRoot, err := dirs.open(parentName, false)
	if err != nil {
		return false, nil, err
	}
	defer func() {
		if err := dirs.close(targetRoot); err != nil {
			retErr = errors.Join(retErr, err, ErrUnpackCleanupIncomplete)
		}
	}()
	targetDirectory, err := targetRoot.Open(".")
	if err != nil {
		return false, nil, fmt.Errorf("open extraction destination parent %s: %w", entry.outPath, err)
	}
	defer func() {
		if err := targetDirectory.Close(); err != nil {
			retErr = errors.Join(retErr, err, ErrUnpackCleanupIncomplete)
		}
	}()
	if err := workspace.verifyPrivate(); err != nil {
		return false, nil, err
	}
	if err := entry.checkStage(workspace.root); err != nil {
		return false, nil, err
	}
	if err := dirs.verify(parentName); err != nil {
		return false, nil, err
	}

	published, stageConsumed, nativeErr := unpackPublishFn(
		workspace.directory, targetDirectory, entry.stageName, targetName, entry.info,
	)
	if stageConsumed {
		entry.stageName = ""
	}
	outputInfo := entry.info
	switch {
	case published && nativeErr != nil:
		return true, nil, fmt.Errorf("publish extraction output %s: %w", entry.outPath, nativeErr)
	case !published && errors.Is(nativeErr, errors.ErrUnsupported) && !errors.Is(nativeErr, ErrUnpackCleanupIncomplete):
		outputInfo, published, durabilityErr, err = copyStagedUnpackEntry(
			workspace.root, targetRoot, targetDirectory, targetName, entry, cancel,
		)
		if err != nil {
			return published, durabilityErr, err
		}
	case !published:
		return false, nil, fmt.Errorf("publish extraction output %s: %w", entry.outPath, nativeErr)
	}

	if err := entry.checkPublished(targetRoot, outputInfo); err != nil {
		return true, durabilityErr, err
	}
	if err := dirs.verify(parentName); err != nil {
		return true, durabilityErr, err
	}
	if proven, err := workspace.cleanup(entry); !proven || err != nil {
		return true, durabilityErr, errors.Join(err, ErrUnpackCleanupIncomplete)
	}
	entry.publishedInfo = outputInfo
	entry.info = nil
	return true, durabilityErr, nil
}

func (entry *stagedUnpackEntry) checkPublished(parent *os.Root, expected os.FileInfo) error {
	current, err := parent.Lstat(filepath.Base(entry.targetName))
	if err != nil {
		return fmt.Errorf("inspect published extraction output %s: %w", entry.outPath, err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return fmt.Errorf("published extraction output changed: %s", entry.outPath)
	}
	return nil
}

func (dirs *unpackDirectories) verifyPublished(entry *stagedUnpackEntry) error {
	parent, err := dirs.open(filepath.Dir(entry.targetName), false)
	if err != nil {
		return err
	}
	return errors.Join(entry.checkPublished(parent, entry.publishedInfo), dirs.close(parent))
}

func copyStagedUnpackEntry(
	stageRoot, targetRoot *os.Root, targetDirectory *os.File, targetName string, entry *stagedUnpackEntry, cancel CancelFunc,
) (info os.FileInfo, published bool, durabilityErr, retErr error) {
	stage, err := stageRoot.Open(entry.stageName)
	if err != nil {
		return nil, false, nil, fmt.Errorf("open stage for %s: %w", entry.outPath, err)
	}
	defer func() {
		if err := stage.Close(); err != nil {
			retErr = errors.Join(retErr, err, ErrUnpackCleanupIncomplete)
		}
	}()
	stageInfo, err := stage.Stat()
	if err != nil || !stageInfo.Mode().IsRegular() || !os.SameFile(entry.info, stageInfo) {
		return nil, false, nil, errors.Join(fmt.Errorf("stage changed before copying %s", entry.outPath), err)
	}

	if cancel != nil && cancel() {
		return nil, false, nil, errZIPCancelled
	}
	available, err := unpackProbeCopySpace(targetDirectory)
	if err != nil {
		return nil, false, nil, fmt.Errorf("check available disk space for extraction output %s: %w", entry.outPath, err)
	}
	if stageInfo.Size() > available {
		return nil, false, nil, fmt.Errorf("insufficient disk space for extraction output %s: need %d bytes, have %d", entry.outPath, stageInfo.Size(), available)
	}
	if cancel != nil && cancel() {
		return nil, false, nil, errZIPCancelled
	}
	target, err := createUnpackCopyTarget(targetRoot, targetDirectory, targetName)
	if err != nil {
		return nil, false, nil, fmt.Errorf("create extraction destination %s: %w", entry.outPath, err)
	}
	published = true
	defer func() {
		copyFailed := retErr != nil
		markedForRemoval := false
		if copyFailed {
			if err := unpackRemoveCopyTargetFn(target); err == nil {
				markedForRemoval = true
			} else if !errors.Is(err, errors.ErrUnsupported) {
				retErr = errors.Join(retErr, fmt.Errorf("remove incomplete extraction output %s: %w", entry.outPath, err))
			}
		}
		closeErr := target.Close()
		if closeErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("close extraction destination %s: %w", entry.outPath, closeErr), ErrUnpackCleanupIncomplete)
		}
		if !copyFailed {
			return
		}
		if markedForRemoval && closeErr == nil {
			if _, err := targetRoot.Lstat(targetName); errors.Is(err, os.ErrNotExist) {
				published = false
				return
			} else if err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("verify removal of incomplete extraction output %s: %w", entry.outPath, err))
			}
		}
		retErr = errors.Join(retErr, fmt.Errorf("incomplete extraction output may remain at %s", entry.outPath))
	}()
	info, err = target.Stat()
	if err != nil {
		return nil, true, nil, fmt.Errorf("inspect extraction destination %s: %w", entry.outPath, err)
	}
	var dst io.Writer = target
	if cancel != nil {
		dst = &zipCancelWriter{Writer: target, cancel: cancel}
	}
	if _, err := unpackCopyFn(dst, stage); err != nil {
		return nil, true, nil, fmt.Errorf("copy staged output %s: %w", entry.outPath, err)
	}
	if err := entry.restoreModTime(target); err != nil {
		return nil, true, nil, err
	}
	if err := target.Sync(); err != nil {
		durabilityErr = fmt.Errorf("sync extraction destination %s: %w", entry.outPath, err)
	}
	return info, true, durabilityErr, nil
}
