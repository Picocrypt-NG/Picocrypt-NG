package volume

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func requireVacantArchiveName(parent *os.Root, name string) error {
	if _, err := parent.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("auto-unzip cannot safely remove an existing archive in a shared output directory: %s: %w", name, os.ErrExist)
}

func openVacantArchiveParent(stage *fileops.StagedFile, output string) (*os.Root, string, string, os.FileInfo, error) {
	root, path, name, info, err := openStagedOutputParent(stage, output)
	if err != nil {
		return nil, "", "", nil, err
	}
	if err := requireVacantArchiveName(root, name); err != nil {
		return nil, "", "", nil, closePinnedAutoUnzipRoot(root, err)
	}
	return root, path, name, info, nil
}

func retireExtractedArchive(ctx *OperationContext) error {
	warning, err := ctx.stagedOutput.CleanupWithWorkspaceWarning()
	ctx.stagedOutput = nil
	return errors.Join(err, ctx.recordOutputCleanupWarning(warning))
}

func retainSharedRecoveryArchive(stage *fileops.StagedFile, root *os.Root, output, name string) error {
	if err := verifyAutoUnzipParentPath(filepath.Dir(output), stage.TargetParentInfo()); err != nil {
		return err
	}
	if err := stage.RetainArchiveNoReplace(root, name); err != nil {
		return err
	}
	if err := verifyAutoUnzipParentPath(filepath.Dir(output), stage.TargetParentInfo()); err != nil {
		return fmt.Errorf("recovery archive may exist in the originally selected directory for %s: %w", output, err)
	}
	return nil
}

func sharedArchiveRecoveryAllowed(ctx *OperationContext, err error) bool {
	return !ctx.IsCancelled() && !errors.Is(err, fileops.ErrUnpackCleanupIncomplete) &&
		!errors.Is(err, fileops.ErrZIPMetadataLimit) && (recoverableZIPError(err) || errors.Is(err, os.ErrExist))
}

func autoUnzipSharedSameLevel(ctx *OperationContext, req *DecryptRequest) (retErr error) {
	stage := ctx.stagedOutput
	parent, path, name, info, err := openVacantArchiveParent(stage, req.OutputFile)
	if err != nil {
		return err
	}
	defer func() { retErr = closePinnedAutoUnzipRoot(parent, retErr) }()
	budget := fileops.NewZIPResourceBudget()
	if err := pcv3operation.AdmitZIPWorkingMemory(ctx.Ctx, budget); err != nil {
		return err
	}
	archive, err := ctx.stagedOutputFile()
	if err != nil {
		return err
	}
	ctx.SetStatus("Unzipping...")
	unpackErr, warning := fileops.UnpackWithWorkspaceWarning(fileops.UnpackOptions{
		Budget: budget, ZipPath: req.OutputFile, ZipFile: archive,
		ExtractDir: path, ExtractRoot: parent, ExpectedExtractRoot: info,
		SameLevel: true, ReservedRootName: name,
		Progress: ctx.UpdateProgress, Status: ctx.SetStatus, Cancel: ctx.IsCancelled,
	})
	defer func() { retErr = errors.Join(retErr, ctx.recordOutputCleanupWarning(warning)) }()
	if unpackErr != nil {
		if sharedArchiveRecoveryAllowed(ctx, unpackErr) {
			unpackErr = errors.Join(unpackErr, retainSharedRecoveryArchive(stage, parent, req.OutputFile, name))
		}
		return fmt.Errorf("unzip: %w", unpackErr)
	}
	return errors.Join(retireExtractedArchive(ctx), verifyAutoUnzipParentPath(path, info), requireVacantArchiveName(parent, name))
}
