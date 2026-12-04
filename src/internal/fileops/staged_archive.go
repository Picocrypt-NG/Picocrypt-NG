package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// UsesPrivateWorkspace reports whether the plaintext stage is held outside
// the selected destination directory.
func (s *StagedFile) UsesPrivateWorkspace() bool {
	return s != nil && s.workspace != nil
}

// UnpackSameLevel extracts a private staged archive beside its selected target.
// The stage retains ownership of its archive and directory handles.
func (s *StagedFile) UnpackSameLevel(opts UnpackOptions) (err, warning error) {
	if !s.UsesPrivateWorkspace() || !s.plaintext || s.file == nil {
		return os.ErrInvalid, nil
	}
	if err := s.workspace.verify(); err != nil {
		return err, nil
	}
	opts.ZipPath, opts.ZipFile = s.targetPath, s.file
	opts.ExtractDir, opts.ExtractRoot = filepath.Dir(s.targetPath), s.root
	opts.ExpectedExtractRoot = s.rootInfo
	opts.SameLevel, opts.ReservedRootName = true, s.targetName
	opts.workspaceParent = s.workspace.parent
	return UnpackWithWorkspaceWarning(opts)
}

// RetainArchiveNoReplace links a complete private archive into the caller's
// pinned directory. The caller still owns the original stage through Cleanup.
func (s *StagedFile) RetainArchiveNoReplace(root *os.Root, name string) (retErr error) {
	if !s.UsesPrivateWorkspace() || !s.plaintext || s.file == nil || root == nil ||
		name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return os.ErrInvalid
	}
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	linked := false
	defer func() {
		retErr = errors.Join(retErr, parent.Close())
		if linked && retErr != nil {
			retErr = fmt.Errorf("recovery archive may exist at %s: %w", filepath.Join(root.Name(), name), retErr)
		}
	}()
	if err := s.file.Sync(); err != nil {
		return err
	}
	if err := s.workspace.verify(); err != nil {
		return err
	}
	archive, err := s.workspace.root.Lstat(s.stageName)
	if err != nil || !archive.Mode().IsRegular() || archive.Mode().Perm() != 0o600 ||
		!os.SameFile(s.stageInfo, archive) || !dircustody.ACLAllowsTrustedCleanup(s.file) {
		return errors.Join(errors.New("staged recovery archive changed"), err)
	}
	linked, _, err = publishUnpackFile(s.workspace.directory, parent, s.stageName, name, archive)
	if err != nil {
		return fmt.Errorf("link recovery archive: %w", err)
	}
	if err := SyncDirectory(parent); err != nil {
		return fmt.Errorf("sync recovery archive directory: %w", err)
	}
	published, err := root.Lstat(name)
	if err != nil || !os.SameFile(archive, published) {
		return errors.Join(errors.New("recovery archive name changed after publication"), err)
	}
	return nil
}
