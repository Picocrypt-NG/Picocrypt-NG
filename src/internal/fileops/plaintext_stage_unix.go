//go:build linux || darwin

package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

func createPlaintextSiblingTempWithRoot(root *os.Root, rootInfo os.FileInfo, name, path string) (*StagedFile, error) {
	if !dircustody.Available() {
		return nil, errors.Join(fmt.Errorf("private plaintext staging: %w", errors.ErrUnsupported), root.Close())
	}
	parent, err := root.Open(".")
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	var workspace *plaintextStageWorkspace
	if !dircustody.TrustedCleanupParent(parent) {
		workspace, err = createPlaintextWorkspace(parent, rootInfo, filepath.Dir(path))
	}
	if err := errors.Join(err, parent.Close()); err != nil {
		return nil, errors.Join(err, workspace.close(), root.Close())
	}
	stage, err := createStagedFile(root, rootInfo, name, path, workspace)
	if err != nil {
		return nil, err
	}
	if err := establishPlaintextStageAccess(stage); err != nil {
		return nil, errors.Join(fmt.Errorf("establish access to plaintext stage: %w", err), stage.Cleanup())
	}
	stage.plaintext = true
	return stage, nil
}

func establishPlaintextStageAccess(stage *StagedFile) error {
	info := stage.stageInfo
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || int64(stat.Uid) != int64(os.Geteuid()) ||
		!info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return os.ErrPermission
	}
	if stage.workspace != nil {
		if err := stage.workspace.verify(); err != nil {
			return err
		}
	} else {
		parent, err := stage.root.Open(".")
		if err != nil {
			return err
		}
		trusted := dircustody.CanRemoveName(parent, info)
		closeErr := parent.Close()
		if !trusted {
			return errors.Join(os.ErrPermission, closeErr)
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return dircustody.EstablishPrivateFileACL(stage.file)
}

func createPlaintextWorkspace(targetParent *os.File, targetInfo os.FileInfo, targetDir string) (*plaintextStageWorkspace, error) {
	targetStat, ok := targetInfo.Sys().(*syscall.Stat_t)
	if !ok || targetStat == nil {
		return nil, errors.New("plaintext staging requires a verified destination filesystem")
	}
	tempDir, err := filepath.Abs(os.TempDir())
	if err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		return nil, fmt.Errorf("resolve plaintext staging destination: %w", err)
	}
	named, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(targetInfo, named) {
		return nil, fmt.Errorf("plaintext staging destination directory changed: %w", os.ErrPermission)
	}
	var candidates []string
	seen := make(map[string]bool)
	for _, dir := range []string{targetDir, resolved} {
		for filepath.Dir(dir) != dir {
			dir = filepath.Dir(dir)
			if seen[dir] {
				break
			}
			seen[dir] = true
			if dir != tempDir {
				candidates = append(candidates, dir)
			}
		}
	}
	candidates = append(candidates, tempDir)
	for _, path := range candidates {
		parentRoot, parent := openPlaintextWorkspaceParent(path, targetParent, targetStat)
		if parentRoot == nil {
			continue
		}
		name := ".picocrypt-plaintext-" + rand.Text()
		root, directory, identity, err := dircustody.CreatePrivateDirectory(parentRoot, parent, name)
		closeErr := parent.Close()
		if err != nil {
			return nil, errors.Join(fmt.Errorf("create private plaintext staging directory: %w", err), closeErr, parentRoot.Close())
		}
		w := &plaintextStageWorkspace{root: root, directory: directory, identity: identity, parent: parentRoot, name: name}
		if closeErr != nil {
			return nil, errors.Join(closeErr, w.close())
		}
		if runtime.GOOS == "darwin" {
			if err := SyncDirectory(directory); err != nil {
				return nil, errors.Join(fmt.Errorf("sync private plaintext staging directory: %w", err), w.close())
			}
		}
		return w, nil
	}
	return nil, fmt.Errorf("no trusted writable plaintext staging directory on the destination mount: %w", os.ErrPermission)
}

func openPlaintextWorkspaceParent(path string, targetParent *os.File, target *syscall.Stat_t) (*os.Root, *os.File) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil
	}
	parent, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, nil
	}
	info, err := parent.Stat()
	if err == nil {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat != nil && stat.Dev == target.Dev &&
			dircustody.TrustedCleanupParent(parent) &&
			samePlaintextMount(parent, targetParent) &&
			unix.Faccessat(int(parent.Fd()), ".", unix.W_OK|unix.X_OK, unix.AT_EACCESS) == nil {
			return root, parent
		}
	}
	_ = parent.Close()
	_ = root.Close()
	return nil, nil
}

func renamePlaintextStage(source *os.File, name string, destination *os.File, target string) error {
	return unix.Renameat(int(source.Fd()), name, int(destination.Fd()), target)
}
