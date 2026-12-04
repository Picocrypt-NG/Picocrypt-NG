package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/diskspace"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

type unpackWorkspace struct {
	root             *os.Root
	directory        *os.File
	parent           *os.Root
	parentDirectory  *os.File
	name             string
	identity         os.FileInfo
	separateCapacity bool
	ownsParent       bool
	warning          error
}

var (
	unpackCreatePrivateDirectory = dircustody.CreatePrivateDirectory
	unpackSyncWorkspaceParent    = SyncDirectory
)

func openUnpackWorkspace(destination, preferred *os.Root, warning *error) (*unpackWorkspace, error) {
	if runtime.GOOS == "windows" {
		return &unpackWorkspace{root: destination}, nil
	}
	if !dircustody.Available() {
		return nil, fmt.Errorf("private workspace for ZIP extraction: %w", errors.ErrUnsupported)
	}

	for _, root := range []*os.Root{destination, preferred} {
		if root == nil {
			continue
		}
		parent, err := openUnpackWorkspaceParent(root)
		if err != nil {
			if root == preferred && unavailableUnpackParent(err) {
				continue
			}
			return nil, err
		}
		if parent == nil {
			continue
		}
		workspace, err := createUnpackWorkspace(root, parent, root != destination)
		if err == nil {
			return workspace, nil
		}
		var modeErr *dircustody.PrivateDirectoryModeError
		if errors.As(err, &modeErr) {
			*warning = errors.Join(*warning, retireRejectedUnpackWorkspace(root, parent, modeErr.Info))
		} else if root != preferred || !unavailableUnpackParent(err) {
			return nil, errors.Join(err, parent.Close())
		}
		if closeErr := parent.Close(); closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
	}

	temp, err := os.OpenRoot(os.TempDir())
	if err != nil {
		return nil, fmt.Errorf("open temporary parent for ZIP extraction: %w", err)
	}
	parent, err := openUnpackWorkspaceParent(temp)
	if err != nil {
		return nil, errors.Join(err, temp.Close())
	}
	if parent == nil {
		return nil, errors.Join(errors.New("no verifiable private workspace for ZIP extraction"), temp.Close())
	}
	workspace, err := createUnpackWorkspace(temp, parent, true)
	if err != nil {
		var modeErr *dircustody.PrivateDirectoryModeError
		if errors.As(err, &modeErr) {
			*warning = errors.Join(*warning, retireRejectedUnpackWorkspace(temp, parent, modeErr.Info))
		}
		return nil, errors.Join(err, parent.Close(), temp.Close())
	}
	workspace.ownsParent = true
	return workspace, nil
}

// A pre-creation refusal in an optional parent can fall back to TMPDIR.
// Once mkdir succeeds, verification errors carry ErrPrivateDirectoryUnverified.
func unavailableUnpackParent(err error) bool {
	return !errors.Is(err, dircustody.ErrPrivateDirectoryUnverified) &&
		(errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) ||
			errors.Is(err, syscall.EDQUOT) || errors.Is(err, syscall.ENOSPC))
}

// A nil directory with no error means the parent is not suitable for staging.
func openUnpackWorkspaceParent(root *os.Root) (*os.File, error) {
	parent, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open parent for ZIP workspace: %w", err)
	}
	if !dircustody.TrustedCleanupParent(parent) {
		return nil, parent.Close()
	}
	supportsPermissions, err := unpackWorkspacePermissionsSupported(parent)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("inspect ZIP workspace filesystem: %w", err), parent.Close())
	}
	if !supportsPermissions {
		return nil, parent.Close()
	}
	return parent, nil
}

func createUnpackWorkspace(parent *os.Root, parentDirectory *os.File, separateCapacity bool) (*unpackWorkspace, error) {
	name := ".picocrypt-unpack-work-" + rand.Text()
	root, directory, identity, err := unpackCreatePrivateDirectory(parent, parentDirectory, name)
	if err != nil {
		var modeErr *dircustody.PrivateDirectoryModeError
		if errors.Is(err, dircustody.ErrPrivateDirectoryUnverified) && !errors.As(err, &modeErr) {
			err = errors.Join(err, ErrUnpackCleanupIncomplete)
		}
		return nil, fmt.Errorf("create private ZIP workspace: %w", err)
	}
	return &unpackWorkspace{
		root:             root,
		directory:        directory,
		parent:           parent,
		parentDirectory:  parentDirectory,
		name:             name,
		identity:         identity,
		separateCapacity: separateCapacity,
	}, nil
}

func (workspace *unpackWorkspace) verifyPrivate() error {
	if workspace.identity != nil && !dircustody.PrivateCleanupAllowed(workspace.directory, workspace.identity) {
		return errors.New("ZIP workspace custody unavailable")
	}
	return nil
}

func (workspace *unpackWorkspace) verifyBinding() error {
	if err := workspace.verifyPrivate(); err != nil || workspace.identity == nil {
		return err // Windows verifies and removes individual staged files by handle.
	}
	return verifyUnpackWorkspaceName(workspace.parent, workspace.parentDirectory, workspace.name, workspace.identity)
}

func verifyUnpackWorkspaceName(parent *os.Root, directory *os.File, name string, identity os.FileInfo) error {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return fmt.Errorf("invalid ZIP workspace name: %w", os.ErrInvalid)
	}
	if !dircustody.CanRemoveName(directory, identity) {
		return errors.New("ZIP workspace parent custody unavailable")
	}
	current, err := parent.Lstat(name)
	if err != nil {
		return fmt.Errorf("inspect ZIP workspace name: %w", err)
	}
	if !current.IsDir() || !os.SameFile(identity, current) {
		return errors.New("ZIP workspace name changed")
	}
	return nil
}

func (workspace *unpackWorkspace) prepare(totalSize int64, probe func(string) (int64, error)) error {
	if workspace.identity == nil {
		return nil
	}
	if workspace.separateCapacity {
		var capacity int64
		var err error
		if probe != nil {
			capacity, err = probe(workspace.root.Name())
		} else {
			capacity, err = diskspace.AvailableFile(workspace.directory)
		}
		if err != nil {
			return fmt.Errorf("check available disk space for ZIP workspace: %w", err)
		}
		if totalSize > capacity {
			return fmt.Errorf("insufficient disk space for ZIP workspace: need %d bytes, have %d bytes", totalSize, capacity)
		}
	}
	if err := workspace.verifyBinding(); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		// Persist the removal of inherited ACLs before writing plaintext.
		if err := SyncDirectory(workspace.directory); err != nil {
			return fmt.Errorf("sync private ZIP workspace: %w", err)
		}
	}
	return nil
}

func (workspace *unpackWorkspace) cleanup(entry *stagedUnpackEntry) (bool, error) {
	if entry.stageName != "" {
		if err := workspace.verifyPrivate(); err != nil {
			_, cleanupErr := entry.cleanup(nil)
			return false, errors.Join(err, cleanupErr)
		}
	}
	return entry.cleanup(workspace.root)
}

func (workspace *unpackWorkspace) openPublishDirectory() error {
	if workspace.directory != nil {
		return nil
	}
	directory, err := workspace.root.Open(".")
	if err != nil {
		return fmt.Errorf("open staging directory: %w", err)
	}
	workspace.directory = directory
	return nil
}

func (workspace *unpackWorkspace) finish(entries []stagedUnpackEntry) (bool, error) {
	var cleanupErrors zipCleanupErrors
	cleanupProven := true
	for i := range entries {
		proven, err := workspace.cleanup(&entries[i])
		cleanupProven = cleanupProven && proven
		cleanupErrors.add(err)
	}
	retired, closeErr := workspace.close()
	cleanupProven = cleanupProven && retired
	entryErr := cleanupErrors.err()
	if !cleanupProven || entryErr != nil {
		return cleanupProven, errors.Join(entryErr, closeErr, ErrUnpackCleanupIncomplete)
	}
	return true, closeErr
}

func (workspace *unpackWorkspace) close() (bool, error) {
	if workspace.identity == nil {
		if workspace.directory != nil {
			if err := workspace.directory.Close(); err != nil {
				return true, errors.Join(err, ErrUnpackCleanupIncomplete)
			}
		}
		return true, nil
	}
	retired, retireErr := workspace.retire()
	if retired && retireErr != nil {
		workspace.warning = errors.Join(workspace.warning, retireErr)
		retireErr = nil
	}
	closeErr := errors.Join(workspace.directory.Close(), workspace.root.Close(), workspace.parentDirectory.Close())
	if workspace.ownsParent {
		closeErr = errors.Join(closeErr, workspace.parent.Close())
	}
	if closeErr != nil {
		closeErr = errors.Join(closeErr, ErrUnpackCleanupIncomplete)
	}
	return retired, errors.Join(retireErr, closeErr)
}

func (workspace *unpackWorkspace) retire() (bool, error) {
	if err := workspace.verifyPrivate(); err != nil {
		return false, err
	}
	return retireEmptyUnpackWorkspace(workspace.parent, workspace.parentDirectory, workspace.name, workspace.identity)
}

func retireRejectedUnpackWorkspace(parent *os.Root, directory *os.File, identity os.FileInfo) error {
	retired, err := retireEmptyUnpackWorkspace(parent, directory, identity.Name(), identity)
	if !retired {
		return fmt.Errorf("%w: %q: %w", ErrUnpackEmptyWorkspaceRetained, identity.Name(), err)
	}
	return err
}

func retireEmptyUnpackWorkspace(parent *os.Root, directory *os.File, name string, identity os.FileInfo) (bool, error) {
	if err := verifyUnpackWorkspaceName(parent, directory, name, identity); err != nil {
		return false, err
	}
	if err := removeUnpackWorkspaceDirectory(directory, name); err != nil {
		return false, fmt.Errorf("remove empty ZIP workspace %q: %w", name, err)
	}
	if err := unpackSyncWorkspaceParent(directory); err != nil {
		return true, errors.Join(ErrUnpackCleanupDurabilityUncertain, fmt.Errorf("sync parent of removed ZIP workspace: %w", err))
	}
	return true, nil
}
