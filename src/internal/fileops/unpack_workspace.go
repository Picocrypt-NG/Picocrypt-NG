package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/diskspace"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"runtime"
)

type unpackWorkspace struct {
	root            *os.Root
	directory       *os.File
	parent          *os.Root
	parentDirectory *os.File
	name            string
	identity        os.FileInfo
	fallback        bool
}

func openUnpackWorkspace(destination *os.Root) (*unpackWorkspace, error) {
	if runtime.GOOS == "windows" {
		return &unpackWorkspace{root: destination}, nil
	}
	if !dircustody.Available() {
		return nil, fmt.Errorf("private workspace for ZIP extraction: %w", errors.ErrUnsupported)
	}

	parent, err := openUnpackWorkspaceParent(destination)
	if err != nil {
		return nil, err
	}
	if parent != nil {
		return createUnpackWorkspace(destination, parent, false)
	}

	temp, err := os.OpenRoot(os.TempDir())
	if err != nil {
		return nil, fmt.Errorf("open temporary parent for ZIP extraction: %w", err)
	}
	parent, err = openUnpackWorkspaceParent(temp)
	if err != nil {
		return nil, errors.Join(err, temp.Close())
	}
	if parent == nil {
		return nil, errors.Join(errors.New("no verifiable private workspace for ZIP extraction"), temp.Close())
	}
	return createUnpackWorkspace(temp, parent, true)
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

func createUnpackWorkspace(parent *os.Root, parentDirectory *os.File, fallback bool) (*unpackWorkspace, error) {
	name := ".picocrypt-unpack-work-" + rand.Text()
	root, directory, identity, err := dircustody.CreatePrivateDirectory(parent, parentDirectory, name)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			err = errors.Join(err, ErrUnpackCleanupIncomplete)
		}
		err = errors.Join(fmt.Errorf("create private ZIP workspace: %w", err), parentDirectory.Close())
		if fallback {
			err = errors.Join(err, parent.Close())
		}
		return nil, err
	}
	return &unpackWorkspace{
		root:            root,
		directory:       directory,
		parent:          parent,
		parentDirectory: parentDirectory,
		name:            name,
		identity:        identity,
		fallback:        fallback,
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
	if !dircustody.CanRemoveName(workspace.parentDirectory, workspace.identity) {
		return errors.New("ZIP workspace parent custody unavailable")
	}
	current, err := workspace.parent.Lstat(workspace.name)
	if err != nil {
		return fmt.Errorf("inspect ZIP workspace name: %w", err)
	}
	if !os.SameFile(workspace.identity, current) {
		return errors.New("ZIP workspace name changed")
	}
	return nil
}

func (workspace *unpackWorkspace) prepare(totalSize int64, probe func(string) (int64, error)) error {
	if workspace.identity == nil {
		return nil
	}
	if workspace.fallback {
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
	if err := workspace.close(); err != nil {
		cleanupErrors.add(err)
		cleanupProven = cleanupProven && workspace.identity == nil
	}
	return cleanupProven, cleanupErrors.err()
}

func (workspace *unpackWorkspace) close() error {
	if workspace.identity == nil {
		if workspace.directory == nil {
			return nil
		}
		return workspace.directory.Close()
	}
	err := workspace.retire()
	err = errors.Join(err, workspace.directory.Close(), workspace.root.Close(), workspace.parentDirectory.Close())
	if workspace.fallback {
		err = errors.Join(err, workspace.parent.Close())
	}
	return err
}

func (workspace *unpackWorkspace) retire() error {
	if err := workspace.verifyBinding(); err != nil {
		return err
	}
	if err := removeUnpackWorkspaceDirectory(workspace.parentDirectory, workspace.name); err != nil {
		return fmt.Errorf("remove empty ZIP workspace: %w", err)
	}
	return SyncDirectory(workspace.parentDirectory)
}
