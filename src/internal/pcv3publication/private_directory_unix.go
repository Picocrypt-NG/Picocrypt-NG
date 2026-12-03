//go:build linux || darwin

package pcv3publication

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/fileops"
	"os"
	"runtime"
	"syscall"
)

func privateDirectoryBackendAvailable() bool { return dircustody.Available() }

func privateDirectoryInfo(info os.FileInfo) bool { return dircustody.PrivateInfo(info) }

func privateCleanupAllowed(parent *os.File, expected os.FileInfo) bool {
	return dircustody.PrivateCleanupAllowed(parent, expected)
}

func trustedCleanupParent(parent *os.File) bool { return dircustody.TrustedCleanupParent(parent) }

func createPrivateDirectory(root *os.Root, parent *os.File, name string) (*os.Root, *os.File, os.FileInfo, error) {
	child, handle, info, err := dircustody.CreatePrivateDirectory(root, parent, name)
	if err != nil || runtime.GOOS != "darwin" {
		return child, handle, info, err
	}
	// Persist the restricted Darwin ACL before creating any plaintext file.
	if err := fileops.SyncDirectory(handle); err != nil {
		_ = handle.Close()
		_ = child.Close()
		return nil, nil, nil, err
	}
	return child, handle, info, nil
}

func createPrivateStage(root *os.Root, _ *os.File, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
}

func establishPrivateStageAccess(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || int64(stat.Uid) != int64(os.Geteuid()) || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return os.ErrPermission
	}
	return dircustody.EstablishPrivateFileACL(file)
}

// Legacy journals are authoritative only in a parent whose names other users
// cannot create or replace. Sticky public directories do not authenticate the
// owner of a supplied legacy journal.
func trustedLegacyJournalParent(parent *os.File) bool {
	if !trustedCleanupParent(parent) {
		return false
	}
	info, err := parent.Stat()
	return err == nil && info.Mode().Perm()&0o022 == 0
}
