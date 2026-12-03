//go:build linux || darwin

// Package dircustody checks owner-only access to operation directories on Unix.
package dircustody

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// PrivateInfo checks Unix ownership and mode. The Darwin ACL check also needs
// the open directory handle and is performed by PrivateCleanupAllowed.
func PrivateInfo(info os.FileInfo) bool {
	return Available() && directoryOwnedByCaller(info) && info.Mode().Perm() == 0o700
}

func directoryOwnedByCaller(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 && int64(stat.Uid) == int64(os.Geteuid())
}

// PrivateCleanupAllowed verifies that the held directory still has owner-only access.
func PrivateCleanupAllowed(parent *os.File, expected os.FileInfo) bool {
	if parent == nil || expected == nil {
		return false
	}
	info, err := parent.Stat()
	return err == nil && PrivateInfo(info) && os.SameFile(expected, info) && ACLAllowsTrustedCleanup(parent)
}

// TrustedCleanupParent checks whether the parent protects names owned by the caller.
func TrustedCleanupParent(parent *os.File) bool {
	return cleanupParentInfo(parent) != nil
}

// CanRemoveName checks the parent policy for the supplied leaf. The caller must
// still verify that the name identifies that leaf through the same parent.
func CanRemoveName(parent *os.File, expected os.FileInfo) bool {
	if expected == nil {
		return false
	}
	info := cleanupParentInfo(parent)
	if info == nil {
		return false
	}
	if info.Mode().Perm()&0o022 == 0 {
		return true
	}
	// A writable sticky parent only protects leaves owned by the caller.
	stat, ok := expected.Sys().(*syscall.Stat_t)
	return ok && stat != nil && int64(stat.Uid) == int64(os.Geteuid())
}

func cleanupParentInfo(parent *os.File) os.FileInfo {
	if parent == nil || !Available() {
		return nil
	}
	info, err := parent.Stat()
	if err != nil || info == nil || !info.IsDir() || (info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0) {
		return nil
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || (int64(stat.Uid) != int64(os.Geteuid()) && stat.Uid != 0) || !ACLAllowsTrustedCleanup(parent) {
		return nil
	}
	return info
}

// CreatePrivateDirectory makes and verifies an empty child on the parent's
// filesystem. The caller owns both returned handles. An unproven directory can
// be left after a verification error, so callers must not delete it by name.
func CreatePrivateDirectory(root *os.Root, parent *os.File, name string) (*os.Root, *os.File, os.FileInfo, error) {
	if !Available() {
		return nil, nil, nil, errors.ErrUnsupported
	}
	if root == nil || parent == nil || name == "." || !filepath.IsLocal(name) || filepath.Base(name) != name {
		return nil, nil, nil, os.ErrInvalid
	}
	parentInfo, err := parent.Stat()
	if err != nil {
		return nil, nil, nil, err
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		return nil, nil, nil, err
	}
	if !parentInfo.IsDir() || !os.SameFile(parentInfo, rootInfo) {
		return nil, nil, nil, os.ErrInvalid
	}
	if err := root.Mkdir(name, 0o700); err != nil {
		return nil, nil, nil, err
	}
	named, err := root.Lstat(name)
	if err != nil || !directoryOwnedByCaller(named) {
		return nil, nil, nil, errors.Join(ErrPrivateDirectoryUnverified, errors.New("private directory ownership unavailable"), err)
	}
	if named.Mode().Perm() != 0o700 {
		return nil, nil, nil, &PrivateDirectoryModeError{Info: named}
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return nil, nil, nil, errors.Join(ErrPrivateDirectoryUnverified, err)
	}
	handle, err := child.Open(".")
	if err != nil {
		_ = child.Close()
		return nil, nil, nil, errors.Join(ErrPrivateDirectoryUnverified, err)
	}
	verified, err := verifyPrivateDirectory(parentInfo, handle, named)
	if err != nil {
		_ = handle.Close()
		_ = child.Close()
		return nil, nil, nil, errors.Join(ErrPrivateDirectoryUnverified, err)
	}
	return child, handle, verified, nil
}

func verifyPrivateDirectory(parentInfo os.FileInfo, handle *os.File, named os.FileInfo) (os.FileInfo, error) {
	info, err := handle.Stat()
	if err != nil || !PrivateInfo(info) || !os.SameFile(named, info) {
		return nil, errors.New("private directory binding unavailable")
	}
	parentStat, ok := parentInfo.Sys().(*syscall.Stat_t)
	childStat := info.Sys().(*syscall.Stat_t)
	if !ok || parentStat == nil || parentStat.Dev != childStat.Dev {
		return nil, errors.New("private directory filesystem mismatch")
	}
	if err := establishPrivateDirectoryACL(handle); err != nil {
		return nil, err
	}
	verified, err := handle.Stat()
	if err != nil || !PrivateInfo(verified) || !os.SameFile(info, verified) {
		return nil, errors.New("private directory changed while restricting access")
	}
	if _, err := handle.Seek(0, io.SeekStart); err != nil {
		return nil, errors.New("private directory contents unavailable")
	}
	entries, err := handle.ReadDir(-1)
	if err != nil || len(entries) != 0 {
		return nil, errors.New("private directory contains unexpected entries")
	}
	return verified, nil
}
