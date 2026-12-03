package dircustody

import (
	"errors"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

// Available reports whether this build has a Linux custody backend.
func Available() bool { return true }

func establishPrivateDirectoryACL(dir *os.File) error { return requireModeBitsBoundACL(dir) }

// EstablishPrivateFileACL requires a filesystem that enforces the checked mode
// as a bound on ACL access.
func EstablishPrivateFileACL(file *os.File) error { return requireModeBitsBoundACL(file) }

// ACLAllowsTrustedCleanup accepts mode verification only on filesystems where
// Linux enforces the POSIX mode and ACL mask on the held object.
func ACLAllowsTrustedCleanup(file *os.File) bool { return requireModeBitsBoundACL(file) == nil }

func requireModeBitsBoundACL(file *os.File) error {
	if file == nil {
		return os.ErrInvalid
	}
	conn, err := file.SyscallConn()
	if err != nil {
		return err
	}
	var stat unix.Statfs_t
	var statErr error
	if err := conn.Control(func(fd uintptr) { statErr = unix.Fstatfs(int(fd), &stat) }); err != nil {
		return err
	}
	if statErr != nil {
		return statErr
	}
	// Some architectures report 32-bit filesystem magic as a signed value.
	magic := int64(stat.Type) //nolint:unconvert // Statfs_t.Type is int32 on Linux/386.
	if magic < 0 && magic >= math.MinInt32 {
		magic += 1 << 32
	}
	// Network, userspace, and stacked filesystems may present mode bits without
	// proving that they bound access to the underlying names.
	switch magic {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC,
		unix.TMPFS_MAGIC, unix.RAMFS_MAGIC, unix.F2FS_SUPER_MAGIC:
		return nil
	default:
		return errors.ErrUnsupported
	}
}
