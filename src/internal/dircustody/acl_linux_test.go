package dircustody

import (
	"errors"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLinuxACLTrustRequiresKnownFilesystem(t *testing.T) {
	dir, err := os.Open("/proc/self")
	if err != nil {
		t.Skipf("no procfs fixture: %v", err)
	}
	defer dir.Close()
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &stat); err != nil || stat.Type != unix.PROC_SUPER_MAGIC {
		t.Skip("/proc/self is not on procfs")
	}
	if ACLAllowsTrustedCleanup(dir) {
		t.Error("an unknown permission model authorized cleanup")
	}
	if err := establishPrivateDirectoryACL(dir); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("private directory setup on an unknown filesystem = %v; want unsupported", err)
	}
	if err := EstablishPrivateFileACL(dir); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("private file setup on an unknown filesystem = %v; want unsupported", err)
	}
}
