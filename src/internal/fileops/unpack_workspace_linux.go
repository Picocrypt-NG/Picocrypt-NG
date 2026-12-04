package fileops

import (
	"os"

	"golang.org/x/sys/unix"
)

func unpackWorkspacePermissionsSupported(parent *os.File) (bool, error) {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(parent.Fd()), &stat); err != nil {
		return false, err
	}
	return stat.Type != unix.MSDOS_SUPER_MAGIC && stat.Type != unix.EXFAT_SUPER_MAGIC, nil
}
