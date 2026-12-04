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
	switch unix.ByteSliceToString(stat.Fstypename[:]) {
	case "msdos", "exfat":
		return false, nil
	default:
		return true, nil
	}
}
