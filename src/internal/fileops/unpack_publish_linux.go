package fileops

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func setUnpackModTime(file *os.File, modified time.Time) error {
	stamp, err := unix.TimeToTimespec(modified)
	if err != nil {
		return errors.ErrUnsupported // Outside this platform's time range.
	}
	times := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, stamp}
	err = unix.UtimesNanoAt(int(file.Fd()), "", times, unix.AT_EMPTY_PATH)
	if errors.Is(err, unix.EINVAL) {
		return errors.ErrUnsupported // Older kernels lack AT_EMPTY_PATH for utimensat.
	}
	return err
}

var unpackLinkStatfs = unix.Fstatfs

func unpackLinkUnsupportedFilesystem(parentFD int) bool {
	var stat unix.Statfs_t
	if err := unpackLinkStatfs(parentFD, &stat); err != nil {
		return false
	}
	// Linux VFS returns EPERM when the target filesystem has no link operation.
	return stat.Type == unix.MSDOS_SUPER_MAGIC || stat.Type == unix.EXFAT_SUPER_MAGIC
}
