//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package fileops

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func setUnpackModTime(file *os.File, modified time.Time) error {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	times := []unix.Timeval{unix.NsecToTimeval(stat.Atim.Nano()), unix.NsecToTimeval(modified.UnixNano())}
	return unix.Futimes(int(file.Fd()), times)
}

func unpackLinkUnsupportedFilesystem(int) bool { return false }
