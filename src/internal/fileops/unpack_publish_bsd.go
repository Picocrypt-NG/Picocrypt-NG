//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package fileops

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func setUnpackModTime(file *os.File, modified time.Time) error {
	mtime := unix.NsecToTimeval(modified.UnixNano())
	// NsecToTimeval rounds up to microseconds and narrows seconds on
	// platforms such as freebsd/386. Do not apply a wrapped date.
	quantized := modified.Add(time.Microsecond - time.Nanosecond).Truncate(time.Microsecond)
	if int64(mtime.Sec) != quantized.Unix() {
		return errors.ErrUnsupported
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return err
	}
	times := []unix.Timeval{unix.NsecToTimeval(stat.Atim.Nano()), mtime}
	return unix.Futimes(int(file.Fd()), times)
}

func unpackLinkUnsupportedFilesystem(int) bool { return false }
