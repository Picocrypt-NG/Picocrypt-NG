//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package fileops

import (
	"errors"
	"os"
	"time"
)

func setUnpackModTime(*os.File, time.Time) error { return errors.ErrUnsupported }

func publishUnpackFile(*os.File, *os.File, string, string, os.FileInfo) (bool, bool, error) {
	return false, false, errors.ErrUnsupported
}
