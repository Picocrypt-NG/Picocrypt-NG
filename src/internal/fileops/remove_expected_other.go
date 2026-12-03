//go:build !windows && !linux && !darwin

package fileops

import (
	"errors"
	"os"
)

func removeExpectedAt(*os.Root, *os.File, string, os.FileInfo) error {
	return errors.ErrUnsupported
}
