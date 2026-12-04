//go:build !linux && !darwin

package fileops

import (
	"errors"
	"os"
)

func unpackWorkspacePermissionsSupported(*os.File) (bool, error) {
	return false, errors.ErrUnsupported
}

func removeUnpackWorkspaceDirectory(*os.File, string) error { return errors.ErrUnsupported }
