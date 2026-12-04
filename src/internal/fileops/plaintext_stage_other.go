//go:build !linux && !darwin

package fileops

import (
	"errors"
	"os"
	"runtime"
)

func createPlaintextSiblingTempWithRoot(root *os.Root, info os.FileInfo, name, path string) (*StagedFile, error) {
	if runtime.GOOS == "windows" {
		return createSiblingTempWithRoot(root, info, name, path)
	}
	return nil, errors.Join(errors.ErrUnsupported, root.Close())
}

func renamePlaintextStage(*os.File, string, *os.File, string) error {
	return errors.ErrUnsupported
}
