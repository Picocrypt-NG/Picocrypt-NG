//go:build !windows

package fileops

import (
	"errors"
	"fmt"
	"os"
)

func createUnpackCopyTarget(root *os.Root, _ *os.File, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func removeUnpackCopyTarget(*os.File) error { return errors.ErrUnsupported }

func (entry *stagedUnpackEntry) removeStage(root *os.Root) error {
	current, err := root.Lstat(entry.stageName)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("staged extraction output missing during cleanup: %s", entry.outPath)
	}
	if err != nil {
		return fmt.Errorf("inspect staged extraction output %s during cleanup: %w", entry.outPath, err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(entry.info, current) {
		return fmt.Errorf("staged extraction output changed during cleanup: %s", entry.outPath)
	}
	if err := root.Remove(entry.stageName); err != nil {
		return fmt.Errorf("remove staged extraction output %s: %w", entry.outPath, err)
	}
	return nil
}
