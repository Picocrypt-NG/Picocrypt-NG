//go:build linux || darwin

package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func removeExpectedAt(root *os.Root, parent *os.File, name string, expected os.FileInfo) error {
	if !dircustody.CanRemoveName(parent, expected) {
		return fmt.Errorf("cleanup directory is not under trusted control: %w", os.ErrPermission)
	}
	current, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if current.Mode().Type() != expected.Mode().Type() || !os.SameFile(expected, current) {
		return errCleanupEntryChanged
	}
	flags := 0
	if expected.IsDir() {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(int(parent.Fd()), name, flags)
}
