//go:build windows

package fileops

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

func removeExpectedAt(root *os.Root, parent *os.File, name string, expected os.FileInfo) (retErr error) {
	kind := uint32(windows.FILE_NON_DIRECTORY_FILE)
	if expected.IsDir() {
		kind = windows.FILE_DIRECTORY_FILE
	}
	file, err := openWindowsLeaf(parent, name, 0, windows.FILE_OPEN, kind)
	if err != nil {
		return err
	}
	defer func() {
		retErr = errors.Join(retErr, file.Close())
		if retErr == nil {
			if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
				retErr = errors.Join(err, fmt.Errorf("cannot confirm absence of cleanup entry %q", name))
			}
		}
	}()
	current, err := file.Stat()
	if err != nil {
		return err
	}
	if current.Mode().Type() != expected.Mode().Type() || !os.SameFile(expected, current) {
		return errCleanupEntryChanged
	}
	return RemoveFileByHandleWindows(file)
}
