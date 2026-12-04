package fileops

import (
	"errors"
	"os"
	"path/filepath"
)

var errCleanupEntryChanged = errors.New("filesystem entry changed before cleanup")

// RemoveExpectedAt removes an owned regular file or empty directory from a held parent.
func RemoveExpectedAt(root *os.Root, name string, expected os.FileInfo) (retErr error) {
	if root == nil || !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." ||
		expected == nil || !expected.IsDir() && !expected.Mode().IsRegular() {
		return os.ErrInvalid
	}
	parent, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() {
		retErr = errors.Join(retErr, parent.Close())
	}()
	return removeExpectedAt(root, parent, name, expected)
}
