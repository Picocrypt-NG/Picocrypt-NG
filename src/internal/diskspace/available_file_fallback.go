//go:build !darwin && !linux

package diskspace

import (
	"errors"
	"os"
	"path/filepath"
)

// AvailableFile is a checked path observation on platforms without the held
// descriptor probe. Both observations must still refer to the held object.
func AvailableFile(file *os.File) (int64, error) {
	if file == nil {
		return 0, errors.New("disk space: missing file")
	}
	held, err := file.Stat()
	if err != nil {
		return 0, err
	}
	resolved, err := filepath.EvalSymlinks(file.Name())
	if err != nil {
		return 0, err
	}
	before, err := os.Stat(resolved)
	if err != nil {
		return 0, err
	}
	if !os.SameFile(held, before) {
		return 0, errors.New("disk space: stage identity changed")
	}
	directory := filepath.Dir(resolved)
	if held.IsDir() {
		directory = resolved
		// Windows requires a trailing backslash for UNC directory names.
		if !os.IsPathSeparator(directory[len(directory)-1]) {
			directory += string(os.PathSeparator)
		}
	}
	available, err := Available(directory)
	if err != nil {
		return 0, err
	}
	after, err := os.Stat(file.Name())
	if err != nil {
		return 0, err
	}
	if !os.SameFile(held, after) {
		return 0, errors.New("disk space: stage identity changed")
	}
	after, err = os.Stat(resolved)
	if err != nil {
		return 0, err
	}
	if !os.SameFile(held, after) {
		return 0, errors.New("disk space: resolved stage identity changed")
	}
	return available, nil
}
