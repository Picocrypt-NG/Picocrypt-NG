//go:build linux || darwin

package fileops

import (
	"os"

	"golang.org/x/sys/unix"
)

func removeUnpackWorkspaceDirectory(parent *os.File, name string) error {
	return unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR)
}
