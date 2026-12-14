package fileops

import (
	"os"
	"syscall"
)

func unchangedProviderArchiveFile(before, after os.FileInfo) bool {
	a, aOK := before.Sys().(*syscall.Stat_t)
	b, bOK := after.Sys().(*syscall.Stat_t)
	return aOK && bOK && a != nil && b != nil && a.Ctim == b.Ctim &&
		after.Mode().IsRegular() && os.SameFile(before, after) && before.Size() == after.Size() &&
		before.ModTime().Equal(after.ModTime())
}
