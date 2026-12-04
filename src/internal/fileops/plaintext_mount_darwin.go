package fileops

import (
	"os"

	"golang.org/x/sys/unix"
)

func samePlaintextMount(source, target *os.File) bool {
	var first, second unix.Statfs_t
	return unix.Fstatfs(int(source.Fd()), &first) == nil &&
		unix.Fstatfs(int(target.Fd()), &second) == nil &&
		first.Fsid == second.Fsid
}
