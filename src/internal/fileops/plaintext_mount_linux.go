package fileops

import (
	"os"

	"golang.org/x/sys/unix"
)

var plaintextMountStat = unix.Statx

func samePlaintextMount(source, target *os.File) bool {
	var first, second unix.Statx_t
	return plaintextMountStat(int(source.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &first) == nil &&
		plaintextMountStat(int(target.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_MNT_ID, &second) == nil &&
		first.Mask&unix.STATX_MNT_ID != 0 && second.Mask&unix.STATX_MNT_ID != 0 &&
		first.Mnt_id == second.Mnt_id
}
