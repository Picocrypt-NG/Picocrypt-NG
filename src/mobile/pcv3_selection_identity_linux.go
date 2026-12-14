//go:build android || linux

package mobile

import (
	"os"
	"strconv"
	"syscall"
)

func stagedNodeIdentity(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return ""
	}
	return strconv.FormatInt(int64(stat.Dev), 10) + ":" + strconv.FormatInt(int64(stat.Ino), 10) //nolint:gosec // Android Os.lstat exposes these same identity bits as signed Java longs.
}
