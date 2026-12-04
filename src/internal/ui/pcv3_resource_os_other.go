//go:build !windows && !darwin

package ui

import "os"

func resourceOSVersion() string {
	version, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return numericOSRelease(string(version))
}
