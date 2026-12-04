package ui

import "golang.org/x/sys/unix"

func resourceOSVersion() string {
	version, _ := unix.Sysctl("kern.osproductversion")
	return numericOSRelease(version)
}
