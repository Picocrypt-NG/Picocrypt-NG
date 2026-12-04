package ui

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func resourceOSVersion() string {
	version := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)
}
