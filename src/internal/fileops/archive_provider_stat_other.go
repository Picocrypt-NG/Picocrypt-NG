//go:build !linux

package fileops

import "os"

func unchangedProviderArchiveFile(_, _ os.FileInfo) bool {
	return false // This input is only supported by the Android bridge.
}
