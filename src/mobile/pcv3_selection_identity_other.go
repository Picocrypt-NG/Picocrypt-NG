//go:build !android && !linux

package mobile

import "os"

func stagedNodeIdentity(os.FileInfo) string { return "" }
