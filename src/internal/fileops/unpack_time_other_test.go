//go:build !linux && !android

package fileops

import "testing"

func nativeFileopsDescriptorTimesSupported(*testing.T, string) bool { return true }
