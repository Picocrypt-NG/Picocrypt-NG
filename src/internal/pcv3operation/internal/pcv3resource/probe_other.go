//go:build !windows

package pcv3resource

// ProbeReleaseFailed is specific to the Windows Job commit check.
func ProbeReleaseFailed() bool { return false }
