//go:build !windows || !386

package argon2

func allocateBlocks(count uint32) ([]block, error) {
	return make([]block, count), nil
}

func (blockWorkspace) release() error { return nil }

// WorkspaceReleaseFailed reports whether the allocator has disabled further use.
func WorkspaceReleaseFailed() bool { return false }
