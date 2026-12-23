//go:build !windows || !386

package argon2

func allocateBlocks(count uint32) ([]block, error) {
	return make([]block, count), nil
}

func (blockWorkspace) release() error { return nil }
