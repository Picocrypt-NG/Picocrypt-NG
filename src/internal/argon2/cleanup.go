package argon2

import (
	"errors"
	"fmt"
	"runtime"
)

// ErrWorkspace means the complete working memory could not be acquired or released.
var ErrWorkspace = errors.New("argon2: workspace unavailable")

// ErrWorkspaceRelease also requires a process restart before the next derivation.
var ErrWorkspaceRelease = fmt.Errorf("%w: release unconfirmed, restart required", ErrWorkspace)

// wipeBlocks clears the owned workspace in place after its workers and output
// extraction finish. Like secret.SecureZero, this is best-effort cleanup of this
// storage, not a guarantee about compiler, hash, assembly, or register copies.
//
//go:noinline
func wipeBlocks(workspace blockWorkspace) {
	workspace.clear()
	runtime.KeepAlive(workspace)
}
