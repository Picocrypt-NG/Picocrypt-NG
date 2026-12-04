package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"errors"
	"fmt"
	"os"
)

type plaintextStageWorkspace struct {
	root      *os.Root
	directory *os.File
	identity  os.FileInfo
	parent    *os.Root
	name      string
}

func (w *plaintextStageWorkspace) verify() error {
	if w != nil && !dircustody.PrivateCleanupAllowed(w.directory, w.identity) {
		return fmt.Errorf("private plaintext staging directory %q is no longer under operation control: %w", w.root.Name(), os.ErrPermission)
	}
	return nil
}

func (w *plaintextStageWorkspace) close() error {
	if w == nil {
		return nil
	}
	err := RemoveExpectedAt(w.parent, w.name, w.identity)
	if err != nil {
		err = fmt.Errorf("retire private plaintext staging directory %q: %w", w.root.Name(), err)
	}
	return errors.Join(err, w.directory.Close(), w.root.Close(), w.parent.Close())
}
