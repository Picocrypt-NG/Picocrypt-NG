package dircustody

import (
	"errors"
	"fmt"
	"os"
)

// ErrPrivateDirectoryUnverified means mkdir succeeded but the new entry did
// not pass custody checks.
var ErrPrivateDirectoryUnverified = errors.New("created private directory could not be verified")

// PrivateDirectoryModeError records the identity of an owned directory whose
// mode does not provide private access. The caller must revalidate the name
// and its parent before attempting to remove this empty directory.
type PrivateDirectoryModeError struct {
	Info os.FileInfo
}

func (err *PrivateDirectoryModeError) Error() string {
	return fmt.Sprintf("private directory reported mode %04o; need 0700", err.Info.Mode().Perm())
}

func (*PrivateDirectoryModeError) Unwrap() error { return ErrPrivateDirectoryUnverified }
