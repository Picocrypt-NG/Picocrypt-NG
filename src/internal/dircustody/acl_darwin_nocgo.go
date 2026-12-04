//go:build darwin && !cgo

package dircustody

import (
	"errors"
	"os"
)

// Darwin's descriptor ACL APIs require the native CGO backend.
func Available() bool { return false }

func establishPrivateDirectoryACL(*os.File) error { return errors.ErrUnsupported }
func EstablishPrivateFileACL(*os.File) error      { return errors.ErrUnsupported }
func ACLAllowsTrustedCleanup(*os.File) bool       { return false }
