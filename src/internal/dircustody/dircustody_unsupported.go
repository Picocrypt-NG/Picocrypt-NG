//go:build !linux && !darwin

package dircustody

import (
	"errors"
	"os"
)

func Available() bool                                  { return false }
func PrivateInfo(os.FileInfo) bool                     { return false }
func PrivateCleanupAllowed(*os.File, os.FileInfo) bool { return false }
func TrustedCleanupParent(*os.File) bool               { return false }
func CanRemoveName(*os.File, os.FileInfo) bool         { return false }
func ACLAllowsTrustedCleanup(*os.File) bool            { return false }
func EstablishPrivateFileACL(*os.File) error           { return errors.ErrUnsupported }

func CreatePrivateDirectory(*os.Root, *os.File, string) (*os.Root, *os.File, os.FileInfo, error) {
	return nil, nil, nil, errors.ErrUnsupported
}
