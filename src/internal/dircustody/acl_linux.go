package dircustody

import "os"

// Available reports whether this build can check owner-only directory access.
func Available() bool { return true }

func establishPrivateDirectoryACL(*os.File) error { return nil }

// EstablishPrivateFileACL applies extra platform restrictions after exclusive
// creation and Unix ownership/mode verification. Linux mode bits bound ACL access.
func EstablishPrivateFileACL(*os.File) error { return nil }

// ACLAllowsTrustedCleanup accepts Linux mode verification because the mode
// already contains the ACL mask that bounds the permissions of other users.
func ACLAllowsTrustedCleanup(*os.File) bool { return true }
