package pcv3publication

import (
	"os"

	"Picocrypt-NG/internal/dircustody"
)

func privateDirectoryParentTrusted(parent *os.File) bool { return trustedCleanupParent(parent) }

func directoryACLAllowsTrustedCleanup(file *os.File) bool {
	return dircustody.ACLAllowsTrustedCleanup(file)
}
