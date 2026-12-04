package pcv3publication

import "os"

func privateDirectoryParentTrusted(*os.File) bool { return true }
