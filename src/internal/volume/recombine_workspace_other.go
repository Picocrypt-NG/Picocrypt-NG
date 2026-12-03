//go:build !linux && !darwin

package volume

import (
	"Picocrypt-NG/internal/fileops"
	"os"
)

func prepareLegacyRecombineStage(string, string, []os.FileInfo, bool, bool) (*fileops.StagedFile, error) {
	return nil, nil
}
