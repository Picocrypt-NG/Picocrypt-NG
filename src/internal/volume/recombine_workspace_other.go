//go:build !linux && !darwin

package volume

import (
	"Picocrypt-NG/internal/fileops"
	"os"
)

func prepareLegacyRecombineStage(string, string, []os.FileInfo, bool, bool) (*fileops.StagedFile, error) {
	return nil, nil
}

func prepareLegacyDeniabilityStage(volumePath string, _ int64, recombined *fileops.StagedFile) (*fileops.StagedFile, error) {
	if recombined != nil {
		return recombined.NewForSameTarget()
	}
	return fileops.CreateSiblingTemp(volumePath)
}
