package volume

import (
	"Picocrypt-NG/internal/fileops"
	"os"
	"path/filepath"
)

// Admit before selectionRoots, filepath normalization, or the entry-name map
// allocate. Source lists are borrowed; both them and their derived copies stay
// charged while the writer holds its independent workspace reservation.
func reserveZIPSelection(budget *fileops.ZIPResourceBudget, req *EncryptRequest, files []string) (uint64, error) {
	charge := uint64(1 << 20)
	limit := budget.LimitBytes()
	var cwd string
	for _, paths := range [][]string{files, req.OnlyFiles, req.OnlyFolders} {
		for _, path := range paths {
			// Covers map buckets, slice growth, normalized roots/names and transient
			// path copies conservatively without constructing any of those objects.
			pathBytes := uint64(len(path))
			if !filepath.IsAbs(path) {
				if cwd == "" {
					var err error
					cwd, err = os.Getwd()
					if err != nil {
						return 0, err
					}
				}
				pathBytes += uint64(len(cwd)) + 1
			}
			if pathBytes > (limit-min(charge, limit))/8 {
				return 0, fileops.ErrZIPMetadataLimit
			}
			cost := uint64(256) + 8*pathBytes
			if cost > limit-min(charge, limit) {
				return 0, fileops.ErrZIPMetadataLimit
			}
			charge += cost
		}
	}
	if e := budget.Reserve(charge); e != nil {
		return 0, e
	}
	return charge, nil
}
