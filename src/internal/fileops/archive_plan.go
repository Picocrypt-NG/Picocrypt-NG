package fileops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
)

// ErrArchiveSelectionChanged deliberately contains no paths. It invalidates the
// operation, including any earlier permission to remove the selected sources.
var ErrArchiveSelectionChanged = errors.New("archive contents changed after selection")

// ReconcileArchiveInputs checks a transfer against the *selection*, not against
// the list the packer happened to receive. A path can occur in two overlapping
// selections, but each lexical path must have exactly one input identity. Two
// different names for the same inode are distinct members.
func ReconcileArchiveInputs(ctx context.Context, budget *ZIPResourceBudget, inputs []ZIPInputIdentity, direct, folders []string, followSymlinks bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(inputs) == 0 {
		return ErrArchiveSelectionChanged
	}
	if len(direct) == 0 && len(folders) == 0 {
		// Callers supplying an explicit list only have no tree to enumerate.
		return nil
	}
	var charged uint64
	defer func() { budget.Release(charged) }()
	index := make(map[string]int)
	for i, id := range inputs {
		if id.info == nil {
			return ErrArchiveSelectionChanged
		}
		key, err := filepath.Abs(id.selectedPath)
		if err != nil {
			return err
		}
		cost, err := zipDiscoveryBytes(192, 2, len(key))
		if err != nil {
			return err
		}
		if err = budget.Reserve(cost); err != nil {
			return err
		}
		charged += cost
		if _, exists := index[key]; exists {
			return ErrArchiveSelectionChanged
		}
		index[key] = i
	}
	// A matched index is complemented, so overlapping roots may visit it
	// again without granting a second archive entry.
	match := func(name string, info os.FileInfo) error {
		key, err := filepath.Abs(name)
		if err != nil {
			return err
		}
		n, ok := index[key]
		if !ok {
			return ErrArchiveSelectionChanged
		}
		if n < 0 {
			n = ^n
		}
		id := inputs[n]
		if info == nil && !id.followedLink {
			info, err = os.Lstat(zipNativeLookupPath(name))
			if err != nil {
				return ErrArchiveSelectionChanged
			}
		}
		if info != nil {
			if info.Mode()&os.ModeSymlink != 0 {
				// Only an explicitly followed regular-file link may occur in
				// the list. Its resolved input is pinned at initial discovery.
				if !id.followedLink {
					return ErrArchiveSelectionChanged
				}
			} else if id.CheckInfo(info) != nil || !id.info.ModTime().Equal(info.ModTime()) || !info.IsDir() && id.info.Size() != info.Size() {
				return ErrArchiveSelectionChanged
			}
		} else if !id.info.Mode().IsRegular() {
			return ErrArchiveSelectionChanged
		}
		index[key] = ^n
		return nil
	}
	for _, name := range direct {
		if err := match(name, nil); err != nil {
			return err
		}
	}
	for _, folder := range folders {
		root, err := InspectZIPInput(folder)
		if err != nil {
			return err
		}
		if !root.Info.IsDir() {
			return ErrArchiveSelectionChanged
		}
		err = root.Walk(ctx, budget, func(c ZIPInputCandidate, err error) error {
			if err != nil {
				return err
			}
			mode := c.Info.Mode()
			if mode.IsRegular() || c.IsEmptyDirectory() {
				return match(c.Path, c.Info)
			}
			if !followSymlinks || mode&os.ModeSymlink == 0 {
				return nil
			}
			key, err := filepath.Abs(c.Path)
			if err != nil {
				return err
			}
			if _, selected := index[key]; selected {
				return match(c.Path, c.Info)
			}
			// Use discovery's regular-file resolution for links absent from the
			// selection. A dangling or directory link still does not qualify.
			var probe ZIPInputMetadataReservation
			defer probe.Release()
			if _, err := probe.Capture(budget, c, true); err != nil {
				if errors.Is(err, ErrZIPMetadataLimit) {
					return err
				}
				return nil //nolint:nilerr // Match discovery's exclusion of unresolvable links.
			}
			return ErrArchiveSelectionChanged
		})
		if err != nil {
			return err
		}
	}
	for _, n := range index {
		if n >= 0 {
			return ErrArchiveSelectionChanged
		}
	}
	return ctx.Err()
}
