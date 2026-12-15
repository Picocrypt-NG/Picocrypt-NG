package fileops

import (
	"context"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

// ProviderArchiveMember is one row of the complete approved folder tree,
// including nonempty and empty directories. Name is the full ZIP entry name.
type ProviderArchiveMember struct {
	Name               string
	Row, Size          int64
	Modified           time.Time
	Directory, HasTime bool
}

// ProviderArchiveSource borrows the approved catalog for planning. Open
// transfers a regular file. Verify checks the entire live catalog, and Cancel
// can interrupt an in-flight Open or Verify concurrently.
type ProviderArchiveSource struct {
	Members []ProviderArchiveMember
	Open    func(int64) (*os.File, error)
	Verify  func() bool
	Cancel  func()
	// WholeSecondTimes identifies a provider that can truncate times to seconds.
	WholeSecondTimes bool
}

// PlanProviderArchive uses the same exact Store geometry and registry writer as
// a local folder. Virtual catalog names never acquire filesystem authority.
func PlanProviderArchive(ctx context.Context, budget *ZIPResourceBudget, source *ProviderArchiveSource) (*ArchivePlan, error) {
	if ctx == nil || budget == nil || source == nil || len(source.Members) == 0 ||
		source.Open == nil || source.Verify == nil || source.Cancel == nil {
		return nil, os.ErrInvalid
	}
	p := &ArchivePlan{
		budget: budget, leaves: make(map[string]archiveInput),
		providerOpen: source.Open, providerVerify: source.Verify, providerCancel: source.Cancel,
		providerSeconds: source.WholeSecondTimes,
	}
	p.self = p
	keep := false
	defer func() {
		if !keep {
			_ = p.Close()
		}
	}()
	cost, err := zipWriterWorkingBytes(ZipOptions{})
	if err != nil {
		return nil, err
	}
	if err = p.reserve(cost); err != nil {
		return nil, err
	}
	root := source.Members[0]
	if !root.Directory || path.Base(root.Name) != root.Name {
		return nil, ErrArchiveSelectionChanged
	}
	rootPrefix := root.Name + "/"
	for i, member := range source.Members {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if member.Row != int64(i)+1 || member.Size < 0 || member.Directory && member.Size != 0 ||
			i != 0 && !strings.HasPrefix(member.Name, rootPrefix) {
			return nil, ErrArchiveSelectionChanged
		}
		cost, err = zipDiscoveryBytes(1536, 6, len(member.Name))
		if err != nil {
			return nil, err
		}
		if err = p.reserve(cost); err != nil {
			return nil, err
		}
		p.entries = append(p.entries, archiveEntry{name: member.Name, size: member.Size, modified: member.Modified.UTC(), hasTime: member.HasTime, directory: member.Directory})
		if !member.Directory {
			p.leaves[member.Name] = archiveInput{row: member.Row}
		}
	}
	slices.SortFunc(p.entries, func(a, b archiveEntry) int { return strings.Compare(a.name, b.name) })
	p.summary, err = archiveTree(p.entries, false)
	if err != nil {
		return nil, err
	}
	p.header = archiveHeader(p.entries, p.summary, false)
	if err = p.geometry(); err != nil {
		return nil, err
	}
	keep = true
	return p, nil
}
