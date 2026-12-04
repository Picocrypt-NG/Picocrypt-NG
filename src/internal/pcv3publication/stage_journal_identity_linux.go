//go:build linux || android

package pcv3publication

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type journalParentIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

type journalFileIdentity struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Links  uint64 `json:"links"`
}

func makeJournalParentIdentity(info os.FileInfo) (journalParentIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || !info.IsDir() {
		return journalParentIdentity{}, errors.ErrUnsupported
	}
	return journalParentIdentity{
		Device: stat.Dev,
		Inode:  stat.Ino,
		Mode:   uint32(info.Mode()),
		UID:    stat.Uid,
		GID:    stat.Gid,
	}, nil
}

func makeJournalFileIdentity(info os.FileInfo) (journalFileIdentity, error) {
	return makeRegularJournalIdentity(info, false)
}

func makeRetirementReceiptIdentity(info os.FileInfo) (journalFileIdentity, error) {
	return makeRegularJournalIdentity(info, true)
}

func makeRegularJournalIdentity(info os.FileInfo, allowPreparationAlias bool) (journalFileIdentity, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil || !info.Mode().IsRegular() ||
		(stat.Nlink != 1 && (!allowPreparationAlias || stat.Nlink != 2)) {
		return journalFileIdentity{}, errors.ErrUnsupported
	}
	return journalFileIdentity{
		Device: stat.Dev,
		Inode:  stat.Ino,
		Mode:   uint32(info.Mode()),
		UID:    stat.Uid,
		GID:    stat.Gid,
		Links:  journalLinkCount(stat.Nlink),
	}, nil
}

func journalLinkCount[T ~uint32 | ~uint64](links T) uint64 {
	return uint64(links)
}

func (identity journalParentIdentity) matches(info os.FileInfo) bool {
	current, err := makeJournalParentIdentity(info)
	return err == nil && identity == current
}

func (identity journalFileIdentity) linkCount() uint64 { return identity.Links }

func (identity journalFileIdentity) withLinks(links uint64) journalFileIdentity {
	identity.Links = links
	return identity
}

func (identity journalFileIdentity) ownerPrivate() bool {
	return int64(identity.UID) == int64(os.Geteuid()) && os.FileMode(identity.Mode).Perm() == 0o600
}

func (identity journalFileIdentity) matches(info os.FileInfo) bool {
	current, err := makeJournalFileIdentity(info)
	return err == nil && identity == current
}

func journalEntryHasForeignOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat != nil && int64(stat.Uid) != int64(os.Geteuid())
}

func openCleanupJournalFile(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
}

func installPreparedRetirementNoReplace(source, parent *os.File, oldName, newName string) error {
	return renameBetweenNoReplace(int(source.Fd()), oldName, int(parent.Fd()), newName)
}

func installCleanupJournalNoReplace(parent *os.File, oldName, newName string) error {
	if parent == nil {
		return errors.ErrUnsupported
	}
	return renameNoReplace(int(parent.Fd()), oldName, newName)
}
