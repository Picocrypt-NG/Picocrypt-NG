//go:build !linux && !android

package pcv3publication

import (
	"errors"
	"os"
)

type journalParentIdentity struct{}

type journalFileIdentity struct{}

func makeJournalParentIdentity(os.FileInfo) (journalParentIdentity, error) {
	return journalParentIdentity{}, errors.ErrUnsupported
}

func makeJournalFileIdentity(os.FileInfo) (journalFileIdentity, error) {
	return journalFileIdentity{}, errors.ErrUnsupported
}

func makeRetirementReceiptIdentity(os.FileInfo) (journalFileIdentity, error) {
	return journalFileIdentity{}, errors.ErrUnsupported
}

func (journalFileIdentity) linkCount() uint64 { return 0 }

func (identity journalFileIdentity) withLinks(uint64) journalFileIdentity { return identity }

func (journalParentIdentity) matches(os.FileInfo) bool { return false }

func (journalFileIdentity) matches(os.FileInfo) bool { return false }

func (journalFileIdentity) ownerPrivate() bool { return false }

func journalEntryHasForeignOwner(os.FileInfo) bool { return false }

func openCleanupJournalFile(*os.Root, string) (*os.File, error) {
	return nil, errors.ErrUnsupported
}

func installPreparedRetirementNoReplace(*os.File, *os.File, string, string) error {
	return errors.ErrUnsupported
}

func installCleanupJournalNoReplace(*os.File, string, string) error {
	return errors.ErrUnsupported
}
