package pcv3publication

import (
	"Picocrypt-NG/internal/dircustody"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
)

const (
	legacyRetirementReceiptName = stageNamePrefix + "retired-stage.journal"
	privateRetirementPrefix     = stageNamePrefix + "retired-private-"
	privateWorkspacePrefix      = stageNamePrefix + "private-"
	retirementReceiptMaxBytes   = 2 * cleanupJournalMaxBytes
	preparedRetirementDirPrefix = ".picocrypt-retirement-preparation-"
	preparedRetirementFileName  = "prepared-receipt"
)

// A separately written receipt records durable removal of the exact stage.
// Renaming the original journal cannot express this proof when custody changes.
type cleanupRetirementReceipt struct {
	Workspace   string                 `json:"workspace,omitempty"`
	Journal     cleanupJournal         `json:"journal"`
	JournalFile journalFileIdentity    `json:"journal_file"`
	Preparation *retirementPreparation `json:"preparation,omitempty"`
}

type retirementPreparation struct {
	Name      string                `json:"name"`
	Directory journalParentIdentity `json:"directory"`
}

func validRetirementPreparationName(name string) bool {
	suffix, ok := strings.CutPrefix(name, preparedRetirementDirPrefix)
	return ok && validCleanupStageName(stageNamePrefix+suffix)
}

func privateRetirementName(workspace string) string {
	suffix, ok := strings.CutPrefix(workspace, privateWorkspacePrefix)
	if !ok || !validCleanupStageName(stageNamePrefix+suffix) {
		return ""
	}
	return privateRetirementPrefix + suffix
}

func writeRetirementReceipt(file *os.File, data []byte) error {
	if err := writeFull(file, data); err != nil {
		return err
	}
	return file.Sync()
}

func persistRetirement(root *os.Root, parent *os.File, receiptName string, receipt cleanupRetirementReceipt, current func() bool, retireStage func() error, operations journalCleanupOperations) (retErr error) {
	if !current() || operations.writeReceipt == nil {
		return ErrCleanupIncomplete
	}
	if _, err := root.Lstat(receiptName); !errors.Is(err, os.ErrNotExist) {
		return ErrCleanupIncomplete
	}
	// Protect prepared receipt contents independently of the destination's
	// namespace permissions until verified stage retirement promotes them.
	name := preparedRetirementDirPrefix + rand.Text()
	preparedRoot, preparedParent, directoryInfo, err := createPrivateDirectory(root, parent, name)
	if err != nil {
		return ErrCleanupIncomplete
	}
	preparationCurrent := func() bool {
		named, err := root.Lstat(name)
		return err == nil && os.SameFile(directoryInfo, named) && dircustody.CanRemoveName(parent, named) &&
			privateCleanupAllowed(preparedParent, directoryInfo)
	}
	var info os.FileInfo
	defer func() {
		if preparationCurrent() {
			installed := probeIdentity(root, receiptName, info)
			if installed == identityMissing || installed == identityOther {
				removeExactJournalEntry(preparedRoot, preparedRetirementFileName, info, operations.remove)
			}
			if !preparationCurrent() || operations.remove(root, name) != nil || operations.syncDirectory(parent) != nil {
				retErr = ErrCleanupIncomplete
			}
		} else {
			retErr = ErrCleanupIncomplete
		}
		if errors.Join(preparedParent.Close(), preparedRoot.Close()) != nil {
			retErr = ErrCleanupIncomplete
		}
	}()

	directoryIdentity, err := makeJournalParentIdentity(directoryInfo)
	if err != nil {
		return ErrCleanupIncomplete
	}
	receipt.Preparation = &retirementPreparation{Name: name, Directory: directoryIdentity}
	data, err := json.Marshal(receipt)
	if err != nil || len(data)+1 > retirementReceiptMaxBytes {
		return ErrCleanupIncomplete
	}

	file, err := createPrivateStage(preparedRoot, preparedParent, preparedRetirementFileName)
	if err != nil {
		return ErrCleanupIncomplete
	}
	info, err = file.Stat()
	if err == nil {
		err = establishPrivateStageAccess(file)
	}
	var identity journalFileIdentity
	if err == nil {
		identity, err = makeJournalFileIdentity(info)
	}
	if err == nil {
		err = operations.writeReceipt(file, append(data, '\n'))
	}
	if errors.Join(err, file.Close()) != nil || !preparationCurrent() ||
		operations.syncDirectory(preparedParent) != nil {
		return ErrCleanupIncomplete
	}
	preparedFileCurrent := func() bool {
		named, err := preparedRoot.Lstat(preparedRetirementFileName)
		return err == nil && os.SameFile(info, named) && identity.matches(named) && preparationCurrent() && current()
	}
	if !preparedFileCurrent() || retireStage() != nil {
		return ErrCleanupIncomplete
	}
	if !preparedFileCurrent() ||
		installPreparedRetirementNoReplace(preparedParent, parent, preparedRetirementFileName, receiptName) != nil ||
		probeIdentity(preparedRoot, preparedRetirementFileName, info) != identityMissing ||
		probeIdentity(root, receiptName, info) != identityExpected ||
		!preparationCurrent() || operations.syncDirectory(preparedParent) != nil ||
		!dircustody.CanRemoveName(parent, info) || operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	return nil
}

func resumeRetirement(root *os.Root, parent *os.File, rootInfo os.FileInfo, name string, operations journalCleanupOperations) error {
	receipt, receiptInfo, links, err := readRetirementReceipt(root, parent, name)
	if err != nil {
		return ErrCleanupIncomplete
	}
	receiptIdentity, err := makeRetirementReceiptIdentity(receiptInfo)
	record := receipt.Journal
	if err != nil || !validCleanupStageName(record.Stage) {
		return ErrCleanupIncomplete
	}
	legacy := name == legacyRetirementReceiptName
	if legacy {
		if record.Version != 1 || receipt.Workspace != "" || !record.Parent.matches(rootInfo) || !trustedLegacyJournalParent(parent) {
			return ErrCleanupIncomplete
		}
	} else if record.Version != cleanupJournalVersion || privateRetirementName(receipt.Workspace) != name ||
		record.Destination == nil || !record.Destination.matches(rootInfo) || !validTargetName(record.Target) {
		return ErrCleanupIncomplete
	}
	destinationIdentity := record.Parent
	if !legacy {
		destinationIdentity = *record.Destination
	}
	receiptCurrent := func(wantLinks uint64) bool {
		info, err := parent.Stat()
		if err != nil || !destinationIdentity.matches(info) || (legacy && !trustedLegacyJournalParent(parent)) {
			return false
		}
		named, err := root.Lstat(name)
		if err != nil || !os.SameFile(receiptInfo, named) || !dircustody.CanRemoveName(parent, named) {
			return false
		}
		identity, err := makeRetirementReceiptIdentity(named)
		return err == nil && identity == receiptIdentity.withLinks(wantLinks)
	}
	// Make the selected name durable before discarding a preparation alias.
	if !receiptCurrent(links) || operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	if receipt.Preparation != nil {
		if err := retireReceiptPreparation(root, parent, *receipt.Preparation, receiptIdentity, receiptCurrent, operations); err != nil {
			return err
		}
	}
	current := func() bool { return receiptCurrent(1) }
	if !current() {
		return ErrCleanupIncomplete
	}
	if legacy {
		if _, err := root.Lstat(record.Stage); !errors.Is(err, os.ErrNotExist) {
			return ErrCleanupIncomplete
		}
		if _, _, err := findRenamedJournaledStage(parent, root, record.File, receiptInfo); !errors.Is(err, errJournaledStageAbsent) {
			return ErrCleanupIncomplete
		}
		if err := removeRetiredJournal(root, parent, receipt, current, operations); err != nil {
			return err
		}
	} else if err := resumeWorkspaceRetirement(root, parent, receipt, current, operations); err != nil {
		return err
	}
	if !current() || !removeExactJournalEntry(root, name, receiptInfo, operations.remove) ||
		operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	return nil
}

func retireReceiptPreparation(root *os.Root, parent *os.File, preparation retirementPreparation, receiptIdentity journalFileIdentity, receiptCurrent func(uint64) bool, operations journalCleanupOperations) error {
	info, err := root.Lstat(preparation.Name)
	if errors.Is(err, os.ErrNotExist) && receiptIdentity.linkCount() == 1 {
		return nil
	}
	if err != nil || !preparation.Directory.matches(info) || !privateDirectoryInfo(info) || !dircustody.CanRemoveName(parent, info) {
		return ErrCleanupIncomplete
	}
	prepared, err := root.OpenRoot(preparation.Name)
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer prepared.Close()
	handle, err := prepared.Open(".")
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer handle.Close()
	current := func() bool {
		info, err := root.Lstat(preparation.Name)
		return err == nil && preparation.Directory.matches(info) && dircustody.CanRemoveName(parent, info) &&
			privateCleanupAllowed(handle, info)
	}
	if !current() || !receiptCurrent(receiptIdentity.linkCount()) {
		return ErrCleanupIncomplete
	}
	alias, aliasErr := prepared.Lstat(preparedRetirementFileName)
	if receiptIdentity.linkCount() == 2 {
		if aliasErr != nil {
			return ErrCleanupIncomplete
		}
		identity, err := makeRetirementReceiptIdentity(alias)
		if err != nil || identity != receiptIdentity || !current() || !receiptCurrent(2) ||
			!removeExactJournalEntry(prepared, preparedRetirementFileName, alias, operations.remove) {
			return ErrCleanupIncomplete
		}
	} else if !errors.Is(aliasErr, os.ErrNotExist) {
		return ErrCleanupIncomplete
	}
	// Repeat the prep barrier even when a prior attempt already unlinked the alias.
	if !current() || !receiptCurrent(1) || operations.syncDirectory(handle) != nil {
		return ErrCleanupIncomplete
	}
	entries, err := handle.ReadDir(1)
	if !errors.Is(err, io.EOF) || len(entries) != 0 || !current() || !receiptCurrent(1) ||
		operations.remove(root, preparation.Name) != nil {
		return ErrCleanupIncomplete
	}
	if _, err := root.Lstat(preparation.Name); !errors.Is(err, os.ErrNotExist) || operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	return nil
}

func resumeWorkspaceRetirement(root *os.Root, parent *os.File, receipt cleanupRetirementReceipt, receiptCurrent func() bool, operations journalCleanupOperations) error {
	record := receipt.Journal
	name := receipt.Workspace
	if output, err := root.Lstat(record.Target); (err == nil && record.File.matches(output)) ||
		(err != nil && !errors.Is(err, os.ErrNotExist)) {
		return ErrCleanupIncomplete
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		// The receipt proves the exact stage is gone. An absent workspace
		// needs no directory removal, only retirement of its receipt.
		if !receiptCurrent() || operations.syncDirectory(parent) != nil {
			return ErrCleanupIncomplete
		}
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return ErrCleanupIncomplete
		}
		return nil
	}
	if err != nil || !record.Parent.matches(info) {
		return ErrCleanupIncomplete
	}
	workspace, err := root.OpenRoot(name)
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer workspace.Close()
	handle, err := workspace.Open(".")
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer handle.Close()
	current := func() bool {
		named, err := root.Lstat(name)
		return err == nil && os.SameFile(info, named) && dircustody.CanRemoveName(parent, named) &&
			privateCleanupAllowed(handle, info) && receiptCurrent()
	}
	if !current() {
		return ErrCleanupIncomplete
	}
	entries, err := handle.ReadDir(2)
	if (err != nil && !errors.Is(err, io.EOF)) ||
		len(entries) > 1 || (len(entries) == 1 && entries[0].Name() != cleanupJournalName) {
		return ErrCleanupIncomplete
	}
	if err := removeRetiredJournal(workspace, handle, receipt, current, operations); err != nil {
		return err
	}
	if !current() || operations.remove(root, name) != nil ||
		probeIdentity(root, name, info) != identityMissing || operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	return nil
}

func removeRetiredJournal(root *os.Root, parent *os.File, receipt cleanupRetirementReceipt, current func() bool, operations journalCleanupOperations) error {
	journalData, journalInfo, err := readRetirementFile(root, parent, cleanupJournalName, cleanupJournalMaxBytes)
	if errors.Is(err, os.ErrNotExist) {
		// A prior attempt may have unlinked the journal before syncing.
		if !current() || operations.syncDirectory(parent) != nil {
			return ErrCleanupIncomplete
		}
		return nil
	}
	expected, marshalErr := json.Marshal(receipt.Journal)
	if err != nil || marshalErr != nil || !receipt.JournalFile.matches(journalInfo) ||
		!bytes.Equal(journalData, append(expected, '\n')) || !current() ||
		!removeExactJournalEntry(root, cleanupJournalName, journalInfo, operations.remove) ||
		operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	return nil
}

// readRetirementFile preserves ErrNotExist only for an absent name inspected
// through the held root. A disappearance while opening or reading is uncertain.
func readRetirementFile(root *os.Root, parent *os.File, name string, maxBytes int) ([]byte, os.FileInfo, error) {
	data, info, _, err := readPrivateRetirementFile(root, parent, name, maxBytes, makeJournalFileIdentity)
	return data, info, err
}

// Only the terminal receipt can transiently have two links during publication.
// This reader grants no cleanup authority until the alias has been verified.
func readRetirementReceipt(root *os.Root, parent *os.File, name string) (cleanupRetirementReceipt, os.FileInfo, uint64, error) {
	data, info, identity, err := readPrivateRetirementFile(root, parent, name, retirementReceiptMaxBytes, makeRetirementReceiptIdentity)
	if err != nil {
		return cleanupRetirementReceipt{}, nil, 0, err
	}
	var receipt cleanupRetirementReceipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		return cleanupRetirementReceipt{}, nil, 0, ErrCleanupIncomplete
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) ||
		(receipt.Preparation != nil && !validRetirementPreparationName(receipt.Preparation.Name)) ||
		(receipt.Preparation == nil && identity.linkCount() != 1) {
		return cleanupRetirementReceipt{}, nil, 0, ErrCleanupIncomplete
	}
	return receipt, info, identity.linkCount(), nil
}

func readPrivateRetirementFile(root *os.Root, parent *os.File, name string, maxBytes int, identify func(os.FileInfo) (journalFileIdentity, error)) ([]byte, os.FileInfo, journalFileIdentity, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, nil, journalFileIdentity{}, err
	}
	expected, err := identify(info)
	if err != nil || !expected.ownerPrivate() || !dircustody.CanRemoveName(parent, info) ||
		info.Size() < 0 || info.Size() > int64(maxBytes) {
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	file, err := openCleanupJournalFile(root, name)
	if err != nil {
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	identity, err := identify(opened)
	if err != nil || identity != expected || !dircustody.ACLAllowsTrustedCleanup(file) || !dircustody.CanRemoveName(parent, opened) {
		_ = file.Close()
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if closeErr := file.Close(); err != nil || closeErr != nil || len(data) > maxBytes {
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	named, err := root.Lstat(name)
	if err != nil || !os.SameFile(opened, named) {
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	namedIdentity, err := identify(named)
	if err != nil || namedIdentity != expected {
		return nil, nil, journalFileIdentity{}, ErrCleanupIncomplete
	}
	return data, named, identity, nil
}

func privateJournalIdentity(file *os.File, info os.FileInfo) (journalFileIdentity, bool) {
	identity, err := makeJournalFileIdentity(info)
	return identity, err == nil && identity.ownerPrivate() && dircustody.ACLAllowsTrustedCleanup(file)
}
