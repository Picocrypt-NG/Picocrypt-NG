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
	Workspace   string              `json:"workspace,omitempty"`
	Journal     cleanupJournal      `json:"journal"`
	JournalFile journalFileIdentity `json:"journal_file"`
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
	data, err := json.Marshal(receipt)
	if err != nil || len(data)+1 > retirementReceiptMaxBytes {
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
			if !preparationCurrent() || root.Remove(name) != nil || operations.syncDirectory(parent) != nil {
				retErr = ErrCleanupIncomplete
			}
		} else {
			retErr = ErrCleanupIncomplete
		}
		if errors.Join(preparedParent.Close(), preparedRoot.Close()) != nil {
			retErr = ErrCleanupIncomplete
		}
	}()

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
	data, receiptInfo, err := readRetirementFile(root, parent, name, retirementReceiptMaxBytes)
	if err != nil {
		return ErrCleanupIncomplete
	}
	var receipt cleanupRetirementReceipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		return ErrCleanupIncomplete
	}
	canonical, err := json.Marshal(receipt)
	record := receipt.Journal
	if err != nil || !bytes.Equal(data, append(canonical, '\n')) || !validCleanupStageName(record.Stage) {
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
	current := func() bool {
		info, err := parent.Stat()
		return err == nil && destinationIdentity.matches(info) && dircustody.CanRemoveName(parent, receiptInfo) &&
			(!legacy || trustedLegacyJournalParent(parent)) && probeIdentity(root, name, receiptInfo) == identityExpected
	}
	// The receipt may have been installed just before a directory sync failed.
	if !current() || operations.syncDirectory(parent) != nil {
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
	info, err := root.Lstat(name)
	if err != nil {
		return nil, nil, err
	}
	expected, err := makeJournalFileIdentity(info)
	if err != nil || !expected.ownerPrivate() || !dircustody.CanRemoveName(parent, info) ||
		info.Size() < 0 || info.Size() > int64(maxBytes) {
		return nil, nil, ErrCleanupIncomplete
	}
	file, err := openCleanupJournalFile(root, name)
	if err != nil {
		return nil, nil, ErrCleanupIncomplete
	}
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, nil, ErrCleanupIncomplete
	}
	identity, ok := privateJournalIdentity(file, opened)
	if !ok || identity != expected || !dircustody.CanRemoveName(parent, opened) {
		_ = file.Close()
		return nil, nil, ErrCleanupIncomplete
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(maxBytes)+1))
	if closeErr := file.Close(); err != nil || closeErr != nil || len(data) > maxBytes ||
		probeIdentity(root, name, opened) != identityExpected {
		return nil, nil, ErrCleanupIncomplete
	}
	return data, info, nil
}

func privateJournalIdentity(file *os.File, info os.FileInfo) (journalFileIdentity, bool) {
	identity, err := makeJournalFileIdentity(info)
	return identity, err == nil && identity.ownerPrivate() && dircustody.ACLAllowsTrustedCleanup(file)
}
