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
	readyRetirementFileName     = "ready-receipt"
)

// A sealed receipt binds one cleanup transition to its original journal.
type cleanupRetirementReceipt struct {
	Workspace          string                 `json:"workspace,omitempty"`
	Journal            cleanupJournal         `json:"journal"`
	JournalFile        journalFileIdentity    `json:"journal_file"`
	Preparation        *retirementPreparation `json:"preparation,omitempty"`
	RetirePrivateStage bool                   `json:"retire_private_stage,omitempty"`
}

type retirementPreparation struct {
	Name      string                `json:"name"`
	Directory journalParentIdentity `json:"directory"`
	Alias     string                `json:"alias,omitempty"`
}

func (preparation retirementPreparation) aliasName() string {
	if preparation.Alias == "" {
		return preparedRetirementFileName
	}
	return preparation.Alias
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

func persistRetirement(root *os.Root, parent *os.File, receiptName, priorPreparation string, receipt cleanupRetirementReceipt, current func() bool, retireStage func() error, operations journalCleanupOperations) (retErr error) {
	if !current() || operations.writeReceipt == nil || operations.installRetirement == nil || receiptName == "" || retirementReceiptName(receipt) != receiptName {
		return ErrCleanupIncomplete
	}
	if _, err := root.Lstat(receiptName); !errors.Is(err, os.ErrNotExist) {
		return ErrCleanupIncomplete
	}
	// Protect prepared receipt contents independently of the destination's
	// namespace permissions until verified stage retirement promotes them.
	name := priorPreparation
	var preparedRoot *os.Root
	var preparedParent *os.File
	var directoryInfo os.FileInfo
	var err error
	if name == "" {
		name = preparedRetirementDirPrefix + rand.Text()
		preparedRoot, preparedParent, directoryInfo, err = createPrivateDirectory(root, parent, name)
	} else {
		preparedRoot, preparedParent, directoryInfo, err = openRetirementPreparation(root, parent, name)
	}
	if err != nil {
		return ErrCleanupIncomplete
	}
	preparationCurrent := func() bool {
		named, err := root.Lstat(name)
		return err == nil && os.SameFile(directoryInfo, named) && dircustody.CanRemoveName(parent, named) &&
			privateCleanupAllowed(preparedParent, directoryInfo)
	}
	var info os.FileInfo
	keepPreparation := priorPreparation != ""
	defer func() {
		if !keepPreparation {
			if preparationCurrent() {
				removeExactJournalEntry(preparedRoot, preparedRetirementFileName, info, operations.remove)
				if !preparationCurrent() || operations.remove(root, name) != nil || operations.syncDirectory(parent) != nil {
					retErr = ErrCleanupIncomplete
				}
			} else {
				retErr = ErrCleanupIncomplete
			}
		}
		if errors.Join(preparedParent.Close(), preparedRoot.Close()) != nil {
			retErr = ErrCleanupIncomplete
		}
	}()

	directoryIdentity, err := makeJournalParentIdentity(directoryInfo)
	if err != nil {
		return ErrCleanupIncomplete
	}
	receipt.Preparation = &retirementPreparation{Name: name, Directory: directoryIdentity, Alias: readyRetirementFileName}
	data, err := json.Marshal(receipt)
	if err != nil || len(data)+1 > retirementReceiptMaxBytes {
		return ErrCleanupIncomplete
	}

	data = append(data, '\n')
	if priorPreparation == "" {
		info, err = createRetirementRecord(preparedRoot, preparedParent, data, operations)
	} else {
		info, err = syncPreparedRetirement(preparedRoot, preparedParent, data)
	}
	if err != nil || !preparationCurrent() ||
		operations.syncDirectory(preparedParent) != nil || !preparationCurrent() ||
		operations.syncDirectory(parent) != nil {
		return ErrCleanupIncomplete
	}
	preparedFileCurrent := func() bool {
		named, err := preparedRoot.Lstat(preparedRetirementFileName)
		return err == nil && os.SameFile(info, named) && samePrivateRetirementIdentity(info, named) && preparationCurrent() && current()
	}
	if !preparedFileCurrent() || (!receipt.RetirePrivateStage && retireStage() != nil) {
		return ErrCleanupIncomplete
	}
	// V2 keeps its verified private stage until the seal is durable. A retry
	// may then retire only that private name, including after an unlink error.
	keepPreparation = true
	if _, err := preparedRoot.Lstat(readyRetirementFileName); !errors.Is(err, os.ErrNotExist) ||
		!preparedFileCurrent() ||
		preparedRoot.Rename(preparedRetirementFileName, readyRetirementFileName) != nil ||
		probeIdentity(preparedRoot, preparedRetirementFileName, info) != identityMissing ||
		probeIdentity(preparedRoot, readyRetirementFileName, info) != identityExpected ||
		!preparationCurrent() || operations.syncDirectory(preparedParent) != nil {
		return ErrCleanupIncomplete
	}
	if receipt.RetirePrivateStage && retireStage() != nil {
		return ErrCleanupIncomplete
	}
	parentInfo, err := parent.Stat()
	if err != nil {
		return ErrCleanupIncomplete
	}
	return promoteReadyRetirement(root, parent, parentInfo, name, info, operations)
}

func createRetirementRecord(root *os.Root, parent *os.File, data []byte, operations journalCleanupOperations) (os.FileInfo, error) {
	file, err := createPrivateStage(root, parent, preparedRetirementFileName)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil {
		err = establishPrivateStageAccess(file)
	}
	if err == nil {
		_, err = makeJournalFileIdentity(info)
	}
	if err == nil {
		err = operations.writeReceipt(file, data)
	}
	return info, errors.Join(err, file.Close())
}

func samePrivateRetirementIdentity(expected, current os.FileInfo) bool {
	identity, err := makeJournalFileIdentity(expected)
	return err == nil && identity.matches(current)
}

// Only a byte-identical preparation for the independently verified journal,
// stage and directory can resume. Sync its file again before sealing it.
func syncPreparedRetirement(root *os.Root, parent *os.File, expected []byte) (os.FileInfo, error) {
	data, info, err := readRetirementFile(root, parent, preparedRetirementFileName, retirementReceiptMaxBytes)
	if err != nil || !bytes.Equal(data, expected) {
		return nil, ErrCleanupIncomplete
	}
	file, err := openCleanupJournalFile(root, preparedRetirementFileName)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err == nil && os.SameFile(info, opened) && samePrivateRetirementIdentity(info, opened) {
		err = file.Sync()
	} else {
		err = ErrCleanupIncomplete
	}
	return info, errors.Join(err, file.Close())
}

func retirementReceiptName(receipt cleanupRetirementReceipt) string {
	switch receipt.Journal.Version {
	case 1:
		if receipt.Workspace == "" {
			return legacyRetirementReceiptName
		}
	case cleanupJournalVersion:
		if receipt.Journal.Destination != nil && validTargetName(receipt.Journal.Target) {
			return privateRetirementName(receipt.Workspace)
		}
	}
	return ""
}

func retirementDestinationCurrent(parent *os.File, expected os.FileInfo, receipt cleanupRetirementReceipt) bool {
	info, err := parent.Stat()
	if err != nil || !os.SameFile(info, expected) {
		return false
	}
	if receipt.Journal.Version == 1 {
		return receipt.Journal.Parent.matches(info) && trustedLegacyJournalParent(parent)
	}
	return receipt.Journal.Version == cleanupJournalVersion && receipt.Journal.Destination != nil &&
		receipt.Journal.Destination.matches(info) && trustedCleanupParent(parent)
}

// A name in the destination can refer to the originally published stage only
// before retirement starts. Bring that file back under the pinned workspace
// before creating a receipt. Subsequent receipt replay uses only private names.
func restorePublishedStage(workspace *os.Root, handle *os.File, dest *os.Root, parent *os.File, record cleanupJournal, current func() bool, ops journalCleanupOperations) (os.FileInfo, error) {
	target, err := dest.Lstat(record.Target)
	if err != nil || !record.File.matches(target) || !trustedCleanupParent(parent) {
		return nil, ErrCleanupIncomplete
	}
	if !current() || !dircustody.CanRemoveName(parent, target) ||
		probeIdentity(dest, record.Target, target) != identityExpected ||
		moveJournalEntryNoReplace(parent, handle, record.Target, record.Stage) != nil {
		return nil, ErrCleanupIncomplete
	}
	if probeIdentity(workspace, record.Stage, target) != identityExpected ||
		probeIdentity(dest, record.Target, target) != identityMissing || !current() ||
		ops.syncDirectory(handle) != nil || ops.syncDirectory(parent) != nil {
		return nil, ErrCleanupIncomplete
	}
	return target, nil
}

func openRetirementPreparation(root *os.Root, parent *os.File, name string) (*os.Root, *os.File, os.FileInfo, error) {
	if !validRetirementPreparationName(name) {
		return nil, nil, nil, ErrCleanupIncomplete
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, nil, nil, err
	}
	if !privateDirectoryInfo(info) || !dircustody.CanRemoveName(parent, info) {
		return nil, nil, nil, ErrCleanupIncomplete
	}
	prepared, err := root.OpenRoot(name)
	if err != nil {
		return nil, nil, nil, ErrCleanupIncomplete
	}
	handle, err := prepared.Open(".")
	if err != nil {
		_ = prepared.Close()
		return nil, nil, nil, ErrCleanupIncomplete
	}
	if !privateCleanupAllowed(handle, info) {
		_ = handle.Close()
		_ = prepared.Close()
		return nil, nil, nil, ErrCleanupIncomplete
	}
	return prepared, handle, info, nil
}

// readReadyRetirement inspects only sealed proof, never the prepared name.
func readReadyRetirement(root *os.Root, parent *os.File, rootInfo os.FileInfo, preparationName string) (cleanupRetirementReceipt, os.FileInfo, error) {
	prepared, handle, info, err := openRetirementPreparation(root, parent, preparationName)
	if err != nil {
		return cleanupRetirementReceipt{}, nil, err
	}
	defer prepared.Close()
	defer handle.Close()
	return readReadyRetirementAt(parent, rootInfo, prepared, handle, info, preparationName)
}

func readReadyRetirementAt(parent *os.File, rootInfo os.FileInfo, prepared *os.Root, handle *os.File, info os.FileInfo, preparationName string) (cleanupRetirementReceipt, os.FileInfo, error) {
	receipt, ready, _, err := readRetirementReceipt(prepared, handle, readyRetirementFileName)
	if err != nil {
		return cleanupRetirementReceipt{}, nil, err
	}
	if receipt.Preparation == nil || receipt.Preparation.Name != preparationName ||
		receipt.Preparation.Alias != readyRetirementFileName || !receipt.Preparation.Directory.matches(info) ||
		retirementReceiptName(receipt) == "" || !validCleanupStageName(receipt.Journal.Stage) ||
		!retirementDestinationCurrent(parent, rootInfo, receipt) {
		return cleanupRetirementReceipt{}, nil, ErrCleanupIncomplete
	}
	return receipt, ready, nil
}

// promoteReadyRetirement publishes sealed proof only. The caller must resume
// the terminal receipt through its usual journal and workspace authority.
func promoteReadyRetirement(root *os.Root, parent *os.File, rootInfo os.FileInfo, preparationName string, expected os.FileInfo, operations journalCleanupOperations) error {
	if operations.installRetirement == nil {
		return ErrCleanupIncomplete
	}
	prepared, handle, info, err := openRetirementPreparation(root, parent, preparationName)
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer prepared.Close()
	defer handle.Close()
	receipt, ready, err := readReadyRetirementAt(parent, rootInfo, prepared, handle, info, preparationName)
	if err != nil || !os.SameFile(expected, ready) {
		return ErrCleanupIncomplete
	}
	identity, err := makeRetirementReceiptIdentity(ready)
	if err != nil {
		return ErrCleanupIncomplete
	}
	current := func() bool {
		named, err := root.Lstat(preparationName)
		return err == nil && receipt.Preparation.Directory.matches(named) && dircustody.CanRemoveName(parent, named) &&
			privateCleanupAllowed(handle, info) && retirementDestinationCurrent(parent, rootInfo, receipt)
	}
	matchesReady := func(fileInfo os.FileInfo) bool {
		namedIdentity, err := makeRetirementReceiptIdentity(fileInfo)
		return err == nil && os.SameFile(ready, fileInfo) && namedIdentity == identity
	}
	readyCurrent := func() bool {
		named, err := prepared.Lstat(readyRetirementFileName)
		return err == nil && current() && matchesReady(named)
	}
	// A prior seal may have reached disk before its directory sync returned.
	if !readyCurrent() || operations.syncDirectory(handle) != nil || !readyCurrent() {
		return ErrCleanupIncomplete
	}
	name := retirementReceiptName(receipt)
	if installed, err := root.Lstat(name); err == nil {
		// A prior two-name publication is resumed by the terminal reader.
		if identity.linkCount() != 2 || !matchesReady(installed) || !dircustody.CanRemoveName(parent, installed) ||
			!current() || operations.syncDirectory(parent) != nil {
			return ErrCleanupIncomplete
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return ErrCleanupIncomplete
	}
	if identity.linkCount() != 1 || !readyCurrent() ||
		operations.installRetirement(handle, parent, readyRetirementFileName, name) != nil {
		return ErrCleanupIncomplete
	}
	if probeIdentity(prepared, readyRetirementFileName, ready) != identityMissing || !current() ||
		operations.syncDirectory(handle) != nil {
		return ErrCleanupIncomplete
	}
	installed, err := root.Lstat(name)
	if err != nil || !matchesReady(installed) || !dircustody.CanRemoveName(parent, installed) ||
		!current() || operations.syncDirectory(parent) != nil {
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
		if err := confirmLegacyStageAbsent(parent, root, record.File, receiptInfo); err != nil {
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
	aliasName := preparation.aliasName()
	alias, aliasErr := prepared.Lstat(aliasName)
	if receiptIdentity.linkCount() == 2 {
		if aliasErr != nil {
			return ErrCleanupIncomplete
		}
		identity, err := makeRetirementReceiptIdentity(alias)
		if err != nil || identity != receiptIdentity || !current() || !receiptCurrent(2) ||
			!removeExactJournalEntry(prepared, aliasName, alias, operations.remove) {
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
	if receipt.RetirePrivateStage {
		stage, err := workspace.Lstat(record.Stage)
		if err == nil {
			journal, err := matchingRetirementJournal(workspace, handle, receipt)
			if err != nil || !record.File.matches(stage) || !current() ||
				probeIdentity(workspace, cleanupJournalName, journal) != identityExpected ||
				!removeExactJournalEntry(workspace, record.Stage, stage, operations.remove) {
				return ErrCleanupIncomplete
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return ErrCleanupIncomplete
		}
		if operations.syncDirectory(handle) != nil || !current() {
			return ErrCleanupIncomplete
		}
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

func matchingRetirementJournal(root *os.Root, parent *os.File, receipt cleanupRetirementReceipt) (os.FileInfo, error) {
	data, info, err := readRetirementFile(root, parent, cleanupJournalName, cleanupJournalMaxBytes)
	if err != nil {
		return nil, err
	}
	expected, err := json.Marshal(receipt.Journal)
	if err != nil || !receipt.JournalFile.matches(info) || !bytes.Equal(data, append(expected, '\n')) {
		return nil, ErrCleanupIncomplete
	}
	return info, nil
}

func removeRetiredJournal(root *os.Root, parent *os.File, receipt cleanupRetirementReceipt, current func() bool, operations journalCleanupOperations) error {
	journalInfo, err := matchingRetirementJournal(root, parent, receipt)
	if errors.Is(err, os.ErrNotExist) {
		// A prior attempt may have unlinked the journal before syncing.
		if !current() || operations.syncDirectory(parent) != nil {
			return ErrCleanupIncomplete
		}
		return nil
	}
	if err != nil || !current() ||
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
		(receipt.RetirePrivateStage && (receipt.Journal.Version != cleanupJournalVersion || receipt.Preparation == nil || receipt.Preparation.Alias != readyRetirementFileName)) ||
		(receipt.Preparation != nil && (!validRetirementPreparationName(receipt.Preparation.Name) ||
			(receipt.Preparation.Alias != "" && receipt.Preparation.Alias != readyRetirementFileName))) ||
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
