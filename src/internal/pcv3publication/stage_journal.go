package pcv3publication

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/fileops"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	cleanupJournalName       = ".picocrypt-pcv3-stage.journal"
	cleanupJournalTempPrefix = ".picocrypt-pcv3-journal-tmp-"
	cleanupJournalVersion    = 2
	cleanupLeasedVersion     = 3
	cleanupJournalMaxBytes   = 2048
	cleanupJournalMaxName    = 128
)

var (
	errCleanupJournalPersist = errors.New("pcv3 publication: cleanup journal persistence failed")
	errCleanupJournalExists  = errors.New("pcv3 publication: cleanup journal already exists")
)

type cleanupJournal struct {
	Version     int                    `json:"version"`
	Stage       string                 `json:"stage"`
	Parent      journalParentIdentity  `json:"parent"`
	File        journalFileIdentity    `json:"file"`
	Destination *journalParentIdentity `json:"destination,omitempty"`
	Target      string                 `json:"target,omitempty"`
}

// CleanupJournalState is the closed startup-cleanup outcome. Callers must not
// collapse an absent journal into proof that a stage was cleaned.
type CleanupJournalState uint8

const (
	CleanupJournalIncomplete CleanupJournalState = iota
	CleanupJournalAbsent
	CleanupJournalCleaned
	// CleanupJournalActive reports that at least one proven live operation was
	// preserved, including when other orphaned stages were cleaned.
	CleanupJournalActive
)

// PersistCleanupJournal durably records the exact existing stage object so a
// later process can remove it without granting pathname-based authority. It is
// safe to call before the first plaintext write because only immutable identity
// metadata is recorded.
func (stage *Stage) PersistCleanupJournal() error {
	return stage.persistCleanupJournal(cleanupJournalVersion)
}

// PersistLeasedCleanupJournal records the Linux desktop recovery contract.
// Recovery may retire only private operation data; a published target is user
// data and is always preserved. The kernel lease remains owned through cleanup
// or retained output custody.
func (stage *Stage) PersistLeasedCleanupJournal() error {
	if !leasedCleanupAvailable() {
		return errors.Join(errCleanupJournalPersist, errors.ErrUnsupported)
	}
	if stage == nil || stage.lease == nil || stage.sourceInfo == nil {
		return errCleanupJournalPersist
	}
	info, err := stage.lease.Stat()
	if err != nil || !os.SameFile(stage.sourceInfo, info) {
		return errCleanupJournalPersist
	}
	return stage.persistCleanupJournal(cleanupLeasedVersion)
}

func (stage *Stage) persistCleanupJournal(version int) error {
	if stage == nil || stage.journaled || stage.cleanupDone ||
		stage.cleanupDisposition != cleanupOwned || stage.file == nil ||
		stage.sourceRoot == nil || stage.parent == nil || stage.stageInfo == nil ||
		stage.stageName == "" || stage.operations.syncStage == nil ||
		stage.operations.closeStage == nil || stage.operations.removeStage == nil ||
		stage.operations.syncDirectory == nil {
		if stage != nil && stage.journaled && !stage.cleanupDone && stage.leasedJournal == (version == cleanupLeasedVersion) {
			return nil
		}
		return errCleanupJournalPersist
	}
	// An unresolved legacy journal in the selected parent must be recovered
	// before a new operation begins accepting plaintext.
	for _, name := range []string{cleanupJournalName, legacyRetirementReceiptName} {
		if info, err := stage.root.Lstat(name); err == nil {
			if version == cleanupLeasedVersion && name == legacyRetirementReceiptName && journalEntryHasForeignOwner(info) {
				continue // A foreign terminal receipt has no authority over a desktop write.
			}
			return errors.Join(errCleanupJournalExists, ErrCleanupIncomplete)
		} else if !errors.Is(err, os.ErrNotExist) {
			return errCleanupJournalPersist
		}
	}
	if !stage.parentIdentityCurrent() || !stage.stageIdentityCurrent() {
		return errCleanupJournalPersist
	}
	if err := stage.operations.syncStage(stage.file); err != nil {
		return errCleanupJournalPersist
	}
	if !stage.parentIdentityCurrent() || !stage.stageIdentityCurrent() {
		return errCleanupJournalPersist
	}

	parentInfo, err := stage.sourceParent.Stat()
	if err != nil {
		return errCleanupJournalPersist
	}
	parentIdentity, err := makeJournalParentIdentity(parentInfo)
	if err != nil {
		return errCleanupJournalPersist
	}
	stageInfo, err := stage.file.Stat()
	if err != nil || stageInfo == nil || !stageInfo.Mode().IsRegular() ||
		!os.SameFile(stage.stageInfo, stageInfo) {
		return errCleanupJournalPersist
	}
	fileIdentity, err := makeJournalFileIdentity(stageInfo)
	if err != nil {
		return errCleanupJournalPersist
	}

	destinationInfo, err := stage.parent.Stat()
	if err != nil {
		return errCleanupJournalPersist
	}
	destinationIdentity, err := makeJournalParentIdentity(destinationInfo)
	if err != nil {
		return errCleanupJournalPersist
	}
	record := cleanupJournal{
		Version:     version,
		Stage:       stage.stageName,
		Parent:      parentIdentity,
		File:        fileIdentity,
		Destination: &destinationIdentity,
		Target:      stage.targetName,
	}
	encoded, err := json.Marshal(record)
	if err != nil || len(encoded)+1 > cleanupJournalMaxBytes {
		return errCleanupJournalPersist
	}
	encoded = append(encoded, '\n')

	if _, err := stage.sourceRoot.Lstat(cleanupJournalName); err == nil {
		return errors.Join(errCleanupJournalExists, ErrCleanupIncomplete)
	} else if !errors.Is(err, os.ErrNotExist) {
		return errCleanupJournalPersist
	}

	tempName, tempFile, tempInfo, err := createCleanupJournalTemp(stage.sourceRoot)
	if err != nil {
		return errCleanupJournalPersist
	}
	tempClosed := false
	cleanupTemp := func() bool {
		if !tempClosed {
			_ = tempFile.Close()
			tempClosed = true
		}
		removed := stage.removePrivateEntry(tempName, tempInfo)
		return removed && stage.operations.syncDirectory(stage.sourceParent) == nil
	}

	if err := writeFull(tempFile, encoded); err != nil {
		if cleanupTemp() {
			return errCleanupJournalPersist
		}
		return errors.Join(errCleanupJournalPersist, ErrCleanupIncomplete)
	}
	if err := stage.operations.syncStage(tempFile); err != nil {
		if cleanupTemp() {
			return errCleanupJournalPersist
		}
		return errors.Join(errCleanupJournalPersist, ErrCleanupIncomplete)
	}
	if err := stage.operations.closeStage(tempFile); err != nil {
		tempClosed = true
		if cleanupTemp() {
			return errCleanupJournalPersist
		}
		return errors.Join(errCleanupJournalPersist, ErrCleanupIncomplete)
	}
	tempClosed = true

	installErr := installCleanupJournalNoReplace(stage.sourceParent, tempName, cleanupJournalName)
	tempProbe := probeIdentity(stage.sourceRoot, tempName, tempInfo)
	journalProbe := probeIdentity(stage.sourceRoot, cleanupJournalName, tempInfo)
	installed := journalProbe == identityExpected && tempProbe == identityMissing
	if !installed {
		failure := errCleanupJournalPersist
		if installErr != nil && journalProbe == identityOther {
			failure = errCleanupJournalExists
		}
		if !privateCleanupAllowed(stage.sourceParent, stage.sourceInfo) {
			return errors.Join(failure, ErrCleanupIncomplete)
		}
		cleanupProven := true
		removed := false
		if tempProbe == identityExpected {
			removed = true
			cleanupProven = stage.removePrivateEntry(tempName, tempInfo) && cleanupProven
		} else if tempProbe != identityMissing {
			cleanupProven = false
		}
		if journalProbe == identityExpected {
			removed = true
			cleanupProven = stage.removePrivateEntry(cleanupJournalName, tempInfo) && cleanupProven
		} else if journalProbe == identityUnknown {
			cleanupProven = false
		}
		if removed && stage.operations.syncDirectory(stage.sourceParent) != nil {
			cleanupProven = false
		}
		if cleanupProven {
			if errors.Is(failure, errCleanupJournalExists) {
				return errors.Join(failure, ErrCleanupIncomplete)
			}
			return failure
		}
		return errors.Join(failure, ErrCleanupIncomplete)
	}

	journalInfo, err := stage.sourceRoot.Lstat(cleanupJournalName)
	if err != nil || journalInfo == nil || !journalInfo.Mode().IsRegular() ||
		!os.SameFile(tempInfo, journalInfo) || !stage.parentIdentityCurrent() {
		return stage.rollbackInstalledJournal(tempInfo)
	}
	if err := errors.Join(stage.operations.syncDirectory(stage.sourceParent), stage.operations.syncDirectory(stage.parent)); err != nil {
		return stage.rollbackInstalledJournal(tempInfo)
	}
	stage.journalInfo = journalInfo
	stage.journalStageIdentity = fileIdentity
	stage.journaled = true
	stage.leasedJournal = version == cleanupLeasedVersion
	return nil
}

func (stage *Stage) rollbackInstalledJournal(expected os.FileInfo) error {
	if stage.removePrivateEntry(cleanupJournalName, expected) &&
		stage.operations.syncDirectory(stage.sourceParent) == nil {
		return errCleanupJournalPersist
	}
	return errors.Join(errCleanupJournalPersist, ErrCleanupIncomplete)
}

func createCleanupJournalTemp(root *os.Root) (string, *os.File, os.FileInfo, error) {
	for range 4 {
		name := cleanupJournalTempPrefix + rand.Text()
		file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, nil, err
		}
		info, statErr := file.Stat()
		if statErr != nil || info == nil || !info.Mode().IsRegular() {
			_ = file.Close()
			return name, nil, nil, errors.Join(statErr, ErrCleanupIncomplete)
		}
		return name, file, info, nil
	}
	return "", nil, nil, errCleanupJournalPersist
}

func writeFull(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func removeExactJournalEntry(
	root *os.Root,
	name string,
	expected os.FileInfo,
	remove func(*os.Root, string) error,
) bool {
	if root == nil || name == "" || expected == nil || remove == nil ||
		probeIdentity(root, name, expected) != identityExpected {
		return false
	}
	removeErr := remove(root, name)
	return removeErr == nil && probeIdentity(root, name, expected) == identityMissing
}

func (stage *Stage) removePrivateEntry(name string, expected os.FileInfo) bool {
	return privateCleanupAllowed(stage.sourceParent, stage.sourceInfo) &&
		removeExactJournalEntry(stage.sourceRoot, name, expected, stage.operations.removeStage)
}

func (stage *Stage) cleanupJournaledOwned(cleanupFailed *bool) {
	if stage.sourceRoot == nil || stage.parent == nil || stage.stageName == "" ||
		stage.stageInfo == nil || stage.journalInfo == nil || !stage.hasPinnedIdentity() ||
		stage.operations.removeStage == nil || stage.operations.syncDirectory == nil {
		*cleanupFailed = true
		return
	}
	// Ciphertext retirement may already have removed the journal before its
	// directory barrier failed. The pinned stage is still ours; remove it and
	// synchronize both removals without requiring a journal that we just unlinked.
	journalIdentity := probeIdentity(stage.sourceRoot, cleanupJournalName, stage.journalInfo)
	retiredWriteJournal := stage.writePublication && stage.journalRemoved && journalIdentity == identityMissing
	currentStage, stageErr := stage.sourceRoot.Lstat(stage.stageName)
	if stageErr != nil || currentStage == nil || !currentStage.Mode().IsRegular() ||
		!os.SameFile(stage.stageInfo, currentStage) || !stage.journalStageIdentity.matches(currentStage) ||
		(journalIdentity != identityExpected && !retiredWriteJournal) {
		*cleanupFailed = true
		return
	}

	if !stage.removePrivateEntry(stage.stageName, stage.stageInfo) {
		*cleanupFailed = true
		return
	}
	if stage.operations.syncDirectory(stage.sourceParent) != nil {
		*cleanupFailed = true
		return
	}
	if retiredWriteJournal {
		return
	}
	if !stage.removePrivateEntry(cleanupJournalName, stage.journalInfo) {
		*cleanupFailed = true
		return
	}
	if stage.operations.syncDirectory(stage.sourceParent) != nil {
		*cleanupFailed = true
	}
}

func (stage *Stage) retireCleanupJournal() bool {
	if stage == nil || !stage.journaled || stage.journalInfo == nil ||
		stage.sourceRoot == nil || stage.parent == nil || stage.operations.removeStage == nil ||
		stage.operations.syncDirectory == nil ||
		!stage.removePrivateEntry(cleanupJournalName, stage.journalInfo) {
		return false
	}
	stage.journalRemoved = true
	if stage.operations.syncDirectory(stage.sourceParent) != nil {
		return false
	}
	stage.journaled = false
	stage.journalRemoved = false
	stage.journalInfo = nil
	stage.journalStageIdentity = journalFileIdentity{}
	return true
}

func (stage *Stage) cleanupPublishedJournaledOwned(cleanupFailed *bool) {
	if !trustedCleanupParent(stage.parent) || stage.sourceRoot == nil || stage.parent == nil || stage.targetName == "" ||
		stage.stageInfo == nil || !stage.hasPinnedIdentity() || stage.operations.removeStage == nil ||
		stage.operations.syncDirectory == nil || !privateCleanupAllowed(stage.sourceParent, stage.sourceInfo) {
		*cleanupFailed = true
		return
	}

	currentTarget, targetErr := stage.root.Lstat(stage.targetName)
	if stage.targetRemoved {
		if probeIdentity(stage.root, stage.targetName, stage.stageInfo) != identityMissing {
			*cleanupFailed = true
		}
	} else if targetErr == nil && currentTarget != nil && stage.journalStageIdentity.matches(currentTarget) && removeExactJournalEntry(
		stage.root,
		stage.targetName,
		stage.stageInfo,
		stage.operations.removeStage,
	) {
		stage.targetRemoved = true
	} else {
		*cleanupFailed = true
	}
	if !stage.targetRemoved {
		return
	}
	if !stage.targetRemovalSynced {
		if stage.operations.syncDirectory(stage.parent) != nil {
			*cleanupFailed = true
			return
		}
		stage.targetRemovalSynced = true
	}

	// Preserve the recovery journal until the committed target is durably proven gone.
	// Otherwise a transient target-removal failure followed by process death
	// would strand plaintext without startup cleanup authority.
	if stage.targetRemoved {
		if stage.journalRemoved {
			if probeIdentity(stage.sourceRoot, cleanupJournalName, stage.journalInfo) != identityMissing {
				*cleanupFailed = true
			}
		} else if stage.journalInfo != nil && stage.removePrivateEntry(cleanupJournalName, stage.journalInfo) {
			stage.journalRemoved = true
		} else {
			*cleanupFailed = true
		}
	}
	if !stage.journalRemoved {
		return
	}
	if stage.operations.syncDirectory(stage.sourceParent) != nil {
		*cleanupFailed = true
	}
	if !*cleanupFailed {
		stage.journaled = false
		stage.journalRemoved = false
		stage.targetRemoved = false
		stage.targetRemovalSynced = false
		stage.journalInfo = nil
		stage.journalStageIdentity = journalFileIdentity{}
	}
}

// CleanupJournaledStage removes only the exact stage recorded in the fixed
// journal beneath parentPath. Invalid or uncertain records grant no deletion
// authority.
func CleanupJournaledStage(parentPath string) (CleanupJournalState, error) {
	return cleanupJournaledStageWithOperations(parentPath, nativeJournalCleanupOperations())
}

type journalCleanupOperations struct {
	remove            func(*os.Root, string) error
	syncDirectory     func(*os.File) error
	writeReceipt      func(*os.File, []byte) error
	installRetirement func(*os.File, *os.File, string, string) error
}

func nativeJournalCleanupOperations() journalCleanupOperations {
	return journalCleanupOperations{
		remove:            (*os.Root).Remove,
		syncDirectory:     fileops.SyncDirectory,
		writeReceipt:      writeRetirementReceipt,
		installRetirement: moveJournalEntryNoReplace,
	}
}

// A sealed receipt owns replay. Unsealed preparations only restrict target
// lookup; reusing one also requires the original private stage and journal.
type retirementScan struct {
	receipts           map[string]bool
	prepared           map[string]string
	unknownPreparation bool
}

func cleanupJournaledStageWithOperations(parentPath string, operations journalCleanupOperations) (CleanupJournalState, error) {
	if parentPath == "" || operations.remove == nil || operations.syncDirectory == nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	root, err := fileops.OpenRootNoSymlink(parentPath)
	if err != nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	defer root.Close()
	rootInfo, err := root.Stat(".")
	if err != nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	parent, err := root.Open(".")
	if err != nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	defer parent.Close()
	parentInfo, err := parent.Stat()
	if err != nil || parentInfo == nil || !os.SameFile(rootInfo, parentInfo) {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}

	current, err := os.Lstat(parentPath)
	if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(rootInfo, current) {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	entries, err := readPinnedDirectory(parent)
	if err != nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	state := CleanupJournalAbsent
	scan := retirementScan{receipts: make(map[string]bool), prepared: make(map[string]string)}
	var incomplete error
	for _, entry := range entries {
		name := entry.Name()
		if !validRetirementPreparationName(name) {
			continue
		}
		current, err := os.Lstat(parentPath)
		if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(rootInfo, current) {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
		recovered, err := recoverRetirementPreparation(root, parent, rootInfo, name, &scan, operations)
		if err != nil {
			if incomplete == nil {
				incomplete = err
			}
			continue
		}
		if recovered {
			state = CleanupJournalCleaned
		}
	}
	if state == CleanupJournalCleaned {
		entries, err = readPinnedDirectory(parent)
		if err != nil {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
	}
	if _, err := root.Lstat(legacyRetirementReceiptName); err == nil {
		if err := resumeRetirement(root, parent, rootInfo, legacyRetirementReceiptName, operations); err != nil {
			return CleanupJournalIncomplete, err
		}
		state = CleanupJournalCleaned
	} else if !errors.Is(err, os.ErrNotExist) {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	if _, err := root.Lstat(cleanupJournalName); err == nil {
		state, err = cleanupPinnedJournal(root, parent, rootInfo, nil, nil, nil, "", &scan, operations)
		if err != nil {
			return state, err
		}
		entries, err = readPinnedDirectory(parent)
		if err != nil {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), privateRetirementPrefix) {
			scan.receipts[entry.Name()] = true
		}
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == cleanupJournalName || name == legacyRetirementReceiptName || !strings.HasPrefix(name, stageNamePrefix) {
			continue
		}
		current, err := os.Lstat(parentPath)
		if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(rootInfo, current) {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
		switch {
		case scan.receipts[name]:
			err = resumeRetirement(root, parent, rootInfo, name, operations)
		case scan.receipts[privateRetirementName(name)]:
			continue // The receipt owns recovery of this workspace.
		default:
			err = cleanupJournaledPrivateDirectory(root, parent, rootInfo, name, &scan, operations)
		}
		if err != nil {
			if incomplete == nil {
				incomplete = err
			}
			continue
		}
		state = CleanupJournalCleaned
	}
	if incomplete != nil {
		return CleanupJournalIncomplete, incomplete
	}
	// A prior pass may have removed the last receipt but failed to sync it.
	if state == CleanupJournalAbsent {
		if operations.syncDirectory(parent) != nil {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
		current, err := os.Lstat(parentPath)
		if err != nil || current.Mode()&os.ModeSymlink != 0 || !os.SameFile(rootInfo, current) {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
	}
	return state, nil
}

func recoverRetirementPreparation(root *os.Root, parent *os.File, rootInfo os.FileInfo, preparation string, scan *retirementScan, operations journalCleanupOperations) (bool, error) {
	directory, err := root.Lstat(preparation)
	if errors.Is(err, os.ErrNotExist) {
		scan.unknownPreparation = true
		return false, nil
	}
	if err != nil {
		scan.unknownPreparation = true
		return false, ErrCleanupIncomplete
	}
	if journalEntryHasForeignOwner(directory) {
		return false, nil
	}

	holder, dir, info, err := openRetirementPreparation(root, parent, preparation)
	if err != nil {
		scan.unknownPreparation = true
		return false, ErrCleanupIncomplete
	}
	defer holder.Close()
	defer dir.Close()
	receipt, expected, err := readReadyRetirementAt(parent, rootInfo, holder, dir, info, preparation)
	if errors.Is(err, os.ErrNotExist) {
		pending, _, _, err := readRetirementReceipt(holder, dir, preparedRetirementFileName)
		if errors.Is(err, os.ErrNotExist) {
			// A crash can leave an empty holder after the record is unlinked.
			scan.unknownPreparation = true
			return false, nil
		}
		if err != nil || pending.Preparation == nil || pending.Preparation.Name != preparation ||
			!pending.Preparation.Directory.matches(info) || retirementReceiptName(pending) == "" ||
			!retirementDestinationCurrent(parent, rootInfo, pending) {
			scan.unknownPreparation = true
			return false, nil
		}
		if pending.Journal.Version == cleanupJournalVersion {
			if _, duplicate := scan.prepared[pending.Workspace]; duplicate {
				scan.receipts[retirementReceiptName(pending)] = true
				return false, ErrCleanupIncomplete
			}
			scan.prepared[pending.Workspace] = ""
			if pending.RetirePrivateStage {
				scan.prepared[pending.Workspace] = preparation
			}
		}
		return false, nil
	}
	if err != nil {
		scan.unknownPreparation = true
		return false, err
	}
	name := retirementReceiptName(receipt)
	if name == "" || receipt.Preparation == nil || !receipt.Preparation.Directory.matches(directory) {
		scan.unknownPreparation = true
		return false, ErrCleanupIncomplete
	}
	// A sealed receipt owns this workspace even if promotion or replay fails.
	scan.receipts[name] = true
	terminal, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		if err := promoteReadyRetirement(root, parent, rootInfo, preparation, expected, operations); err != nil {
			return false, err
		}
	} else if err != nil || !os.SameFile(expected, terminal) {
		return false, ErrCleanupIncomplete
	}
	if err := resumeRetirement(root, parent, rootInfo, name, operations); err != nil {
		return false, err
	}
	return true, nil
}

// The separate cursor lets recovery inspect other names through its held parent
// without interrupting Desktop's bounded scan.
func walkRetirementPreparations(root *os.Root, parentInfo os.FileInfo, visit func(string) error) (retErr error) {
	cursor, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, cursor.Close()) }()
	info, err := cursor.Stat()
	if err != nil || !os.SameFile(parentInfo, info) {
		return ErrCleanupIncomplete
	}
	for {
		entries, err := cursor.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, entry := range entries {
			if validRetirementPreparationName(entry.Name()) {
				if err := visit(entry.Name()); err != nil {
					return err
				}
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func cleanupJournaledPrivateDirectory(root *os.Root, parent *os.File, rootInfo os.FileInfo, name string, scan *retirementScan, operations journalCleanupOperations) error {
	info, err := root.Lstat(name)
	if err != nil || !strings.HasPrefix(name, privateWorkspacePrefix) || !privateDirectoryInfo(info) {
		return ErrCleanupIncomplete
	}
	child, err := root.OpenRoot(name)
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer child.Close()
	handle, err := child.Open(".")
	if err != nil {
		return ErrCleanupIncomplete
	}
	defer handle.Close()
	pinned, err := handle.Stat()
	if err != nil || !privateDirectoryInfo(pinned) || !os.SameFile(info, pinned) {
		return ErrCleanupIncomplete
	}
	_, err = cleanupPinnedJournal(child, handle, pinned, root, parent, rootInfo, name, scan, operations)
	return err
}

func validTargetName(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name && !strings.ContainsAny(name, "/\\\x00")
}

func cleanupPinnedJournal(root *os.Root, parent *os.File, rootInfo os.FileInfo, destination *os.Root, destinationParent *os.File, destinationInfo os.FileInfo, workspaceName string, scan *retirementScan, operations journalCleanupOperations) (CleanupJournalState, error) {
	journalDirectoryTrusted := func() bool {
		if destination == nil {
			return trustedLegacyJournalParent(parent)
		}
		named, err := destination.Lstat(workspaceName)
		selected, selectedErr := destinationParent.Stat()
		return err == nil && os.SameFile(rootInfo, named) && selectedErr == nil &&
			os.SameFile(destinationInfo, selected) && privateCleanupAllowed(parent, rootInfo)
	}
	if !journalDirectoryTrusted() {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	journalInfo, err := root.Lstat(cleanupJournalName)
	if err != nil || journalInfo == nil || !journalInfo.Mode().IsRegular() ||
		journalInfo.Size() < 0 || journalInfo.Size() > cleanupJournalMaxBytes {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	journalFile, err := openCleanupJournalFile(root, cleanupJournalName)
	if err != nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	openedInfo, statErr := journalFile.Stat()
	if statErr != nil || openedInfo == nil || !openedInfo.Mode().IsRegular() ||
		!os.SameFile(journalInfo, openedInfo) {
		_ = journalFile.Close()
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	data, readErr := io.ReadAll(io.LimitReader(journalFile, cleanupJournalMaxBytes+1))
	journalIdentity, receiptAllowed := privateJournalIdentity(journalFile, openedInfo)
	closeErr := journalFile.Close()
	if readErr != nil || closeErr != nil || len(data) > cleanupJournalMaxBytes {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	record, err := decodeCleanupJournal(data)
	if err != nil || record.Version == cleanupLeasedVersion || !validCleanupStageName(record.Stage) ||
		!record.Parent.matches(rootInfo) || (record.Version == 1 && (destination != nil || !trustedLegacyJournalParent(parent))) || (record.Version == 2 && (destination == nil || record.Destination == nil || !record.Destination.matches(destinationInfo) || !validTargetName(record.Target))) {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	current := func() bool {
		return journalDirectoryTrusted() && probeIdentity(root, cleanupJournalName, journalInfo) == identityExpected
	}
	private := record.Version == cleanupJournalVersion
	if private && (!receiptAllowed || privateRetirementName(workspaceName) == "") {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	stageInfo, err := root.Lstat(record.Stage)
	// V1 has no recorded publication target. A sibling can reuse the retired
	// stage's inode between recovery attempts.
	priorPreparation, started := scan.prepared[workspaceName]
	if errors.Is(err, os.ErrNotExist) && private && !started && !scan.unknownPreparation {
		stageInfo, err = restorePublishedStage(root, parent, destination, destinationParent, record, current, operations)
	}
	if err != nil || stageInfo == nil || !stageInfo.Mode().IsRegular() || !record.File.matches(stageInfo) {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	retireStage := func() error {
		named, err := root.Lstat(record.Stage)
		if err != nil || !os.SameFile(stageInfo, named) || !record.File.matches(named) || !current() ||
			!removeExactJournalEntry(root, record.Stage, stageInfo, operations.remove) ||
			operations.syncDirectory(parent) != nil {
			return ErrCleanupIncomplete
		}
		return nil
	}
	proofCurrent := func() bool {
		info, err := parent.Stat()
		return err == nil && record.Parent.matches(info) && current()
	}
	receipt := cleanupRetirementReceipt{Workspace: workspaceName, Journal: record, JournalFile: journalIdentity}
	if receiptAllowed && record.Version == 1 && destination == nil {
		if err := persistRetirement(root, parent, legacyRetirementReceiptName, "", receipt, proofCurrent, retireStage, operations); err != nil {
			return CleanupJournalIncomplete, err
		}
		if err := resumeRetirement(root, parent, rootInfo, legacyRetirementReceiptName, operations); err != nil {
			return CleanupJournalIncomplete, err
		}
		return CleanupJournalCleaned, nil
	}
	if private {
		// A previous attempt may have returned the published payload to this
		// directory and then failed its directory sync. Pin it before sealing.
		if operations.syncDirectory(parent) != nil {
			return CleanupJournalIncomplete, ErrCleanupIncomplete
		}
		receiptName := privateRetirementName(workspaceName)
		receipt.RetirePrivateStage = true
		workspaceCurrent := func() bool {
			named, err := destination.Lstat(workspaceName)
			destInfo, destErr := destinationParent.Stat()
			return err == nil && os.SameFile(rootInfo, named) && dircustody.CanRemoveName(destinationParent, named) &&
				destErr == nil && record.Destination.matches(destInfo) && proofCurrent() &&
				probeIdentity(root, record.Stage, stageInfo) == identityExpected
		}
		if err := persistRetirement(destination, destinationParent, receiptName, priorPreparation, receipt, workspaceCurrent, retireStage, operations); err != nil {
			return CleanupJournalIncomplete, err
		}
		if err := resumeRetirement(destination, destinationParent, destinationInfo, receiptName, operations); err != nil {
			return CleanupJournalIncomplete, err
		}
		return CleanupJournalCleaned, nil
	}
	if retireStage() != nil || !current() || !removeExactJournalEntry(root, cleanupJournalName, journalInfo, operations.remove) ||
		operations.syncDirectory(parent) != nil {
		return CleanupJournalIncomplete, ErrCleanupIncomplete
	}
	return CleanupJournalCleaned, nil
}

func confirmLegacyStageAbsent(
	parent *os.File,
	root *os.Root,
	expected journalFileIdentity,
	retirementReceipt os.FileInfo,
) error {
	if _, err := parent.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// Desktop recovery can reach this scan in a crowded shared parent.
	for {
		entries, err := parent.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == cleanupJournalName {
				continue
			}
			info, statErr := root.Lstat(name)
			if statErr != nil {
				return statErr
			}
			if name == legacyRetirementReceiptName {
				// The verified receipt can reuse the inode freed by retiring the stage.
				if !os.SameFile(info, retirementReceipt) {
					return ErrCleanupIncomplete
				}
				continue
			}
			if info.Mode().IsRegular() && expected.matches(info) {
				return ErrCleanupIncomplete
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func readPinnedDirectory(parent *os.File) ([]os.DirEntry, error) {
	if parent == nil {
		return nil, os.ErrInvalid
	}
	if _, err := parent.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return parent.ReadDir(-1)
}

func decodeCleanupJournal(data []byte) (cleanupJournal, error) {
	var record cleanupJournal
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return cleanupJournal{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return cleanupJournal{}, errors.New("cleanup journal has trailing data")
	}
	if record.Version != 1 && record.Version != cleanupJournalVersion && record.Version != cleanupLeasedVersion {
		return cleanupJournal{}, errors.New("unsupported cleanup journal version")
	}
	canonical, err := json.Marshal(record)
	if err != nil {
		return cleanupJournal{}, err
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(data, canonical) {
		return cleanupJournal{}, errors.New("cleanup journal is not canonical")
	}
	return record, nil
}

func validCleanupStageName(name string) bool {
	if len(name) < len(stageNamePrefix)+26 || len(name) > cleanupJournalMaxName ||
		!strings.HasPrefix(name, stageNamePrefix) || filepath.Base(name) != name ||
		strings.ContainsAny(name, `/\\`) {
		return false
	}
	for _, character := range name[len(stageNamePrefix):] {
		if (character < 'A' || character > 'Z') && (character < '2' || character > '7') {
			return false
		}
	}
	return true
}
