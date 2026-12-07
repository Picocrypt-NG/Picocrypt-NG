package pcv3publication

import (
	"Picocrypt-NG/internal/fileops"
	pcv3 "Picocrypt-NG/internal/pcv3result"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const stageNamePrefix = ".picocrypt-pcv3-"

// ErrCleanupIncomplete reports that absence of operation-owned publication
// residue was not proven. It does not claim that residue is present or that a
// proven publication did or did not occur.
var ErrCleanupIncomplete = errors.New("pcv3 publication: cleanup incomplete")

// ErrCleanupDurabilityUncertain means owned names are absent, but their deletion
// could not be confirmed durable across a crash.
var ErrCleanupDurabilityUncertain = errors.New("pcv3 publication: cleanup durability uncertain")

type platformOperations struct {
	atomicPublish       func(*os.File, *os.File, *os.File, string, string, Policy) error
	syncDirectory       func(*os.File) error
	syncStage           func(*os.File) error
	closeStage          func(*os.File) error
	pinStage            func(*os.File) (*os.File, error)
	statStage           func(*os.File) (os.FileInfo, error)
	openRetained        func(*os.Root, string) (*os.File, error)
	removeStage         func(*os.Root, string) error
	supportsSafeReplace bool
}

type cleanupDisposition uint8

const (
	cleanupUncertain cleanupDisposition = iota
	cleanupOwned
	cleanupPublishedOwned
	cleanupNotRequired
)

// Stage owns one private sibling staging file and the pinned directory handles
// needed to publish it. It has no source-deletion authority.
type Stage struct {
	file                 *os.File
	identityPin          *os.File
	lease                *os.File
	root                 *os.Root
	sourceRoot           *os.Root
	sourceParent         *os.File
	sourceInfo           os.FileInfo
	sourceName           string
	parent               *os.File
	rootInfo             os.FileInfo
	stageInfo            os.FileInfo
	journalInfo          os.FileInfo
	journalStageIdentity journalFileIdentity
	targetInfo           os.FileInfo

	parentPath string
	stagePath  string
	stageName  string
	targetName string
	protected  []string

	policy     Policy
	operations platformOperations
	terminal   Result

	cleanupDisposition  cleanupDisposition
	journaled           bool
	leasedJournal       bool
	journalRemoved      bool
	targetRemoved       bool
	targetRemovalSynced bool
	cleanupMayRemain    bool
	cleanupDone         bool
	cleanupErr          error
	retentionAttempted  bool
	retainWriteHandle   bool
	writePublication    bool
	retainedSHA256      [sha256.Size]byte
	retainedSize        int64
	retainedDigestReady bool
}

// Create validates a publication request and creates its private stage through
// the native fail-closed platform operations.
func Create(target string, protected []string, policy Policy) (*Stage, error) {
	return createStage(target, protected, policy, nativeOperations(), false)
}

// CreateWithDeferredVacancy stages privately when the caller may consume the
// stage without publishing. Publication refuses a target occupied at either
// stage creation or commit.
func CreateWithDeferredVacancy(target string, protected []string) (*Stage, error) {
	return createStage(target, protected, PolicyNoReplace, nativeOperations(), true)
}

func createStage(
	target string,
	protected []string,
	policy Policy,
	operations platformOperations,
	deferVacancy bool,
) (*Stage, error) {
	if policy != PolicyNoReplace && policy != PolicySafeReplace {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
	}
	if !privateDirectoryBackendAvailable() || operations.atomicPublish == nil || operations.syncDirectory == nil {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodePolicyUnsupported)
	}
	if operations.syncStage == nil {
		operations.syncStage = (*os.File).Sync
	}
	if operations.closeStage == nil {
		operations.closeStage = (*os.File).Close
	}
	if operations.pinStage == nil {
		operations.pinStage = duplicateIdentityFile
	}
	if operations.statStage == nil {
		operations.statStage = (*os.File).Stat
	}
	if operations.openRetained == nil {
		operations.openRetained = (*os.Root).Open
	}
	if operations.removeStage == nil {
		operations.removeStage = (*os.Root).Remove
	}
	if policy == PolicySafeReplace && !operations.supportsSafeReplace {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodePolicyUnsupported)
	}
	if target == "" {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
	}

	absoluteTarget, err := filepath.Abs(filepath.Clean(target))
	if err != nil {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
	}
	targetName := filepath.Base(absoluteTarget)
	if targetName == "" || targetName == "." || targetName == string(filepath.Separator) {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
	}
	protectedPaths := make([]string, 0, len(protected))
	for _, protectedPath := range protected {
		if protectedPath == "" {
			return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
		}
		absoluteProtected, pathErr := filepath.Abs(filepath.Clean(protectedPath))
		if pathErr != nil {
			return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
		}
		alias, aliasErr := fileops.SamePathOrFile(absoluteTarget, absoluteProtected)
		if aliasErr != nil || alias {
			return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
		}
		protectedPaths = append(protectedPaths, absoluteProtected)
	}

	parentPath := filepath.Dir(absoluteTarget)
	root, err := fileops.OpenRootNoSymlink(parentPath)
	if err != nil {
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	parent, err := root.Open(".")
	if err != nil {
		_ = root.Close()
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	parentInfo, err := parent.Stat()
	if err != nil || !os.SameFile(rootInfo, parentInfo) {
		_ = parent.Close()
		_ = root.Close()
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	currentParent, err := os.Lstat(parentPath) //nolint:gosec // G703: metadata-only check of the normalized requested parent against its pinned root; no payload access.
	if err != nil || currentParent == nil || !currentParent.IsDir() ||
		currentParent.Mode()&os.ModeSymlink != 0 || !os.SameFile(rootInfo, currentParent) {
		_ = parent.Close()
		_ = root.Close()
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeIdentityChanged)
	}

	if !privateDirectoryParentTrusted(parent) {
		_ = parent.Close()
		_ = root.Close()
		return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodePolicyUnsupported)
	}

	targetInfo, targetErr := root.Lstat(targetName)
	switch policy {
	case PolicyNoReplace:
		if targetErr == nil && !deferVacancy {
			_ = parent.Close()
			_ = root.Close()
			return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeDestinationExists)
		}
		if targetErr != nil && !errors.Is(targetErr, os.ErrNotExist) {
			_ = parent.Close()
			_ = root.Close()
			return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
		}
	case PolicySafeReplace:
		if targetErr != nil || !targetInfo.Mode().IsRegular() {
			_ = parent.Close()
			_ = root.Close()
			return nil, newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
		}
	}

	sourceName := stageNamePrefix + "private-" + rand.Text()
	sourceRoot, sourceParent, sourceInfo, err := createPrivateDirectory(root, parent, sourceName)
	if err != nil {
		_ = parent.Close()
		_ = root.Close()
		return nil, errors.Join(newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure), ErrCleanupIncomplete)
	}
	lease, err := acquireStageLease(sourceParent)
	if err != nil {
		_ = sourceParent.Close()
		_ = sourceRoot.Close()
		_ = parent.Close()
		_ = root.Close()
		return nil, errors.Join(newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure), ErrCleanupIncomplete)
	}
	stageName := stageNamePrefix + rand.Text()
	file, err := createPrivateStage(sourceRoot, sourceParent, stageName)
	if err != nil {
		if lease != nil {
			_ = lease.Close()
		}
		_ = sourceParent.Close()
		_ = sourceRoot.Close()
		_ = parent.Close()
		_ = root.Close()
		return nil, errors.Join(newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure), ErrCleanupIncomplete)
	}
	stageInfo, err := operations.statStage(file)
	if err != nil || stageInfo == nil || !stageInfo.Mode().IsRegular() {
		if lease != nil {
			_ = lease.Close()
		}
		_ = sourceRoot.Close()
		_ = sourceParent.Close()
		_ = file.Close()
		_ = parent.Close()
		_ = root.Close()
		return nil, errors.Join(
			newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure),
			ErrCleanupIncomplete,
		)
	}

	stage := &Stage{
		file:               file,
		lease:              lease,
		root:               root,
		sourceRoot:         sourceRoot,
		sourceParent:       sourceParent,
		sourceInfo:         sourceInfo,
		sourceName:         sourceName,
		parent:             parent,
		rootInfo:           rootInfo,
		stageInfo:          stageInfo,
		targetInfo:         targetInfo,
		parentPath:         parentPath,
		stagePath:          filepath.Join(parentPath, sourceName, stageName),
		stageName:          stageName,
		targetName:         targetName,
		protected:          protectedPaths,
		policy:             policy,
		operations:         operations,
		cleanupDisposition: cleanupOwned,
	}
	if !stage.parentIdentityCurrent() {
		result := newResult(StateNotPublished, pcv3.StageOutputPublication, CodeIdentityChanged)
		if cleanupErr := stage.Cleanup(); cleanupErr != nil {
			return nil, errors.Join(result, cleanupErr)
		}
		return nil, result
	}
	// Pin identity before File exposes the writable handle: a codec may close
	// that handle on an I/O failure before Publish is ever called. Keeping an
	// independent reference prevents reuse of an unlinked inode/file ID.
	stage.identityPin, err = operations.pinStage(file)
	pinValid := false
	if err == nil && stage.identityPin != nil {
		pinnedInfo, pinErr := stage.identityPin.Stat()
		pinValid = pinErr == nil && pinnedInfo != nil && pinnedInfo.Mode().IsRegular() && os.SameFile(stage.stageInfo, pinnedInfo)
	}
	if err != nil || !pinValid {
		result := newResult(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
		if cleanupErr := stage.Cleanup(); cleanupErr != nil {
			return nil, errors.Join(result, cleanupErr)
		}
		return nil, result
	}
	return stage, nil
}

// File returns the original open stage handle while it remains writable.
func (stage *Stage) File() *os.File {
	if stage == nil {
		return nil
	}
	return stage.file
}

// PrivateFile returns an open stage restricted to its owner, including after
// publication into a directory other users can traverse. Call before writing.
func (stage *Stage) PrivateFile() (*os.File, error) {
	if stage == nil || stage.file == nil || stage.terminal != nil {
		return nil, os.ErrInvalid
	}
	if err := establishPrivateStageAccess(stage.file); err != nil {
		return nil, err
	}
	return stage.file, nil
}

func (stage *Stage) freezeRetainedDigest(ctx context.Context) error {
	if stage != nil && stage.retainedDigestReady {
		return nil
	}
	if stage == nil || stage.file == nil || stage.root == nil || stage.stageInfo == nil ||
		stage.terminal != nil || ctx == nil {
		return os.ErrInvalid
	}
	info, err := stage.file.Stat()
	if err != nil || info == nil || !info.Mode().IsRegular() || info.Size() < 0 ||
		!os.SameFile(stage.stageInfo, info) ||
		probeIdentity(stage.sourceRoot, stage.stageName, stage.stageInfo) != identityExpected {
		return errors.Join(errors.New("inspect stage before digest"), err)
	}
	offset, err := stage.file.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("record stage offset before digest: %w", err)
	}
	if _, err := stage.file.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind stage before digest: %w", err)
	}
	hash := sha256.New()
	remaining := info.Size()
	buffer := make([]byte, 128<<10)
	defer clear(buffer)
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			_, _ = stage.file.Seek(offset, io.SeekStart)
			return err
		}
		want := int64(len(buffer))
		if remaining < want {
			want = remaining
		}
		count, err := io.ReadFull(stage.file, buffer[:want])
		if err != nil {
			_, _ = stage.file.Seek(offset, io.SeekStart)
			return fmt.Errorf("read stage for digest: %w", err)
		}
		_, _ = hash.Write(buffer[:count])
		remaining -= int64(count)
	}
	verified, err := stage.file.Stat()
	if err != nil || verified == nil || !verified.Mode().IsRegular() ||
		verified.Size() != info.Size() || !os.SameFile(info, verified) ||
		probeIdentity(stage.sourceRoot, stage.stageName, stage.stageInfo) != identityExpected {
		_, _ = stage.file.Seek(offset, io.SeekStart)
		return errors.Join(errors.New("stage changed while computing digest"), err)
	}
	if _, err := stage.file.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("restore stage offset after digest: %w", err)
	}
	copy(stage.retainedSHA256[:], hash.Sum(nil))
	stage.retainedSize = info.Size()
	stage.retainedDigestReady = true
	return nil
}

// PublishWrite finalizes ciphertext without retaining a follow-up descriptor.
// Its journal is retired after file synchronization and before publication;
// startup cleanup must never remove committed ciphertext with uncertain durability.
func (stage *Stage) PublishWrite(ctx context.Context) Result {
	if stage != nil && stage.terminal == nil {
		stage.writePublication = true
	}
	return stage.Publish(ctx)
}

// Publish finalizes the stage, invokes the one platform atomic operation, and
// reports the identity-proven terminal state. Repeated calls return the same
// result without repeating filesystem effects.
func (stage *Stage) Publish(ctx context.Context) Result {
	if stage == nil {
		return newResult(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
	}
	if stage.terminal != nil {
		return stage.terminal
	}
	if ctx == nil || stage.file == nil || stage.root == nil || stage.parent == nil {
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeInvalidRequest)
	}
	if ctx.Err() != nil {
		return stage.finish(StateNotPublished, pcv3.StageCancellation, CodeCancelled)
	}
	if err := stage.operations.syncStage(stage.file); err != nil {
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	if ctx.Err() != nil {
		return stage.finish(StateNotPublished, pcv3.StageCancellation, CodeCancelled)
	}
	if stage.writePublication && stage.journaled && !stage.leasedJournal && !stage.retireCleanupJournal() {
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	if !stage.retainWriteHandle {
		if stage.identityPin == nil {
			return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
		}
		pinnedInfo, pinErr := stage.identityPin.Stat()
		if pinErr != nil || pinnedInfo == nil || !pinnedInfo.Mode().IsRegular() || !os.SameFile(stage.stageInfo, pinnedInfo) {
			return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
		}
		if err := stage.operations.closeStage(stage.file); err != nil {
			stage.file = nil
			return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
		}
		stage.file = nil
	}
	if ctx.Err() != nil {
		return stage.finish(StateNotPublished, pcv3.StageCancellation, CodeCancelled)
	}
	if !stage.parentIdentityCurrent() || !stage.stageIdentityCurrent() {
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeIdentityChanged)
	}
	if code := stage.targetIdentityCode(); code != 0 {
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, code)
	}
	if ctx.Err() != nil {
		return stage.finish(StateNotPublished, pcv3.StageCancellation, CodeCancelled)
	}
	// This is the last safe userspace check before the platform atomic call. It
	// blocks aliases visible at this boundary, but cannot promise safety against
	// a hostile process racing namespace changes after the check.
	if stage.protectedStageAliasUncertain() {
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeIdentityChanged)
	}

	atomicErr := stage.operations.atomicPublish(
		stage.sourceParent,
		stage.parent,
		stage.identityPin,
		stage.stageName,
		stage.targetName,
		stage.policy,
	)
	classification, stageStillOwned := stage.classifyAfterAtomic()
	if atomicErr == nil && classification != atomicCommitted {
		if stageStillOwned {
			stage.cleanupDisposition = cleanupOwned
		} else {
			stage.cleanupDisposition = cleanupUncertain
		}
		return stage.finish(
			StatePublicationIndeterminate,
			pcv3.StageOutputPublication,
			CodePublicationIndeterminate,
		)
	}

	switch classification {
	case atomicCommitted:
		stage.cleanupDisposition = cleanupNotRequired
		if err := errors.Join(stage.operations.syncDirectory(stage.sourceParent), stage.operations.syncDirectory(stage.parent)); err != nil {
			if !stage.parentIdentityCurrent() {
				return stage.finish(StatePublicationIndeterminate, pcv3.StageOutputPublication, CodePublicationIndeterminate)
			}
			if stage.journaled {
				return stage.finishJournaledCommitFailure()
			}
			return stage.finish(
				StatePublishedDurabilityUncertain,
				pcv3.StageDirectorySync,
				CodeDurabilityUncertain,
			)
		}
		if stage.journaled && !stage.retireCleanupJournal() {
			if !stage.parentIdentityCurrent() {
				return stage.finish(StatePublicationIndeterminate, pcv3.StageOutputPublication, CodePublicationIndeterminate)
			}
			return stage.finishJournaledCommitFailure()
		}
		// Publication uses the pinned directory even if its selected pathname
		// moves. Preserve the committed object, but do not report success at a
		// destination that no longer names that directory. This final pathname
		// check narrows the race window; it cannot freeze the namespace.
		if !stage.parentIdentityCurrent() {
			return stage.finish(StatePublicationIndeterminate, pcv3.StageOutputPublication, CodePublicationIndeterminate)
		}
		return stage.finish(StatePublishedDurable, pcv3.StageNone, CodePublishedDurable)
	case atomicNotCommitted:
		stage.cleanupDisposition = cleanupOwned
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeAtomicFailed)
	default:
		if stageStillOwned {
			stage.cleanupDisposition = cleanupOwned
		} else {
			stage.cleanupDisposition = cleanupUncertain
		}
		return stage.finish(
			StatePublicationIndeterminate,
			pcv3.StageOutputPublication,
			CodePublicationIndeterminate,
		)
	}
}

func (stage *Stage) finishJournaledCommitFailure() Result {
	if stage.leasedJournal {
		// A desktop target is requested user data once the atomic move commits.
		// Keep the journal as private recovery authority without converting a
		// directory durability failure into authority to remove that output.
		stage.cleanupDisposition = cleanupNotRequired
		return stage.finish(StatePublishedDurabilityUncertain, pcv3.StageDirectorySync, CodeDurabilityUncertain)
	}
	if stage.journalRemoved {
		// Retirement already unlinked the journal but did not prove that unlink
		// durable. Deleting the target now would invert the required barriers: a
		// crash could restore plaintext while leaving cleanup authority absent.
		// Preserve the exact target and report indeterminate; startup decides from
		// the journal name actually observed after restart.
		stage.cleanupDisposition = cleanupUncertain
		return stage.finish(
			StatePublicationIndeterminate,
			pcv3.StageOutputPublication,
			CodePublicationIndeterminate,
		)
	}
	stage.cleanupDisposition = cleanupPublishedOwned
	cleanupFailed := false
	stage.cleanupPublishedJournaledOwned(&cleanupFailed)
	if !cleanupFailed {
		stage.cleanupDisposition = cleanupNotRequired
		return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure)
	}
	return stage.finish(
		StatePublicationIndeterminate,
		pcv3.StageOutputPublication,
		CodePublicationIndeterminate,
	)
}

// PublishRetained performs the same publication as Publish and transfers an
// opaque exact-file owner only after durable publication is proven. Failure to
// establish the post-publication identity grants no capability and immediately
// removes the exact published file; any cleanup uncertainty is terminal.
func (stage *Stage) PublishRetained(ctx context.Context) (Result, *RetainedFile) {
	return stage.publishRetained(ctx, false)
}

// PublishWriteRetained keeps the original ciphertext descriptor across publication.
// A committed file remains available even when directory durability is uncertain.
// This does not grant source-deletion authority.
func (stage *Stage) PublishWriteRetained(ctx context.Context) (Result, *RetainedFile) {
	return stage.publishRetained(ctx, true)
}

func (stage *Stage) publishRetained(ctx context.Context, write bool) (Result, *RetainedFile) {
	if stage != nil && stage.retentionAttempted {
		return stage.terminal, nil
	}
	if stage != nil {
		stage.retentionAttempted = true
		stage.retainWriteHandle = write && stage.terminal == nil
		stage.writePublication = stage.retainWriteHandle
		if stage.terminal == nil {
			if err := stage.freezeRetainedDigest(ctx); err != nil {
				if errors.Is(err, context.Canceled) || (ctx != nil && ctx.Err() != nil) {
					return stage.finish(StateNotPublished, pcv3.StageCancellation, CodeCancelled), nil
				}
				return stage.finish(StateNotPublished, pcv3.StageOutputPublication, CodeStageFailure), nil
			}
		}
	}
	publication := stage.Publish(ctx)
	if publication == nil || (publication.State() != StatePublishedDurable &&
		(!stage.retainWriteHandle || publication.State() != StatePublishedDurabilityUncertain)) {
		return publication, nil
	}
	retained := stage.takeRetainedFile()
	if retained == nil {
		if stage.retainWriteHandle {
			// Preserve committed ciphertext when custody cannot be established.
			stage.cleanupMayRemain = true
			return publication, nil
		}
		// A prior Cleanup may already have closed every pinned handle after an
		// ordinary durable Publish. Preserve that durable truth; no exact cleanup
		// authority remains from which a retained capability could be minted.
		if stage.cleanupDone {
			return publication, nil
		}
		stage.cleanupDisposition = cleanupPublishedOwned
		if cleanupErr := stage.Cleanup(); cleanupErr != nil {
			stage.terminal = newResult(
				StatePublicationIndeterminate,
				pcv3.StageOutputPublication,
				CodePublicationIndeterminate,
			)
		} else {
			stage.terminal = newResult(
				StateNotPublished,
				pcv3.StageOutputPublication,
				CodeStageFailure,
			)
		}
		return stage.terminal, nil
	}
	return publication, retained
}

func (stage *Stage) takeRetainedFile() *RetainedFile {
	if stage == nil || stage.terminal == nil ||
		(stage.terminal.State() != StatePublishedDurable &&
			(!stage.retainWriteHandle || stage.terminal.State() != StatePublishedDurabilityUncertain)) ||
		(!stage.retainWriteHandle && stage.file != nil) ||
		stage.root == nil || stage.parent == nil || stage.stageInfo == nil ||
		!stage.retainedDigestReady ||
		stage.targetName == "" || stage.operations.removeStage == nil ||
		stage.operations.openRetained == nil || stage.operations.syncDirectory == nil ||
		!stage.parentIdentityCurrent() ||
		probeIdentity(stage.root, stage.targetName, stage.stageInfo) != identityExpected {
		return nil
	}

	file := stage.file
	if !stage.retainWriteHandle {
		var err error
		file, err = stage.operations.openRetained(stage.root, stage.targetName)
		if err != nil {
			return nil
		}
	}
	if file == nil {
		return nil
	}
	info, err := file.Stat()
	if err != nil || info == nil || !info.Mode().IsRegular() ||
		info.Size() != stage.retainedSize || !os.SameFile(stage.stageInfo, info) ||
		probeIdentity(stage.root, stage.targetName, stage.stageInfo) != identityExpected {
		if !stage.retainWriteHandle {
			_ = file.Close()
		}
		return nil
	}

	privateCleanupErr := stage.retirePrivateDirectory()
	stage.cleanupErr = errors.Join(stage.cleanupErr, privateCleanupErr)
	retained := &RetainedFile{
		file:                       file,
		identityPin:                stage.identityPin,
		lease:                      stage.lease,
		root:                       stage.root,
		parent:                     stage.parent,
		identity:                   info,
		sha256:                     stage.retainedSHA256,
		digestReady:                true,
		targetName:                 stage.targetName,
		remove:                     stage.operations.removeStage,
		syncDirectory:              stage.operations.syncDirectory,
		active:                     true,
		cleanupIncomplete:          errors.Is(privateCleanupErr, ErrCleanupIncomplete),
		cleanupDurabilityUncertain: errors.Is(privateCleanupErr, ErrCleanupDurabilityUncertain),
	}
	stage.file = nil
	stage.identityPin = nil
	stage.lease = nil
	stage.root = nil
	stage.parent = nil
	stage.rootInfo = nil
	stage.stageInfo = nil
	stage.targetInfo = nil
	clear(stage.retainedSHA256[:])
	stage.retainedSize = 0
	stage.retainedDigestReady = false
	stage.parentPath = ""
	stage.stagePath = ""
	stage.stageName = ""
	stage.targetName = ""
	stage.protected = nil
	stage.cleanupDisposition = cleanupNotRequired
	stage.cleanupDone = true
	return retained
}

func (stage *Stage) finish(state State, failureStage pcv3.Stage, code Code) Result {
	stage.terminal = newResult(state, failureStage, code)
	return stage.terminal
}

func (stage *Stage) parentIdentityCurrent() bool {
	if stage == nil || stage.parent == nil || stage.rootInfo == nil {
		return false
	}
	pinned, err := stage.parent.Stat()
	if err != nil || !os.SameFile(stage.rootInfo, pinned) {
		return false
	}
	current, err := os.Lstat(stage.parentPath) //nolint:gosec // G703: inspect the normalized user-selected path only to compare with the pinned directory; no payload access or mutation.
	return err == nil && current != nil && current.IsDir() &&
		current.Mode()&os.ModeSymlink == 0 && os.SameFile(stage.rootInfo, current)
}

func (stage *Stage) stageIdentityCurrent() bool {
	if stage == nil || stage.sourceRoot == nil || stage.stageInfo == nil || stage.stageName == "" {
		return false
	}
	current, err := stage.sourceRoot.Lstat(stage.stageName)
	if err != nil || !current.Mode().IsRegular() || !os.SameFile(stage.stageInfo, current) {
		return false
	}
	return !stage.journaled || stage.journalStageIdentity.matches(current)
}

func (stage *Stage) targetIdentityCode() Code {
	current, err := stage.root.Lstat(stage.targetName)
	switch stage.policy {
	case PolicyNoReplace:
		if stage.targetInfo != nil {
			return CodeDestinationExists
		}
		if errors.Is(err, os.ErrNotExist) {
			return 0
		}
		if err == nil {
			return CodeDestinationExists
		}
		return CodeStageFailure
	case PolicySafeReplace:
		if err != nil || stage.targetInfo == nil || !current.Mode().IsRegular() ||
			!os.SameFile(stage.targetInfo, current) {
			return CodeIdentityChanged
		}
		return 0
	default:
		return CodeInvalidRequest
	}
}

func (stage *Stage) protectedStageAliasUncertain() bool {
	if stage == nil || stage.stagePath == "" {
		if stage != nil {
			stage.cleanupMayRemain = true
		}
		return true
	}
	for _, protectedPath := range stage.protected {
		info, err := os.Stat(protectedPath) //nolint:gosec // G703: read metadata of the normalized caller-protected path solely to reject aliases of the pinned stage.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || os.SameFile(stage.stageInfo, info) {
			stage.cleanupMayRemain = true
			return true
		}
	}

	return false
}

type atomicClassification uint8

const (
	atomicIndeterminate atomicClassification = iota
	atomicNotCommitted
	atomicCommitted
)

type identityProbe uint8

const (
	identityUnknown identityProbe = iota
	identityMissing
	identityExpected
	identityOther
)

func (stage *Stage) classifyAfterAtomic() (atomicClassification, bool) {
	stageProbe := probeIdentity(stage.sourceRoot, stage.stageName, stage.stageInfo)
	targetProbe := probeIdentity(stage.root, stage.targetName, stage.stageInfo)
	stageStillOwned := stageProbe == identityExpected

	if targetProbe == identityExpected && stageProbe != identityExpected {
		return atomicCommitted, false
	}
	if stageProbe == identityExpected && targetProbe != identityExpected &&
		targetProbe != identityUnknown {
		return atomicNotCommitted, true
	}
	return atomicIndeterminate, stageStillOwned && targetProbe != identityExpected
}

func probeIdentity(root *os.Root, name string, expected os.FileInfo) identityProbe {
	if root == nil || name == "" || expected == nil {
		return identityUnknown
	}
	current, err := root.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return identityMissing
	case err != nil:
		return identityUnknown
	case current.Mode().IsRegular() && os.SameFile(expected, current):
		return identityExpected
	default:
		return identityOther
	}
}

func (stage *Stage) hasPinnedIdentity() bool { return stage.pinnedIdentityFile() != nil }

func (stage *Stage) pinnedIdentityFile() *os.File {
	for _, file := range []*os.File{stage.identityPin, stage.file} {
		if file == nil {
			continue
		}
		info, err := file.Stat()
		if err == nil && info.Mode().IsRegular() && os.SameFile(stage.stageInfo, info) {
			return file
		}
	}
	return nil
}

// Cleanup closes retained handles and removes only the exact operation-owned
// stage when publication state permits it. A missing, replaced, or
// uninspectable cleanup-required pathname is uncertainty, not proof that the
// owned plaintext is absent, and the observed pathname is left untouched.
func (stage *Stage) Cleanup() error {
	if stage == nil {
		return nil
	}
	if stage.cleanupDone {
		return stage.cleanupErr
	}
	stage.cleanupDone = true
	cleanupFailed := false
	var removedRoot *os.Root
	var removedParent *os.File
	var removedName string
	journaledPublishedCleanup := stage.cleanupDisposition == cleanupPublishedOwned && stage.journaled

	if stage.cleanupDisposition == cleanupUncertain && stage.stageName != "" {
		cleanupFailed = true
	}
	if stage.cleanupDisposition == cleanupOwned && stage.journaled {
		stage.cleanupJournaledOwned(&cleanupFailed)
	} else if stage.cleanupDisposition == cleanupPublishedOwned && stage.journaled {
		stage.cleanupPublishedJournaledOwned(&cleanupFailed)
	} else if stage.cleanupDisposition == cleanupOwned {
		// Publication can fail before the precommit check. Probe again before
		// removing the owned name so cleanup never claims all ciphertext is gone
		// while a protected alias may still retain it.
		stage.protectedStageAliasUncertain()
		if stage.root == nil || stage.stageName == "" || stage.stageInfo == nil || !stage.hasPinnedIdentity() ||
			stage.operations.removeStage == nil || !privateCleanupAllowed(stage.sourceParent, stage.sourceInfo) {
			cleanupFailed = true
		} else {
			switch probeIdentity(stage.sourceRoot, stage.stageName, stage.stageInfo) {
			case identityExpected:
				if err := removeOwnedFile(stage.sourceRoot, stage.stageName, stage.pinnedIdentityFile(), stage.operations.removeStage); err != nil {
					cleanupFailed = true
				} else {
					removedRoot, removedParent, removedName = stage.sourceRoot, stage.sourceParent, stage.stageName
				}
			case identityMissing, identityOther, identityUnknown:
				cleanupFailed = true
			}
		}
	}
	if stage.cleanupDisposition == cleanupPublishedOwned && !journaledPublishedCleanup {
		if !safePublishedRemoval(stage.parent, stage.identityPin) || stage.root == nil || stage.targetName == "" || stage.stageInfo == nil || !stage.hasPinnedIdentity() ||
			stage.operations.removeStage == nil || stage.operations.syncDirectory == nil {
			cleanupFailed = true
		} else {
			switch probeIdentity(stage.root, stage.targetName, stage.stageInfo) {
			case identityExpected:
				if err := removeOwnedFile(stage.root, stage.targetName, stage.pinnedIdentityFile(), stage.operations.removeStage); err != nil {
					cleanupFailed = true
				} else {
					removedRoot, removedParent, removedName = stage.root, stage.parent, stage.targetName
				}
			case identityMissing, identityOther, identityUnknown:
				cleanupFailed = true
			}
		}
	}
	if stage.cleanupMayRemain {
		cleanupFailed = true
	}
	if stage.file != nil {
		if err := stage.file.Close(); err != nil {
			cleanupFailed = true
		}
		stage.file = nil
	}
	if stage.identityPin != nil {
		if err := stage.identityPin.Close(); err != nil {
			cleanupFailed = true
		}
		stage.identityPin = nil
	}
	if removedRoot != nil {
		if _, err := removedRoot.Lstat(removedName); !errors.Is(err, os.ErrNotExist) {
			cleanupFailed = true
		} else if stage.operations.syncDirectory(removedParent) != nil {
			stage.cleanupErr = errors.Join(stage.cleanupErr, ErrCleanupDurabilityUncertain)
		}
	}
	stage.cleanupErr = errors.Join(stage.cleanupErr, stage.retirePrivateDirectory())
	if stage.parent != nil {
		if err := stage.parent.Close(); err != nil {
			cleanupFailed = true
		}
		stage.parent = nil
	}
	if stage.root != nil {
		if err := stage.root.Close(); err != nil {
			cleanupFailed = true
		}
		stage.root = nil
	}
	if stage.lease != nil {
		if err := stage.lease.Close(); err != nil {
			cleanupFailed = true
		}
		stage.lease = nil
	}
	stage.rootInfo = nil
	stage.stageInfo = nil
	stage.journalInfo = nil
	stage.journalStageIdentity = journalFileIdentity{}
	stage.targetInfo = nil
	clear(stage.retainedSHA256[:])
	stage.retainedSize = 0
	stage.retainedDigestReady = false
	stage.protected = nil
	if cleanupFailed {
		stage.cleanupErr = errors.Join(stage.cleanupErr, ErrCleanupIncomplete)
	}
	return stage.cleanupErr
}

func (stage *Stage) String() string {
	return "pcv3 publication stage"
}

func (stage *Stage) GoString() string {
	return stage.String()
}

func (stage *Stage) Format(state fmt.State, verb rune) {
	writeFixedFormat(state, verb, stage.String())
}
