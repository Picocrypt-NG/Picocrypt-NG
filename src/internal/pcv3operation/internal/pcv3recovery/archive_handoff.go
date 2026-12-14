package pcv3recovery

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"os"
	"sync"
)

// ArchiveResult preserves extraction publication truth separately from cleanup.
// It never exposes stage paths, file descriptors, or platform errors.
type ArchiveResult struct {
	archiveSummary             fileops.ArchiveSummary
	state                      fileops.UnpackState
	cleanupIncomplete          bool
	cleanupDurabilityUncertain bool
	resourceLimited            bool
}

func (result *ArchiveResult) ArchiveSummary() fileops.ArchiveSummary {
	if result == nil {
		return fileops.ArchiveSummary{}
	}
	return result.archiveSummary
}

func (result *ArchiveResult) State() fileops.UnpackState {
	if result == nil {
		return 0
	}
	return result.state
}

func (result *ArchiveResult) CleanupIncomplete() bool {
	return result != nil && result.cleanupIncomplete
}

func (result *ArchiveResult) CleanupDurabilityUncertain() bool {
	return result != nil && result.cleanupDurabilityUncertain
}

func (result *ArchiveResult) retainCleanupError(err error) {
	uncertain := errors.Is(err, pcv3publication.ErrCleanupDurabilityUncertain)
	result.cleanupDurabilityUncertain = result.cleanupDurabilityUncertain || uncertain
	result.cleanupIncomplete = result.cleanupIncomplete || err != nil && (errors.Is(err, pcv3publication.ErrCleanupIncomplete) || !uncertain)
}

// ResourceLimited reports a closed resource-refusal cause, independently of
// publication and cleanup truth.
func (result *ArchiveResult) ResourceLimited() bool {
	return result != nil && result.resourceLimited
}

// ArchiveHandoff holds one unpublished D1 plaintext ZIP after the complete
// authenticated core run. Copies share a single consuming operation.
type ArchiveHandoff struct {
	state *archiveHandoffState
}

type archiveHandoffState struct {
	verifyRestored bool
	mu             sync.Mutex
	stage          *pcv3publication.Stage
	manifest       *fileops.VerifiedArchive
	plan           pcv3.RecoveryOutputPlan
}

func newArchiveHandoff(stage *pcv3publication.Stage) *ArchiveHandoff {
	return &ArchiveHandoff{state: &archiveHandoffState{stage: stage}}
}

func (handoff *ArchiveHandoff) Live() bool {
	if handoff == nil || handoff.state == nil {
		return false
	}
	handoff.state.mu.Lock()
	defer handoff.state.mu.Unlock()
	return handoff.state.stage != nil
}

// Publish consumes the handoff before publishing the unchanged ZIP to its
// original no-replace target. Cleanup uncertainty is independent of commit state.
func (handoff *ArchiveHandoff) Publish(ctx context.Context) (publication pcv3publication.Result, cleanupErr error) {
	stage := handoff.consume()
	if stage == nil {
		return nil, nil
	}
	defer func() {
		cleanupErr = errors.Join(handoff.state.manifest.Close(), stage.Cleanup())
		if recovered := recover(); recovered != nil {
			if cleanupErr != nil {
				panic(pcv3publication.ErrCleanupIncomplete)
			}
			panic(recovered)
		}
	}()
	if handoff.state.verifyRestored {
		return nil, nil
	}
	return stage.Publish(ctx), nil
}

// Extract consumes the handoff and owns root on every path. The held private
// descriptor is the only archive input; no plaintext path is reopened.
func (handoff *ArchiveHandoff) Extract(ctx context.Context, root *os.Root) *ArchiveResult {
	return handoff.ExtractWithReview(ctx, root, nil)
}

// ExtractWithReview keeps the same ownership and cleanup as Extract while
// asking the caller to approve the declared expansion budget before file output.
func (handoff *ArchiveHandoff) ExtractWithReview(ctx context.Context, root *os.Root, review func(fileops.ZIPSummary) error) *ArchiveResult {
	stage := handoff.consume()
	result := &ArchiveResult{state: fileops.UnpackStateNotPublished}
	defer func() {
		if stage != nil {
			if handoff.state.manifest != nil {
				result.archiveSummary = handoff.state.manifest.Summary()
				result.resourceLimited = handoff.state.manifest.Close() != nil || result.resourceLimited
			}
			result.retainCleanupError(stage.Cleanup())
		}
		if root != nil && root.Close() != nil {
			result.cleanupIncomplete = true
		}
		if recovered := recover(); recovered != nil {
			if result.cleanupIncomplete || result.cleanupDurabilityUncertain {
				panic(pcv3publication.ErrCleanupIncomplete)
			}
			panic(recovered)
		}
	}()
	if stage == nil || root == nil || ctx == nil || ctx.Err() != nil {
		return result
	}
	file := stage.File()
	if file == nil {
		return result
	}
	expectedRoot, err := root.Stat(".")
	if err != nil || expectedRoot == nil || !expectedRoot.IsDir() {
		return result
	}
	unpack := fileops.UnpackWithResult(fileops.UnpackOptions{
		Manifest: handoff.state.manifest, VerifyRestored: handoff.state.verifyRestored,
		ZipFile:             file,
		ExtractDir:          root.Name(),
		ExtractRoot:         root,
		ExpectedExtractRoot: expectedRoot,
		Cancel:              func() bool { return ctx.Err() != nil },
		Review:              review,
	})
	if unpack != nil {
		result.state = unpack.State()
		result.resourceLimited = errors.Is(unpack, fileops.ErrZIPMetadataLimit)
		result.cleanupIncomplete = errors.Is(unpack, fileops.ErrUnpackCleanupIncomplete)
		result.cleanupDurabilityUncertain = errors.Is(unpack, fileops.ErrUnpackCleanupDurabilityUncertain)
	}
	return result
}

// Close consumes unused archive custody and preserves both stage cleanup causes.
func (handoff *ArchiveHandoff) Close() error {
	stage := handoff.consume()
	if stage == nil {
		return nil
	}
	return errors.Join(handoff.state.manifest.Close(), stage.Cleanup())
}

// BeginSAFWithContext consumes authenticated D1 custody. Only a D1 volume
// carrying the mandatory registry can grant a SAF session here.
func (handoff *ArchiveHandoff) BeginSAFWithContext(ctx context.Context) *pcv3.NativeArchiveSAFBegin {
	stage := handoff.consume()
	if stage == nil {
		return nil
	}
	return handoff.state.plan.BeginManifestArchiveSAF(ctx, stage, handoff.state.manifest)
}

func (handoff *ArchiveHandoff) consume() *pcv3publication.Stage {
	if handoff == nil || handoff.state == nil {
		return nil
	}
	handoff.state.mu.Lock()
	defer handoff.state.mu.Unlock()
	stage := handoff.state.stage
	handoff.state.stage = nil
	return stage
}
