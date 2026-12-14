package ui

import (
	"Picocrypt-NG/internal/app"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"Picocrypt-NG/internal/volume"
	"context"
	"errors"
)

var (
	errGroupKeyfile      = errors.New("recursive group keyfile unavailable")
	errGroupKeyfileLimit = errors.New("recursive group keyfile limit exceeded")
)

// One selection supplies every factor and option. There is no per-file route
// change, decryption fallback or call to the source deletion path.
func (a *App) runRecursiveGroup(session *operationSession, reporter volume.ProgressReporter, selection app.Snapshot, saved app.RecursiveSnapshot, report *recursiveReport) operationResult {
	result := operationResult{report: report}
	if saved.RecursiveD1 || saved.Deniability || saved.Delete || saved.Split || !a.operationCanApply(session) {
		result.err = errors.New("invalid recursive group selection")
		result.cancelled = session.ctx.Err() != nil
		return result
	}
	if len(saved.Keyfiles) > pcv3operation.MaxKeyfiles {
		result.err = errGroupKeyfileLimit
		return result
	}
	intent := &app.PCV3OperationIntent{Password: []byte(saved.Password), Keyfiles: saved.Keyfiles, FactorPolicy: app.PCV3FactorPolicyPassword}
	defer closePCV3Intent(intent)
	if len(intent.Keyfiles) > 0 {
		intent.FactorPolicy = app.PCV3FactorPolicyKeyfiles
		if len(intent.Password) > 0 {
			intent.FactorPolicy = app.PCV3FactorPolicyCombined
		}
		intent.KeyfileOrder = app.PCV3KeyfileOrderAny
		if saved.KeyfileOrdered {
			intent.KeyfileOrder = app.PCV3KeyfileOrderSelected
		}
	}
	factors, err := pcv3FactorsForIntent(intent)
	if err != nil {
		result.err = errGroupKeyfile
		return result
	}
	suite := pcv3operation.SuiteStandard
	if saved.Paranoid {
		suite = pcv3operation.SuiteParanoid
	}
	request := &pcv3operation.NormalGroupRequest{
		Files: selection.InputFiles, Identities: selection.InputIdentities,
		Suite: suite, PayloadBodyRS: saved.ReedSolomon, Comment: []byte(saved.Comments),
		Factors: factors, Reporter: func(status pcv3operation.Status) error {
			if a.workers.isStopping() || !a.isCurrentOperation(session) {
				return context.Canceled
			}
			if session.ctx.Err() == nil && reporter != nil {
				reportGroupProgress(reporter, status, len(report.items))
			}
			return nil
		},
	}
	group := pcv3operation.RunNormalGroup(session.ctx, request)
	a.latchPCV3CleanupResult(group.Result)
	return report.recordGroup(group, session.ctx.Err() != nil)
}

func (report *recursiveReport) recordGroup(group pcv3operation.NormalGroupResult, cancelled bool) operationResult {
	result := operationResult{report: report, pcv3: group.Result, succeeded: group.Saved}
	for index := range group.Saved {
		report.items[index].status = recursiveSaved
	}
	memberCancelled := errors.Is(group.Result, context.Canceled)
	result.cancelled = cancelled || memberCancelled
	result.completed = group.Saved == len(report.items) && group.Result.CompletionClass() == pcv3operation.CompletionClean
	if !result.completed {
		result.err = group.Result
		if group.FailedAt >= 0 {
			item := &report.items[group.FailedAt]
			item.record(result)
			switch group.Result.PublicationState() {
			case pcv3publication.StatePublishedDurable:
				item.status = recursiveSavedWithWarning
				result.succeeded++
			case pcv3publication.StatePublishedDurabilityUncertain, pcv3publication.StatePublicationIndeterminate:
				result.unverified++
			default:
				if memberCancelled && len(group.Result.Warnings()) == 0 {
					item.status = recursiveCancelled
					break
				}
				if len(group.Result.Warnings()) == 0 {
					switch {
					case group.Result.PublicationCode() == pcv3publication.CodeDestinationExists:
						item.status = recursiveOutputExists
					case group.Result.Stage() == pcv3operation.StageInputIO:
						item.status = recursiveInputFailed
					}
				}
				result.failed = 1
			}
		}
	}
	return result
}

func reportGroupProgress(reporter volume.ProgressReporter, status pcv3operation.Status, total int) {
	switch status.Code() {
	case pcv3operation.StatusPreparingInput:
		args := status.Args()
		if len(args) == 2 && total > 0 && args[0] > 0 && args[0] <= uint64(total) {
			reporter.SetStatus(recursiveProcessingStatus(int(args[0]), total)) //nolint:gosec // Bounded by total above.
			reporter.SetProgress(0, "")
		}
	case pcv3operation.StatusEncrypting:
		args := status.Args()
		if len(args) == 2 && args[1] > 0 && args[0] <= args[1] {
			reporter.SetProgress(float32(float64(args[0])/float64(args[1])), "")
		}
	case pcv3operation.StatusDerivingKey:
		reporter.SetStatus(pcv3ProgressText(status.Code()))
	}
}
