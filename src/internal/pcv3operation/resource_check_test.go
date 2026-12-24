package pcv3operation

import (
	"Picocrypt-NG/internal/argon2"
	"Picocrypt-NG/internal/kdfgate"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestLegacyCancellationPreservesObservedReleaseFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := AdmitLegacyKDF(ctx); !errors.Is(err, context.Canceled) || MemoryRequiresRestart(err) {
		t.Fatalf("ordinary cancellation before admission = %v", err)
	}
	err := legacyAdmissionResult(context.Canceled, pcv3credential.KDFAdmissionDeniedUnknown, pcv3resource.CauseWorkspaceRelease, nil)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, argon2.ErrWorkspaceRelease) || !MemoryRequiresRestart(err) {
		t.Fatal("cancellation lost an observed restart requirement")
	}
}

func TestArchiveRefusalPreservesFailedProbeWithoutReportingFileCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := errors.Join(context.Canceled, pcv3resource.ErrProbeRelease)
	result := archiveWorkingMemoryRefusal(ctx, err, false)
	if !MemoryRequiresRestart(err) || result.ResourceCause() != WorkspaceRestartRequired ||
		result.Diagnostic() != DiagnosticCancellation || result.PublicationAttempted() ||
		result.SourceDeletionAllowed() || len(result.Warnings()) != 0 {
		t.Fatal("a cancelled memory probe must require restart without implying file publication or failed file cleanup")
	}
}

func TestLateArchiveProbeFailureSurvivesClosedResults(t *testing.T) {
	// The ZIP admission can fail after KDF success, when the lower layer
	// returns only a closed resource refusal or cancellation to the owner.
	previous := probeReleaseFailed
	probeReleaseFailed = func() bool { return true }
	t.Cleanup(func() { probeReleaseFailed = previous })
	result := closedFailure(OutcomeOperationFailed, StageResourceBudget, CodeOperationFailed, DiagnosticResourceLimit)
	result = finalizeOperationResult(t.Context(), result, &operationOwner{}, nil, nil, nil)
	if result.ResourceCause() != WorkspaceRestartRequired || result.SourceDeletionAllowed() ||
		result.PublicationAttempted() || len(result.Warnings()) != 0 {
		t.Fatal("late ZIP probe failure lost restart or changed the file cleanup result")
	}
	source, err := os.CreateTemp(t.TempDir(), "volume")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report := VerifyD1(ctx, &D1VerifyRequest{Source: source, Factors: &FactorRequest{}})
	if report.ResourceCause() != WorkspaceRestartRequired || report.Diagnostic() != DiagnosticCancellation ||
		report.Verified() || report.CleanupIncomplete() {
		t.Fatal("D1 terminal report did not preserve the process restart requirement")
	}
	if invalid := VerifyD1(t.Context(), nil); invalid.ResourceCause() != "" {
		t.Fatal("unrelated invalid request was mislabeled as a resource refusal")
	}
}

func TestCancelledReadPreservesObservedReleaseFailure(t *testing.T) {
	owner := &operationOwner{}
	reportingAdmitter{owner: owner}.ReportKDFWorkspaceFailure(true)
	result := closedFailure(OutcomeOperationFailed, StageCancellation, CodeOperationFailed, DiagnosticCancellation)
	result = finalizeOperationResult(t.Context(), result, owner, nil, nil, nil)
	if result.Diagnostic() != DiagnosticCancellation || result.ResourceCause() != WorkspaceRestartRequired ||
		!result.hasWarning(WarningCleanupIncomplete) || result.PublicationAttempted() {
		t.Fatal("cancellation must keep the restart requirement and the cleanup warning")
	}
}

func TestResourceRecheckWaitsForTheProcessKDFLease(t *testing.T) {
	release, err := kdfgate.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if diagnostic, cause := CheckResources(ctx); diagnostic != DiagnosticResourceBusy || cause != "" {
		t.Fatalf("recheck during another derivation = %v, %q; want busy without an observation", diagnostic, cause)
	}
}

func TestResourceRefusalReportsOnlyTheBoundedCause(t *testing.T) {
	owner := &operationOwner{
		resourceDiagnostic: DiagnosticResourceUnknown,
		resourceCause:      pcv3resource.CauseWindowsJobLimits,
	}
	refused := owner.finishReportedResult(closedFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed, DiagnosticCoreFailure))
	if refused.Diagnostic() != DiagnosticResourceUnknown || refused.ResourceCause() != "windows-job-limits-unverified" ||
		refused.PublicationAttempted() {
		t.Fatal("admission refusal lost its cause or claimed publication")
	}
}

func TestWorkspaceFailureAfterAdmissionReportsResourceRefusal(t *testing.T) {
	owner := &operationOwner{}
	reporter := reportingAdmitter{owner: owner}
	reporter.ReportKDFWorkspaceFailure(false)
	result := owner.finishReportedResult(closedFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed, DiagnosticCoreFailure))
	if result.Diagnostic() != DiagnosticResourceUnknown || result.PublicationAttempted() || result.ResourceCause() != "" {
		t.Fatal("workspace failure must not imply low physical memory or publication")
	}
}

func TestWorkspaceReleaseFailureRequiresRestartAndCleanupWarning(t *testing.T) {
	owner := &operationOwner{}
	reportingAdmitter{owner: owner}.ReportKDFWorkspaceFailure(true)
	result := owner.finishReportedResult(closedFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed, DiagnosticCoreFailure))
	result = finalizeOperationResult(t.Context(), result, owner, nil, nil, nil)
	if result.Diagnostic() != DiagnosticResourceUnknown || result.ResourceCause() != "workspace-release-unconfirmed-restart-required" ||
		!result.hasWarning(WarningCleanupIncomplete) || result.PublicationAttempted() {
		t.Fatal("unconfirmed release must retain both the restart cause and independent cleanup warning")
	}
}

func TestArchiveReadbackAllowsSplitOnlyForIsolatedWorkspaceReleaseFailure(t *testing.T) {
	for _, tc := range []struct {
		name                string
		release, closeError bool
		wantSplit           bool
	}{
		{"wiped reservation only", true, false, true},
		{"reservation and failed input close", true, true, false},
		{"allocation denial and failed input close", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner := &operationOwner{}
			if tc.closeError {
				owner.source = newOperationEmptySource(t)
				if err := owner.source.Close(); err != nil {
					t.Fatal(err)
				}
			}
			reportingAdmitter{owner: owner}.ReportKDFWorkspaceFailure(tc.release)
			checked := owner.finishReportedResult(closedFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed, DiagnosticCoreFailure))
			checked = finalizeOperationResult(t.Context(), checked, owner, nil, nil, nil)
			if !checked.hasWarning(WarningCleanupIncomplete) {
				t.Fatal("readback lost the cleanup warning")
			}
			published := newResult(resultData{
				outcome:              OutcomeSuccess,
				code:                 CodeSuccess,
				publicationAttempted: true,
				publicationState:     pcv3publication.StatePublishedDurable,
				publicationCode:      pcv3publication.CodePublishedDurable,
			})
			published.writeOutput, published.writeLifecycleComplete = true, true
			if !published.SourceDeletionAllowed() {
				t.Fatal("clean durable fixture must initially allow source deletion")
			}
			eligible := published.recordReadbackCleanup(true, checked.workspaceCleanupOnly, checked.Diagnostic(), checked.resourceCause)
			if eligible != tc.wantSplit || published.SourceDeletionAllowed() || !published.hasWarning(WarningCleanupIncomplete) {
				t.Fatalf("readback cleanup allowed split=%t, want %t with warnings and no deletion", eligible, tc.wantSplit)
			}
			published.appendWarning(WarningArchiveReadback)
			if tc.release && published.ResourceCause() != WorkspaceRestartRequired {
				t.Fatal("split eligibility lost the workspace restart requirement")
			}
		})
	}
}

func TestD1ArchiveReadbackCannotTreatCleanupFailureAsKDFRefusal(t *testing.T) {
	checked := D1VerifyReport{
		outcome: OutcomeSuccess, front: D1CheckPassed, tail: D1CheckPassed,
		pair: D1CheckPassed, payload: D1CheckPassed, registry: D1CheckPassed,
	}
	if !checked.Verified() {
		t.Fatal("clean D1 archive readback must verify")
	}
	checked.cleanupIncomplete = true
	if checked.Verified() {
		t.Fatal("authentication alone cannot confirm a clean D1 readback")
	}
	published := &Result{}
	if published.recordReadbackCleanup(checked.CleanupIncomplete(), checked.workspaceCleanupOnly, checked.Diagnostic(), checked.resourceCause) ||
		!published.hasWarning(WarningCleanupIncomplete) {
		t.Fatal("D1 cleanup failure must block the split fallback and retain its warning")
	}
}

func TestArchiveWorkspaceFailureCannotMaskPriorCleanupFailure(t *testing.T) {
	for _, warning := range []Warning{WarningCleanupIncomplete, WarningCleanupDurabilityUncertain} {
		published := &Result{}
		published.appendWarning(warning)
		if published.recordReadbackCleanup(true, true, DiagnosticResourceUnknown, pcv3resource.CauseWorkspaceRelease) {
			t.Fatal("earlier cleanup failure incorrectly allowed the split")
		}
		if !published.hasWarning(warning) || !published.hasWarning(WarningCleanupIncomplete) {
			t.Fatal("lost the independent cleanup warnings")
		}
		published.appendWarning(WarningArchiveReadback)
		if published.ResourceCause() != WorkspaceRestartRequired {
			t.Fatal("refusing the split must preserve the workspace restart requirement")
		}
	}
}

func TestArchiveReadbackRefusedBeforeAllocationRetainsRestartCause(t *testing.T) {
	for _, priorFailure := range []bool{false, true} {
		published := &Result{}
		if priorFailure {
			published.WithCleanupWarning()
		}
		eligible := published.recordReadbackCleanup(false, false, DiagnosticResourceUnknown, pcv3resource.CauseWorkspaceRelease)
		published.appendWarning(WarningArchiveReadback)
		if published.ResourceCause() != WorkspaceRestartRequired || eligible == priorFailure ||
			published.hasWarning(WarningCleanupIncomplete) != priorFailure {
			t.Fatal("prior release failure lost its cause or invented a cleanup failure on this readback")
		}
	}
}
