package pcv3operation

import (
	"Picocrypt-NG/internal/kdfgate"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
	"Picocrypt-NG/internal/pcv3publication"
	"context"
	"testing"
	"time"
)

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
			eligible := published.recordWorkspaceReadbackFailure(checked.workspaceCleanupOnly, checked.Diagnostic(), checked.resourceCause)
			if eligible != tc.wantSplit || published.SourceDeletionAllowed() || !published.hasWarning(WarningCleanupIncomplete) {
				t.Fatalf("readback cleanup allowed split=%t, want %t with warnings and no deletion", eligible, tc.wantSplit)
			}
			published.appendWarning(WarningArchiveReadback)
			if eligible && published.ResourceCause() != WorkspaceRestartRequired {
				t.Fatal("split eligibility lost the workspace restart requirement")
			}
		})
	}
}

func TestArchiveWorkspaceFailureCannotMaskPriorCleanupFailure(t *testing.T) {
	for _, warning := range []Warning{WarningCleanupIncomplete, WarningCleanupDurabilityUncertain} {
		published := &Result{}
		published.appendWarning(warning)
		if published.recordWorkspaceReadbackFailure(true, DiagnosticResourceUnknown, pcv3resource.CauseWorkspaceRelease) {
			t.Fatal("earlier cleanup failure incorrectly allowed the split")
		}
		if !published.hasWarning(warning) || !published.hasWarning(WarningCleanupIncomplete) {
			t.Fatal("lost the independent cleanup warnings")
		}
	}
}
