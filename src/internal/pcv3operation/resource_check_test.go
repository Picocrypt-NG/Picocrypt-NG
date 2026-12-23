package pcv3operation

import (
	"Picocrypt-NG/internal/kdfgate"
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3resource"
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
	reporter.ReportKDFWorkspaceFailure()
	result := owner.finishReportedResult(closedFailure(OutcomeOperationFailed, StageCredentialPolicy, CodeOperationFailed, DiagnosticCoreFailure))
	if result.Diagnostic() != DiagnosticResourceUnknown || result.PublicationAttempted() || result.ResourceCause() != "" {
		t.Fatal("workspace failure must not imply low physical memory or publication")
	}
}
