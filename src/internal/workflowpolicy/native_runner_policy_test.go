package workflowpolicy

import (
	"reflect"
	"testing"
)

// Required contexts must be emitted for every PR. Only successful, recognized
// narrow classifications may skip work. Manual and push runs skip classification
// and retain full verification. Superseded work with a completed classifier
// can be cancelled normally.
func TestRequiredPlatformAndFormalJobsOnlySkipConfirmedNarrowPRs(t *testing.T) {
	const scopeGuard = "${{ (!cancelled() || needs.impact.result == 'cancelled') && (needs.impact.result != 'success' || (needs.impact.outputs.scope != 'docs' && needs.impact.outputs.scope != 'android')) }}"
	for _, workflow := range []struct {
		file string
		jobs []string
	}{
		{"pr-test-build-macos", []string{"pr-test-build-macos"}},
		{"pr-test-build-windows", []string{"pr-test-build-windows"}},
		{"pr-test-build-windows-legacy", []string{"pr-test-build-windows-legacy"}},
		{"pr-test-installer-upgrade", []string{"installer-upgrade"}},
		{"verify-easycrypt-models", []string{"go-source-contract", "model-proofs"}},
	} {
		t.Run(workflow.file, func(t *testing.T) {
			doc := mustReadWorkflowDoc(t, ".github/workflows/"+workflow.file+".yml")
			if !reflect.DeepEqual(doc.On.OtherEvents["pull_request"], map[string]any{"branches": []any{"main"}}) {
				t.Fatal("path filtering the workflow would leave a required status pending")
			}
			impact := mustJob(t, doc, "impact")
			if impact.Uses != "./.github/workflows/pr-impact.yml" || impact.If != "${{ github.event_name == 'pull_request' }}" || impact.Needs != nil {
				t.Fatalf("expected the shared PR-only classifier, got %+v", impact)
			}
			for _, id := range workflow.jobs {
				job := mustJob(t, doc, id)
				if job.Needs != "impact" || job.If != scopeGuard || job.ContinueOnError != nil {
					t.Fatalf("%s must run on unknown or failed classifications and propagate errors", id)
				}
				if workflow.file != "verify-easycrypt-models" && job.Name != "" && job.Name != id {
					t.Fatalf("changed required check name for %s: %q", id, job.Name)
				}
			}
		})
	}
}

// This is CI policy coverage: positive native resource tests must run with
// genuine OS facts outside the runner job, using the selected toolchain.
func TestWindowsPRWorkflowsSelectNativeJobCheckedSerialTests(t *testing.T) {
	for _, test := range []struct {
		path, job, toolchain, arguments string
	}{
		{
			path: ".github/workflows/pr-test-build-windows.yml", job: "pr-test-build-windows",
			toolchain: "-GoExecutable (Get-Command go -CommandType Application | Select-Object -First 1).Source",
			arguments: "@('test', '-v', '-p', '1', '-tags', 'migrated_fynedo', '-timeout', '15m', './...')",
		},
		{
			path: ".github/workflows/build-windows.yml", job: "build",
			toolchain: "-GoExecutable (Get-Command go -CommandType Application | Select-Object -First 1).Source",
			arguments: "@('test', '-v', '-p', '1', '-tags', 'migrated_fynedo', '-timeout', '15m', './...')",
		},
		{
			path: ".github/workflows/pr-test-build-windows-legacy.yml", job: "pr-test-build-windows-legacy",
			toolchain: "-GoExecutable 'C:\\go-legacy\\go\\bin\\go.exe'",
			arguments: "@('test', '-v', '-count=1', '-p', '1', '-timeout', '15m', './internal/cli', './internal/fileops', './internal/volume', './internal/pcv3publication')",
		},
	} {
		t.Run(test.path, func(t *testing.T) {
			job := windowsBuildPolicyJob(t, test.path, test.job)
			controls := mustStepNamed(t, job, "Verify native test launcher controls")
			if controls.Shell != "pwsh" || controls.If != "" || controls.ContinueOnError != nil {
				t.Fatal("launcher exit/timeout safety controls must fail CI on errors")
			}
			mustContain(t, controls.Run, "& .github/scripts/test-windows-native-tests.ps1")
			mustContainInOrder(t, windowsBuildPolicyContent(t, test.path), "name: Verify native test launcher controls", "name: Run tests")
			step := mustStepNamed(t, job, "Run tests")
			if step.Shell != "pwsh" || step.If != "" || step.ContinueOnError != nil {
				t.Fatalf("native tests require pwsh and a failing CI step on errors: %+v", step)
			}
			mustContain(t, step.Run, "& .github/scripts/run-windows-native-tests.ps1")
			mustContain(t, step.Run, test.toolchain)
			mustContain(t, step.Run, "-GoArguments "+test.arguments)
			if step.Env["PICOCRYPT_RUN_CLI_INTEGRATION"] != "1" {
				t.Fatal("native runner must retain actual CLI integration coverage")
			}
		})
	}
}
