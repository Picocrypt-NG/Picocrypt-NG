package workflowpolicy

import (
	"os/exec"
	"reflect"
	"runtime"
	"testing"
)

// A skipped job counts as passing on GitHub. Put the required check name on
// the gate so a cancelled classifier cannot masquerade as an intentional skip.
func TestRequiredPlatformAndFormalJobsOnlySkipConfirmedNarrowPRs(t *testing.T) {
	const scopeGuard = "${{ !cancelled() && needs.impact.result != 'cancelled' && (needs.impact.result != 'success' || (needs.impact.outputs.scope != 'docs' && needs.impact.outputs.scope != 'android')) }}"
	for _, tc := range []struct{ file, work, gate, context string }{
		{"pr-test-build-macos", "pr-test-build-macos", "required", "pr-test-build-macos"},
		{"pr-test-build-windows", "pr-test-build-windows", "required", "pr-test-build-windows"},
		{"pr-test-build-windows-legacy", "pr-test-build-windows-legacy", "required", "pr-test-build-windows-legacy"},
		{"pr-test-installer-upgrade", "installer-upgrade", "required", "installer-upgrade"},
		{"verify-easycrypt-models", "go-source-contract", "required-go-source", "Go source contracts"},
		{"verify-easycrypt-models", "model-proofs", "required-models", "EasyCrypt model proofs"},
	} {
		t.Run(tc.context, func(t *testing.T) {
			doc := mustReadWorkflowDoc(t, ".github/workflows/"+tc.file+".yml")
			if !reflect.DeepEqual(doc.On.OtherEvents["pull_request"], map[string]any{"branches": []any{"main"}}) {
				t.Fatal("filtering the workflow would leave a required status pending")
			}
			impact := mustJob(t, doc, "impact")
			if impact.Uses != "./.github/workflows/pr-impact.yml" || impact.If != "${{ github.event_name == 'pull_request' }}" || impact.Needs != nil {
				t.Fatalf("expected the shared PR-only classifier, got %+v", impact)
			}
			work := mustJob(t, doc, tc.work)
			if work.Needs != "impact" || work.If != scopeGuard || work.ContinueOnError != nil {
				t.Fatal("expensive work must stop on cancellation and run on unknown impact")
			}
			for id, job := range doc.Jobs {
				name := job.Name
				if name == "" {
					name = id
				}
				if id != tc.gate && name == tc.context {
					t.Fatalf("duplicate required context on %s", id)
				}
			}
			gate := mustJob(t, doc, tc.gate)
			if gate.Name != tc.context || gate.RunsOn != "ubuntu-slim" || gate.If != "${{ always() }}" ||
				gate.ContinueOnError != nil || !reflect.DeepEqual(gate.Needs, []any{"impact", tc.work}) || len(gate.Steps) != 1 {
				t.Fatalf("required context must inspect both results without a native runner: %+v", gate)
			}
			step := gate.Steps[0]
			wantEnv := map[string]string{"EVENT": "${{ github.event_name }}", "IMPACT": "${{ needs.impact.result }}", "SCOPE": "${{ needs.impact.outputs.scope }}", "RESULT": "${{ needs." + tc.work + ".result }}"}
			if step.Shell != "bash" || step.If != "${{ always() }}" || step.ContinueOnError != nil || !reflect.DeepEqual(step.Env, wantEnv) {
				t.Fatalf("gate must receive the native job and PR classification results: %+v", step)
			}
			if runtime.GOOS == "linux" {
				checkPlatformGateDecisions(t, step.Run)
			}
		})
	}
}

func checkPlatformGateDecisions(t *testing.T, script string) {
	t.Helper()
	for _, tc := range []struct {
		event, impact, scope, result string
		pass                         bool
	}{
		{"pull_request", "success", "docs", "skipped", true},
		{"pull_request", "success", "android", "skipped", true},
		{"pull_request", "success", "full", "success", true},
		{"pull_request", "success", "full", "skipped", false},
		{"pull_request", "success", "full", "failure", false},
		{"pull_request", "success", "full", "cancelled", false},
		{"pull_request", "failure", "docs", "skipped", false},
		{"pull_request", "failure", "", "success", true},
		{"pull_request", "success", "unknown", "skipped", false},
		{"pull_request", "success", "", "success", true},
		{"pull_request", "cancelled", "docs", "skipped", false},
		{"pull_request", "cancelled", "", "success", false},
		{"workflow_dispatch", "skipped", "", "success", true},
		{"workflow_dispatch", "success", "android", "skipped", false},
		{"push", "skipped", "", "skipped", false},
	} {
		cmd := exec.Command("bash", "-eu", "-o", "pipefail", "-c", script)
		cmd.Env = []string{"EVENT=" + tc.event, "IMPACT=" + tc.impact, "SCOPE=" + tc.scope, "RESULT=" + tc.result}
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.pass {
			t.Errorf("%s/%s/%s/%s: expected pass=%t, got %v: %s", tc.event, tc.impact, tc.scope, tc.result, tc.pass, err, out)
		}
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
