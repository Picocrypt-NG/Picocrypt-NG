package workflowpolicy

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func TestProductionKDFLocalCommandsUseCompleteSharedRunner(t *testing.T) {
	var config struct {
		Tasks map[string]struct {
			Dir string
			Run any
		}
	}
	if _, err := toml.Decode(mustReadRepoFile(t, "mise.toml"), &config); err != nil {
		t.Fatal(err)
	}
	if task := config.Tasks["test:production-kdf"]; task.Dir != "" || task.Run != "bash .github/scripts/test-production-kdf.sh" {
		t.Fatalf("production-KDF task = %#v, want the complete shared runner without selectors", task)
	}
	if command := config.Tasks["tooling:test"].Run; command != "bash .github/scripts/test-go-tooling.sh" {
		t.Fatalf("tooling command = %#v, want the shared real-HK and platform-aware helper route", command)
	}
	for _, name := range []string{"tooling:fmt", "tooling:lint"} {
		command, ok := config.Tasks[name].Run.(string)
		if !ok {
			t.Fatalf("missing shared %s command", name)
		}
		if name == "tooling:fmt" {
			mustContain(t, command, ".github/scripts/production-kdf.go")
			mustContain(t, command, ".github/scripts/production-kdf_test.go")
		} else if command != "bash .github/scripts/lint-go.sh sarif tooling" {
			t.Fatalf("tooling lint command = %q, want the shared transparent SARIF wrapper", command)
		}
	}
}

func TestLinuxProductionKDFJobRunsCompleteSharedLaneAndRetainsReports(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml")
	job := mustJob(t, workflow, "production-kdf")
	if job.RunsOn != "ubuntu-24.04" || job.TimeoutMinutes != 75 || job.If != fullLinuxWork || job.Needs != "impact" || (job.ContinueOnError != nil && job.ContinueOnError != false) {
		t.Fatalf("production-KDF must run on all full-scope PRs with provisional 75m job budget: %+v", job)
	}
	for name, want := range map[string]string{
		"CGO_ENABLED": "1", "PICOCRYPT_RUN_CLI_INTEGRATION": "1",
		"GOMEMLIMIT": "2GiB", "GOMAXPROCS": "2",
	} {
		if got := job.Env[name]; got != want {
			t.Errorf("production-KDF %s = %q, want %q", name, got, want)
		}
	}
	setup := mustStepNamed(t, job, "Setup Go")
	if setup.With["go-version"] != "1.27.4" {
		t.Fatalf("production-KDF Go version = %#v", setup.With["go-version"])
	}
	prepare := mustStepNamed(t, job, "Prepare compiler temporary directory")
	if prepare.Env["GOTMPDIR"] != "${{ runner.temp }}/production-kdf-go-tmp" {
		t.Fatalf("compiler preparation path = %q", prepare.Env["GOTMPDIR"])
	}
	mustContain(t, prepare.Run, `mkdir -p "$GOTMPDIR"`)
	mustNotContain(t, prepare.Run, `mkdir -p "$PICOCRYPT_PRODUCTION_KDF_REPORT_DIR"`)
	run := mustStepNamed(t, job, "Run complete native production-KDF lane")
	for name, want := range map[string]string{
		"GOTMPDIR":                            "${{ runner.temp }}/production-kdf-go-tmp",
		"PICOCRYPT_PRODUCTION_KDF_REPORT_DIR": "${{ runner.temp }}/production-kdf-reports",
	} {
		if got := run.Env[name]; got != want {
			t.Errorf("production-KDF run %s = %q, want %q", name, got, want)
		}
	}
	if run.Run != "mise run test:production-kdf" || run.If != "" || (run.ContinueOnError != nil && run.ContinueOnError != false) {
		t.Fatalf("production-KDF must propagate the unchanged shared command result: %+v", run)
	}
	upload := mustStepNamed(t, job, "Upload production-KDF reports")
	if !strings.HasPrefix(upload.Uses, "actions/upload-artifact@") || upload.If != "${{ always() }}" || upload.With["path"] != "${{ runner.temp }}/production-kdf-reports" || upload.With["if-no-files-found"] != "error" {
		t.Fatalf("production-KDF must retain reports after success, failure or cancellation: %+v", upload)
	}
	pullRequest, ok := workflow.On.OtherEvents["pull_request"].(map[string]any)
	if !ok {
		t.Fatal("missing pull_request trigger")
	}
	for _, filter := range []string{"paths", "paths-ignore"} {
		if _, exists := pullRequest[filter]; exists {
			t.Fatalf("required Linux workflow must not use workflow-level %s", filter)
		}
	}
}

func TestLinuxAggregateBashRequiresResultsForSelectedScope(t *testing.T) {
	gate := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml"), "pr-test-build-linux")
	jobs := []string{"tests", "browser", "build", "production-kdf"}
	needs, ok := gate.Needs.([]any)
	if !ok || !slices.Equal(needs, []any{"impact", "tests", "browser", "build", "production-kdf"}) || gate.If != "${{ always() }}" || gate.ContinueOnError == true {
		t.Fatalf("aggregate must inspect classification and all workload conclusions: %+v", gate)
	}
	if gate.Env["NARROW"] != narrowLinuxScope {
		t.Fatalf("unexpected narrow scope %q", gate.Env["NARROW"])
	}
	step := mustStepNamed(t, gate, "Require all Linux matrix jobs to pass")
	if step.If != "${{ always() }}" || step.Shell != "bash" || step.ContinueOnError == true {
		t.Fatalf("aggregate must inspect conclusions even after a failure: %+v", step)
	}
	vars := []string{"NATIVE_RESULT", "BROWSER_RESULT", "BUILD_RESULT", "PRODUCTION_KDF_RESULT"}
	for i, job := range jobs {
		if step.Env[vars[i]] != "${{ needs."+job+".result }}" {
			t.Fatalf("aggregate lost result for %q", job)
		}
	}
	// The production Bash gate may accept skipped workloads only on a known narrow scope.
	for _, narrow := range []bool{false, true} {
		want := "success"
		if narrow {
			want = "skipped"
		}
		for _, variable := range vars {
			for _, status := range []string{"success", "failure", "skipped", "neutral", "cancelled", "timed_out", "", "unknown"} {
				cmd := exec.Command("bash", "-euo", "pipefail", "-c", step.Run)
				cmd.Env = []string{fmt.Sprintf("NARROW=%t", narrow)}
				for _, v := range vars {
					value := want
					if v == variable {
						value = status
					}
					cmd.Env = append(cmd.Env, v+"="+value)
				}
				output, err := cmd.CombinedOutput()
				if (err == nil) != (status == want) {
					t.Fatalf("narrow=%v %s=%q want %q: %v\n%s", narrow, variable, status, want, err, output)
				}
			}
		}
	}
	for _, name := range []string{"Check out narrow PR", "Setup Go for repository checks", "Test repository contracts"} {
		s := mustStepNamed(t, gate, name)
		if s.If != "env.NARROW == 'true'" || s.ContinueOnError == true {
			t.Fatalf("narrow check %q must block on failure", name)
		}
	}
	contracts := mustStepNamed(t, gate, "Test repository contracts")
	if contracts.WorkingDirectory != "src" || contracts.Run != "go test -count=1 -p 1 -timeout 15m ./internal/workflowpolicy ./internal/distmeta" {
		t.Fatal("narrow PRs must still exercise the repository contracts")
	}
}

const (
	narrowLinuxScope = "${{ needs.impact.result == 'success' && (needs.impact.outputs.scope == 'docs' || needs.impact.outputs.scope == 'android') }}"
	fullLinuxWork    = "${{ !cancelled() && (needs.impact.result != 'success' || (needs.impact.outputs.scope != 'docs' && needs.impact.outputs.scope != 'android')) }}"
)

func TestStaticChecksEnforceProductionKDFHelperQuality(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-static-checks.yml"), "static-checks")
	for _, name := range []string{"fmt", "lint"} {
		step := mustStepNamed(t, job, "Check Go tooling "+name)
		if step.Run != "mise run tooling:"+name || step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) {
			t.Fatalf("Go tooling %s must use the same required shared check as local tooling: %+v", name, step)
		}
	}
}
