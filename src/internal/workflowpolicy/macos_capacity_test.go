package workflowpolicy

import (
	"reflect"
	"testing"
)

// Release packaging must use the same complete, memory-bounded native lane as PRs.
func TestMacOSReleaseUsesCompleteNativeLaneBeforePackaging(t *testing.T) {
	pr := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-macos.yml"), "pr-test-build-macos")
	action := mustReadCompositeActionDoc(t, ".github/actions/build-macos/action.yml")
	for _, name := range []string{"Run native file operations race tests", "Run native test suite", "Run tests"} {
		want := mustStepNamed(t, pr, name)
		want.Shell = "bash"
		want.Env = map[string]string{"CGO_ENABLED": "1"}
		if name == "Run native test suite" {
			want.Env["SHARD_INDEX"] = "0"
			want.Env["SHARD_COUNT"] = "1"
		}
		got := mustCompositeStepNamed(t, action, name)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s must preserve the complete PR native/race/CLI lane and blocking outcome: got %+v, want %+v", name, got, want)
		}
	}
	const verify = "Verify macOS binaries and linked libraries"
	wantVerify := mustStepNamed(t, pr, verify)
	wantVerify.Shell = "bash"
	if got := mustCompositeStepNamed(t, action, verify); !reflect.DeepEqual(got, wantVerify) {
		t.Fatal("both macOS lanes must check the same binaries and linked libraries")
	}
	mustContainInOrder(t, mustReadRepoFile(t, ".github/actions/build-macos/action.yml"),
		"- name: Run native file operations race tests",
		"- name: Run native test suite",
		"- name: Run tests",
		"- name: Build GUI",
		"- name: Build CLI-only (no graphics dependencies)",
		"- name: "+verify,
		"- name: Package as .app in a .dmg",
		"- name: Upload artifacts",
	)
}

func TestMacOSPRUsesOneMacRunnerForFullNativeSuiteAndPackaging(t *testing.T) {
	const path = ".github/workflows/pr-test-build-macos.yml"
	mustNotContain(t, mustReadRepoFile(t, path), "brew install")
	workflow := mustReadWorkflowDoc(t, path)
	if len(workflow.Jobs) != 4 || mustJob(t, workflow, "impact").Uses != "./.github/workflows/pr-impact.yml" {
		t.Fatal("only the shared impact check may precede the single macOS runner")
	}
	report := mustJob(t, workflow, "report")
	if report.Needs != "pr-test-build-macos" || report.RunsOn != "ubuntu-24.04" || report.If != "${{ always() && (needs.pr-test-build-macos.result == 'failure' || needs.pr-test-build-macos.result == 'cancelled') }}" {
		t.Fatal("runner-acquisition failures must be reported outside the unavailable native runner")
	}
	job := mustJob(t, workflow, "pr-test-build-macos")
	if job.Name != "Native macOS tests and packaging" || job.RunsOn != "macos-latest" || job.Env["CGO_ENABLED"] != "1" {
		t.Fatal("capacity changes must preserve native macOS ARM64 CGO execution")
	}
	if job.Env["MACOSX_DEPLOYMENT_TARGET"] != "15.0" ||
		job.Env["CGO_CFLAGS"] != "-mmacosx-version-min=15.0" ||
		job.Env["CGO_LDFLAGS"] != "-mmacosx-version-min=15.0" {
		t.Fatal("PR builds must target macOS 15.0")
	}
	if job.ContinueOnError != nil || !reflect.ValueOf(job.Strategy).IsZero() {
		t.Fatal("the required macOS job must run without a matrix or softened result")
	}
	fileops := mustStepNamed(t, job, "Run native file operations race tests")
	if fileops.Run != "cd src\ngo test -v -race -p 1 -timeout 15m ./internal/dircustody/... ./internal/fileops/...\n" ||
		fileops.If != "" || fileops.ContinueOnError != nil {
		t.Fatal("directory custody and file operations must run blocking native race tests")
	}
	mustNotContain(t, mustStepNamed(t, job, "Run tests").Run, "./internal/fileops")

	run := mustStepNamed(t, job, "Run native test suite")
	if run.Env["SHARD_INDEX"] != "0" || run.Env["SHARD_COUNT"] != "1" {
		t.Fatal("one native runner must select every dynamically discovered test parent")
	}
	if run.Run != "bash .github/scripts/test-macos-pcv3.sh \"$SHARD_INDEX\" \"$SHARD_COUNT\"" {
		t.Fatal("capacity changes must retain the existing full native discovery runner")
	}
	if run.If != "" || run.ContinueOnError != nil {
		t.Fatal("the full native suite must run by default and fail the required macOS job")
	}
}
