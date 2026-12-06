//go:build linux

package workflowpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A PR changing the classifier must not use that change to skip its own checks.
func TestImpactWorkflowUsesBasePolicy(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-impact.yml"), "classify")
	step := mustStepNamed(t, job, "Classify changes with the base revision's policy")
	dir := t.TempDir()
	command := exec.Command("bash", "-eu", "-c", `
git init -q
git config user.name test
git config user.email test@localhost
git config commit.gpgsign false
git config core.hooksPath /dev/null
mkdir -p .github/scripts
printf '%s\n' 'print("full")' > .github/scripts/pr-impact.py
git add .
git commit -qm base
BASE_SHA=$(git rev-parse HEAD)
export BASE_SHA
printf '%s\n' 'print("docs")' > .github/scripts/pr-impact.py
git commit -qam head
HEAD_SHA=$(git rev-parse HEAD)
GITHUB_SHA=$(git commit-tree 'HEAD^{tree}' -p "$BASE_SHA" -p "$HEAD_SHA" -m merge)
export HEAD_SHA GITHUB_SHA
`+step.Run)
	command.Dir = dir
	outputFile := filepath.Join(dir, "outputs")
	command.Env = append(os.Environ(), "EVENT_NAME=pull_request", "RUNNER_TEMP="+dir,
		"GITHUB_OUTPUT="+outputFile, "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("classify changed PR policy: %v\n%s", err, output)
	}
	output, err := os.ReadFile(outputFile)
	if err != nil || strings.TrimSpace(string(output)) != "scope=full" {
		t.Fatalf("changed policy classified its own PR: output=%q err=%v", output, err)
	}
}
