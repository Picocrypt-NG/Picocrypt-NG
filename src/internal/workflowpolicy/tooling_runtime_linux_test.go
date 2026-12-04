//go:build linux

package workflowpolicy

import (
	"os/exec"
	"strings"
	"testing"
)

func TestLinuxToolingStepRunsSuiteAndPropagatesFailures(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-static-checks.yml")
	step := mustStepNamed(t, mustJob(t, workflow, "static-checks"), "Test tooling integration")
	const toolingProbe = `
go() { [[ "$*" == "env GOPATH" ]] && pwd; }
mise() {
  case "$1" in
    install)
      [[ "$FAIL" != install ]] || return 7
      shift
      for tool; do
        case "$tool" in go|golangci-lint|hk) : > "installed-$tool";; *) return 8;; esac
      done ;;
    run)
      echo "tooling suite invoked"
      [[ "$*" == "run tooling:test" && ":$PATH:" == *":$PWD/bin:"* ]] || return 8
      for tool in go golangci-lint hk; do [[ -f "installed-$tool" ]] || return 8; done
      [[ "$FAIL" != run ]] ;;
    *) return 8 ;;
  esac
}
`
	for _, fail := range []string{"none", "install", "run"} {
		t.Run(fail, func(t *testing.T) {
			cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", toolingProbe+step.Run)
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"PATH=", "FAIL=" + fail}
			output, err := cmd.CombinedOutput()
			called := strings.Contains(string(output), "tooling suite invoked")
			if (err == nil) != (fail == "none") || called != (fail != "install") {
				t.Fatalf("tooling step fault=%q: suite invoked=%t, error=%v, output=%s", fail, called, err, output)
			}
		})
	}
}
