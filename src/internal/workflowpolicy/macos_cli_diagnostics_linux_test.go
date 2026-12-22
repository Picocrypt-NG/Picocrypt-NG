package workflowpolicy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMacOSCLIContractFailsIfAnySelectedTestFailsOrNeverRuns(t *testing.T) {
	script := filepath.Join(repoRoot(t), ".github/scripts/test-macos-cli-contract.sh")
	const source = "TestCLIInputContract/tmp-named_source_round_trips_with_compression"
	const directory = "TestCLIInputContract/tmp-named_directory_round_trips"
	for _, defect := range []string{"none", "failure-full", "failure-source", "missing-directory", "late-failure-full", "missing-pipeline", "failure-pipeline"} {
		t.Run(defect, func(t *testing.T) {
			dir := t.TempDir()
			stub := `#!/bin/bash
set -eu
[[ $PICOCRYPT_TEST_CLI_ZIP_TRACE == 1 && $1 == test && $2 == -v && $3 == -count=1 &&
   $4 == -p && $5 == 1 && $6 == -timeout && $7 == 15m && $8 == -run && ${10} == ./internal/cli/... ]]
case "$9" in
  '^TestCLIInputContract$') group=full; cases=("$SOURCE" "$DIRECTORY") ;;
  '^TestCLIInputContract$/^tmp-named_source_round_trips_with_compression$') group=source; cases=("$SOURCE");;
  '^TestCLIInputContract$/^tmp-named_directory_round_trips$') group=directory; cases=("$DIRECTORY");;
  '^TestCLIIntegration$/^stdin_stdout$/^stdin_to_stdout_full_pipeline$')
    [[ $PICOCRYPT_RUN_CLI_INTEGRATION == 1 ]]
    group=pipeline; cases=(TestCLIIntegration/stdin_stdout/stdin_to_stdout_full_pipeline) ;;
  *) exit 2 ;;
esac
echo "$group" >> "$CALLS"
[[ "$DEFECT" != "failure-$group" ]] || exit 1
[[ "$DEFECT" != "missing-$group" ]] || exit 0
for name in "${cases[@]}"; do echo "    --- PASS: $name (0.01s)"; done
[[ "$DEFECT" != "late-failure-$group" ]] || exit 1
`
			if err := os.WriteFile(filepath.Join(dir, "go"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			calls := filepath.Join(dir, "calls")
			cmd := exec.Command("bash", script)
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CALLS="+calls, "DEFECT="+defect, "SOURCE="+source, "DIRECTORY="+directory)
			if output, err := cmd.CombinedOutput(); (err == nil) != (defect == "none") {
				t.Fatalf("diagnostic run with %s: %v\n%s", defect, err, output)
			}
			data, err := os.ReadFile(calls)
			if err != nil || strings.TrimSpace(string(data)) != "full\nsource\ndirectory\npipeline" {
				t.Fatalf("selected executions: %q, err=%v", data, err)
			}
		})
	}
}
