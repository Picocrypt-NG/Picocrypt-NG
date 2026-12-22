#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../../src"
export PICOCRYPT_TEST_CLI_ZIP_TRACE=1

# Preserve the original suite's position after the preceding native tests.
# A later isolated success must never mask a failure in the full suite.
parent=TestCLIInputContract
source_case=tmp-named_source_round_trips_with_compression
directory_case=tmp-named_directory_round_trips
failed=0
for group in full "$source_case" "$directory_case" pipeline; do
  selector="^${parent}$"
  first="$parent/$source_case"
  second="$parent/$directory_case"
  if [[ $group == pipeline ]]; then
    export PICOCRYPT_RUN_CLI_INTEGRATION=1
    selector='^TestCLIIntegration$/^stdin_stdout$/^stdin_to_stdout_full_pipeline$'
    first=TestCLIIntegration/stdin_stdout/stdin_to_stdout_full_pipeline
    second=""
  elif [[ $group != full ]]; then
    selector+="/^${group}$"
    first="$parent/$group"
    second=""
  fi
  echo "::group::CLI contract: $selector"
  # A Go selector with no matching subtest can exit successfully. Require
  # actual PASS events for both fixtures, including during the full suite.
  if ! go test -v -count=1 -p 1 -timeout 15m -run "$selector" ./internal/cli/... |
    awk -v first="$first" -v second="$second" '
      { print }
      $1 == "---" && $2 == "PASS:" {
        if ($3 == first) saw_first = 1
        if ($3 == second) saw_second = 1
      }
      END {
        if (!saw_first || (second != "" && !saw_second)) {
          print "Required CLI subtest did not pass: " first, second
          exit 1
        }
      }'; then
    failed=1
  fi
  echo "::endgroup::"
done
exit "$failed"
