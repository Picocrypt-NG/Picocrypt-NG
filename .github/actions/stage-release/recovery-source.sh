#!/usr/bin/env bash
set -euo pipefail

fail() {
  echo "stage recovery: $1" >&2
  exit 1
}

repo=${GITHUB_REPOSITORY:?}
repository_id=${GITHUB_REPOSITORY_ID:?}
[[ $repo == Picocrypt-NG/Picocrypt-NG && $repository_id =~ ^[1-9][0-9]*$ ]] || fail 'unexpected repository'
[[ $# == 1 && $1 =~ ^([1-9][0-9]*):([1-9][0-9]*):[0-9a-f]{64}$ ]] || fail 'expected run:attempt:digest'
run_id=${BASH_REMATCH[1]}
attempt=${BASH_REMATCH[2]}
api="repos/$repo/actions/runs/$run_id/attempts/$attempt"

# Derive the source from the original trusted run, never from a caller-supplied ref.
source_sha=$(
  gh api "$api" | jq -ser --arg run "$run_id" --arg attempt "$attempt" --arg repo "$repository_id" '
    select(length == 1) | .[0] |
    select((.id | tostring) == $run and (.run_attempt | tostring) == $attempt and
      (.repository.id | tostring) == $repo and (.head_repository.id | tostring) == $repo and
      .path == ".github/workflows/release.yml" and .event == "workflow_dispatch" and
      .head_branch == "main" and (.head_sha | test("\\A[0-9a-f]{40}\\z")) and
      .status == "completed" and .conclusion == "failure") | .head_sha'
) || fail 'not a failed main coordinator attempt'

# Only recover the missing verification. A failed verification is not a skip.
gh api --paginate "$api/jobs?per_page=100" |
  jq -se --arg run "$run_id" --arg attempt "$attempt" --arg source "$source_sha" '
    .[0].total_count as $count | [.[].jobs[]] as $jobs |
    def outcome($name): [$jobs[] | select(.name == $name) | .conclusion];
    ($jobs | length) == $count and
    all($jobs[]; (.run_id | tostring) == $run and (.run_attempt | tostring) == $attempt and
      .head_sha == $source and .status == "completed" and
      (.name == "result" or .conclusion == "success" or .conclusion == "skipped")) and
    outcome("result") == ["failure"] and outcome("verify-staged") == ["skipped"] and
    outcome("verify-staged-core") == ["skipped"] and outcome("publish") == ["skipped"] and
    outcome("prepare") == ["success"] and outcome("validation") == ["success"] and
    all("linux", "macos", "snapcraft", "android", "windows", "windows-legacy", "appimage";
      outcome("owner-" + . + " / stage") == ["success"])
  ' >/dev/null || fail 'expected successful validation and all seven staged owners with only verification skipped'

printf '%s\n' "$source_sha"
