//go:build linux

package workflowpolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRecoveryReceiptBindsBothCommitsAndReviewedDigest(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "verify-staged-recovery")
	step := mustStepNamed(t, job, "Write recovery stage receipt")
	if !reflect.DeepEqual(step.Env, map[string]string{
		"SOURCE_SHA": "${{ steps.verify.outputs.source-sha }}", "CANDIDATE_DIGEST": "${{ steps.verify.outputs.candidate-digest }}",
		"RELEASE_ID": "${{ steps.verify.outputs.release-id }}",
	}) {
		t.Fatal("use only the verified original source, release and digest")
	}
	for _, invalid := range []string{"", "SOURCE_SHA", "GITHUB_SHA", "CANDIDATE_DIGEST", "RELEASE_ID", "RECOVERY"} {
		t.Run("invalid_"+invalid, func(t *testing.T) {
			dir := t.TempDir()
			digest := strings.Repeat("b", 64)
			values := map[string]string{
				"SOURCE_VERSION": "3.1", "SOURCE_SHA": releaseTestSHA, "GITHUB_SHA": strings.Repeat("f", 40),
				"CANDIDATE_DIGEST": digest, "RELEASE_ID": "42", "RECOVERY": "101:3:" + digest,
				"GITHUB_REPOSITORY": "Picocrypt-NG/Picocrypt-NG", "GITHUB_RUN_ID": "200",
				"GITHUB_RUN_ATTEMPT": "1", "RUNNER_TEMP": dir,
			}
			if invalid == "CANDIDATE_DIGEST" {
				values[invalid] = strings.Repeat("d", 64)
			} else if invalid != "" {
				values[invalid] = ""
			}
			out, err := runFullValidationBash(t, dir, step.Run, values)
			data, fileErr := os.ReadFile(filepath.Join(dir, "stage-recovery-receipt", "receipt.json"))
			if invalid != "" {
				if err == nil || !os.IsNotExist(fileErr) {
					t.Fatal("invalid recovery issued a receipt")
				}
				return
			}
			var receipt map[string]any
			if err != nil || fileErr != nil || json.Unmarshal(data, &receipt) != nil {
				t.Fatalf("recovery receipt not available: %v, %v, %s", err, fileErr, out)
			}
			want := map[string]any{
				"schema": float64(2), "mode": "stage-recovery", "repository": values["GITHUB_REPOSITORY"],
				"version": "3.1", "source_sha": releaseTestSHA, "coordinator_sha": values["GITHUB_SHA"],
				"candidate_digest": digest, "release_id": "42", "run_id": "200", "run_attempt": "1", "recovery": values["RECOVERY"],
			}
			if !reflect.DeepEqual(receipt, want) {
				t.Fatalf("unexpected recovery binding: %v", receipt)
			}
		})
	}
}

func writeOriginalStage(t *testing.T, dir, source, defect string) {
	t.Helper()
	run := map[string]any{
		"id": 101, "run_attempt": 3, "path": ".github/workflows/release.yml",
		"event": "workflow_dispatch", "head_branch": "main", "head_sha": source,
		"status": "completed", "conclusion": "failure",
		"repository": map[string]int{"id": 1000000789}, "head_repository": map[string]int{"id": 1000000789},
	}
	outcomes := map[string]string{
		"prepare": "success", "validation": "success", "verify-staged-core": "skipped",
		"verify-staged": "skipped", "result": "failure", "publish": "skipped",
	}
	for _, owner := range []string{"android", "linux", "appimage", "snapcraft", "macos", "windows", "windows-legacy"} {
		outcomes["owner-"+owner+" / stage"] = "success"
	}
	switch defect {
	case "fork":
		run["head_repository"] = map[string]int{"id": 42}
	case "other workflow":
		run["path"] = ".github/workflows/build-linux.yml"
	case "other branch":
		run["head_branch"] = "topic"
	case "wrong attempt":
		run["run_attempt"] = 4
	case "skipped validation":
		outcomes["validation"] = "skipped"
	case "owner missing":
		delete(outcomes, "owner-android / stage")
	case "owner failed":
		outcomes["owner-windows / stage"] = "failure"
	case "verification failed":
		outcomes["verify-staged"] = "failure"
	case "other failure":
		outcomes["another job"] = "failure"
	}
	var jobs []map[string]any
	for name, outcome := range outcomes {
		jobs = append(jobs, map[string]any{
			"name": name, "run_id": 101, "run_attempt": 3, "head_sha": source,
			"status": "completed", "conclusion": outcome,
		})
	}
	if defect == "job from previous attempt" {
		jobs[0]["run_attempt"] = 2
	}
	if defect == "duplicate job" {
		jobs = append(jobs, jobs[0])
	}
	writeJSONFixture(t, filepath.Join(dir, "original.json"), run)
	writeJSONFixture(t, filepath.Join(dir, "original-jobs.json"), map[string]any{"total_count": len(jobs), "jobs": jobs})
}

func TestRecoveryBindsFullDraftToOriginalStageWithoutPublishing(t *testing.T) {
	assets := completeReleaseAssets("2.19")
	draft := stagingDraftRelease()
	original := runReleaseGateWithOptions(t, "verify-staged", draft, assets, releaseGateOptions{noLocalFiles: true})
	_, rest, found := strings.Cut(original.outputs, "candidate-digest=")
	digest, _, _ := strings.Cut(rest, "\n")
	if original.err != nil || !found || len(digest) != 64 {
		t.Fatalf("original full verification: %v, %s", original.err, original.output)
	}
	for _, defect := range []string{
		"none", "fork", "other workflow", "other branch", "wrong attempt", "skipped validation",
		"owner missing", "owner failed", "verification failed", "other failure", "job from previous attempt",
		"duplicate job", "non ancestor", "unknown digest", "draft changed", "partial draft", "wrong scope",
		"already public", "invalid provenance", "changed during verification", "attempted publication",
	} {
		t.Run(defect, func(t *testing.T) {
			opts := releaseGateOptions{
				recovery: "101:3:" + digest, recoveryDefect: defect,
				noLocalFiles: true, noBody: true, driverSHA: strings.Repeat("f", 40),
			}
			releases := stagingDraftRelease()
			files := append([]releaseAssetFixture(nil), assets...)
			mode := "verify-staged"
			switch defect {
			case "non ancestor":
				opts.candidateNotInCheckout = true
			case "unknown digest":
				opts.recovery = "101:3:" + strings.Repeat("0", 64)
			case "draft changed":
				files[0].ID += 100000
			case "partial draft":
				files = files[2:]
			case "wrong scope":
				opts.releaseScope = "core"
			case "already public":
				releases[0].Draft = false
				opts.publishedBodyFromSource = true
			case "invalid provenance":
				opts.attestationFailure = files[0].Name
			case "changed during verification":
				opts.assetsAfterVerify = files[2:]
			case "attempted publication":
				mode = "strict-finalize"
			}
			result := runReleaseGateWithOptions(t, mode, releases, files, opts)
			stagingRequireReadOnly(t, result)
			if defect != "none" {
				if result.err == nil {
					t.Fatal("unexpected recovery authorization")
				}
				for _, field := range []string{"source-sha=", "candidate-digest=", "release-id="} {
					mustNotContain(t, result.outputs, field)
				}
				return
			}
			if result.err != nil {
				t.Fatalf("recover original draft: %v, %s", result.err, result.output)
			}
			stagingRequireAllVerifications(t, result)
			mustContain(t, result.outputs, "source-sha="+releaseTestSHA+"\n")
			mustContain(t, result.outputs, "candidate-digest="+digest+"\n")
			mustContain(t, result.outputs, "release-id=42\n")
		})
	}
}
