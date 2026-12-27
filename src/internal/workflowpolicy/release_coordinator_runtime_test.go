//go:build linux

package workflowpolicy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// These execute coordinator guards and reporting against fixture inputs, without
// hosted jobs, production credentials, signing, or release API writes.
func TestReleaseCoordinatorPrepareRejectsUntrustedProductionModes(t *testing.T) {
	step := mustStepNamed(t, mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "prepare"), "Bind source and canonical manifest")
	source := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name, mode, defect string
		accept             bool
	}{
		{"validation on review ref", "validation", "review", true},
		{"stage on main", "stage", "", true},
		{"recover reviewed draft on main", "recover", "", true},
		{"recovery from review ref", "recover", "review", false},
		{"recovery with missing evidence", "recover", "no recovery", false},
		{"recovery with extra input line", "recover", "bad recovery", false},
		{"recovery cannot authorize publication", "recover", "unexpected receipt", false},
		{"publication cannot accept a recovery request", "publish", "extra recovery", false},
		{"validation cannot use production evidence", "validation", "extra recovery", false},
		{"stage cannot substitute previous evidence", "stage", "extra recovery", false},
		{"verify ready groups on main", "ready", "", true},
		{"verify ready groups on review ref", "ready", "review", false},
		{"ready cannot authorize publication", "ready", "unexpected receipt", false},
		{"append one approved group", "append", "", true},
		{"append requires receipt", "append", "missing receipt", false},
		{"append requires explicit owner", "append", "no owner", false},
		{"append rejects unknown owner", "append", "unknown owner", false},
		{"append rejects wrong branch", "append", "review", false},
		{"publish cannot request an addition", "publish", "extra owner", false},
		{"publish on main", "publish", "", true},
		{"unsupported mode", "other", "", false},
		{"stage on review ref", "stage", "review", false},
		{"publish on review ref", "publish", "review", false},
		{"foreign repository", "stage", "repository", false},
		{"push event", "publish", "event", false},
		{"wrong caller", "stage", "workflow", false},
		{"different workflow source", "publish", "workflow source", false},
		{"different checkout", "stage", "checkout", false},
		{"validation different checkout", "validation", "checkout", false},
		{"publish lacks stage receipt", "publish", "missing receipt", false},
		{"publish rejects a nonnumeric receipt ID", "publish", "wrong receipt", false},
		{"stage cannot select an earlier receipt", "stage", "unexpected receipt", false},
		{"validation cannot select a stage receipt", "validation", "unexpected receipt", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			manifestDir := filepath.Join(dir, ".github", "actions", "stage-release")
			for _, path := range []string{bin, manifestDir} {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("3.0\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/usr/bin/env bash\n[[ $* == 'rev-parse HEAD' ]]\nprintf '%s\\n' \"$CHECKOUT_SHA\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(manifestDir, "release-manifest.sh"), []byte(mustReadWorkflow(t, ".github/actions/stage-release/release-manifest.sh")), 0o600); err != nil {
				t.Fatal(err)
			}
			outputPath := filepath.Join(dir, "output")
			env := map[string]string{
				"PATH": bin + ":/usr/bin:/bin", "MODE": tc.mode, "SOURCE_SHA": source, "CHECKOUT_SHA": source,
				"GITHUB_REPOSITORY": "Picocrypt-NG/Picocrypt-NG", "GITHUB_REF": "refs/heads/main",
				"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_WORKFLOW_REF": "Picocrypt-NG/Picocrypt-NG/.github/workflows/release.yml@refs/heads/main",
				"GITHUB_WORKFLOW_SHA": source, "GITHUB_OUTPUT": outputPath,
				"STAGE_RECEIPT_ID": "",
			}
			if tc.mode == "publish" || tc.mode == "append" {
				env["STAGE_RECEIPT_ID"] = "1234"
			}
			if tc.mode == "append" {
				env["PLATFORM"] = "android"
			}
			if tc.mode == "recover" || tc.defect == "extra recovery" {
				env["RECOVERY"] = "101:3:" + strings.Repeat("c", 64)
			}
			switch tc.defect {
			case "no recovery":
				env["RECOVERY"] = ""
			case "bad recovery":
				env["RECOVERY"] += "\nsource-sha=other"
			case "no owner":
				env["PLATFORM"] = "none"
			case "unknown owner":
				env["PLATFORM"] = "android,windows"
			case "extra owner":
				env["PLATFORM"] = "linux"
			case "review":
				env["GITHUB_REF"] = "refs/pull/312/merge"
				env["GITHUB_WORKFLOW_REF"] = "Picocrypt-NG/Picocrypt-NG/.github/workflows/release.yml@refs/pull/312/merge"
			case "repository":
				env["GITHUB_REPOSITORY"] = "fork/Picocrypt-NG"
			case "event":
				env["GITHUB_EVENT_NAME"] = "push"
			case "workflow":
				env["GITHUB_WORKFLOW_REF"] = "Picocrypt-NG/Picocrypt-NG/.github/workflows/build-linux.yml@refs/heads/main"
			case "workflow source":
				env["GITHUB_WORKFLOW_SHA"] = strings.Repeat("b", 40)
			case "checkout":
				env["CHECKOUT_SHA"] = strings.Repeat("b", 40)
			case "missing receipt":
				env["STAGE_RECEIPT_ID"] = ""
			case "wrong receipt":
				env["STAGE_RECEIPT_ID"] = "../1234"
			case "unexpected receipt":
				env["STAGE_RECEIPT_ID"] = "1234"
			}
			output, err := runFullValidationBash(t, dir, step.Run, env)
			if (err == nil) != tc.accept {
				t.Fatalf("guard returned %v: %s", err, output)
			}
			if !tc.accept {
				if _, err := os.Lstat(outputPath); !os.IsNotExist(err) {
					t.Fatalf("untrusted request emitted prepared outputs: %v", err)
				}
				return
			}
			manifest, err := runFullValidationBash(t, repoRoot(t), `bash .github/actions/stage-release/release-manifest.sh 3.0`, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := fmt.Sprintf("source-sha=%s\nversion=3.0\nmanifest-digest=%x\n", source, sha256.Sum256(manifest))
			got, err := os.ReadFile(outputPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Fatalf("source/version/full canonical digest not bound: %q", got)
			}
		})
	}
}

func TestReleaseCoordinatorAppendRequiresMatchingReadyReceipt(t *testing.T) {
	w := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	step := mustStepNamed(t, mustJob(t, w, "resolve-stage"), "Bind addition to the selected owner and verified public inventory")
	if step.If != "${{ inputs.mode == 'append' }}" || step.Env["SCOPE"] != "${{ steps.receipt.outputs.release-scope }}" ||
		step.Env["DIGEST"] != "${{ steps.receipt.outputs.candidate-digest }}" || step.Env["SOURCE_SHA"] != "${{ steps.receipt.outputs.source-sha }}" ||
		step.Env["RELEASE_ID"] != "${{ steps.receipt.outputs.release-id }}" || step.Env["PLATFORM"] != "${{ inputs.platform }}" {
		t.Fatal("addition must use the operator selection and the authenticated receipt fields only")
	}
	sha, digest := strings.Repeat("a", 40), strings.Repeat("b", 64)
	for _, tc := range []struct{ field, value string }{
		{"", ""},
		{"SCOPE", "core"},
		{"SCOPE", "full"},
		{"SOURCE_SHA", strings.Repeat("c", 40)},
		{"RELEASE_ID", "0"},
		{"DIGEST", "bad"},
	} {
		dir := t.TempDir()
		env := map[string]string{
			"PLATFORM": "windows-legacy", "SCOPE": "ready", "SOURCE_SHA": sha, "GITHUB_SHA": sha,
			"RELEASE_ID": "42", "DIGEST": digest, "GITHUB_OUTPUT": filepath.Join(dir, "output"),
		}
		if tc.field != "" {
			env[tc.field] = tc.value
		}
		out, err := runFullValidationBash(t, dir, step.Run, env)
		got, readErr := os.ReadFile(env["GITHUB_OUTPUT"])
		if tc.field == "" {
			if err != nil || readErr != nil || string(got) != "approval=windows-legacy:42:"+digest+"\n" {
				t.Fatalf("valid approval not bound: %v %v %s", err, readErr, out)
			}
		} else if err == nil || !os.IsNotExist(readErr) {
			t.Fatalf("invalid %s could authorize attachment", tc.field)
		}
	}
}

func TestReleaseCoordinatorReadyGuardIsolatesSelectedOwner(t *testing.T) {
	w := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	job := mustJob(t, w, "verify-staged-ready")
	if job.If != "${{ !cancelled() && (inputs.mode == 'ready' || inputs.mode == 'append') }}" ||
		job.Environment != "release" || !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "write", "attestations": "read"}) {
		t.Fatal("only manual ready or append dispatches may verify an independent platform set")
	}
	verify := mustStepNamed(t, job, "Verify staged ready candidate")
	if verify.Env["RELEASE_SCOPE"] != "ready" || verify.Env["RELEASE_APPEND_APPROVAL"] != "${{ needs.resolve-stage.outputs.append-approval }}" ||
		verify.Run != `bash .github/actions/stage-release/release-gate.sh verify-staged "$SOURCE_VERSION"` {
		t.Fatal("ready receipt must verify the live inventory, including the requested addition")
	}
	check := mustStepNamed(t, job, "Require only the requested operation")
	if job.Steps[0].Name != check.Name || check.If != "" || verify.If != "" || verify.ID != "verify" {
		t.Fatal("the selected owner and remote contents must both be verified before producing a receipt")
	}
	for _, owner := range []string{"linux", "macos", "snapcraft", "android", "windows", "windows-legacy", "appimage"} {
		mustContain(t, check.Env["OWNERS"], `{"name":"`+owner+`","result":"${{ needs.owner-`+owner+`.result }}","staged":"${{ needs.owner-`+owner+`.outputs.staged }}"}`)
	}
	write := mustStepNamed(t, job, "Write ready stage receipt")
	upload := mustStepNamed(t, job, "Upload ready stage receipt")
	if write.Env["CANDIDATE_DIGEST"] != "${{ steps.verify.outputs.candidate-digest }}" ||
		write.Env["RELEASE_ID"] != "${{ steps.verify.outputs.release-id }}" ||
		upload.With["name"] != "release-stage-ready-receipt-attempt-${{ github.run_attempt }}" ||
		upload.With["path"] != "${{ runner.temp }}/stage-ready-receipt/receipt.json" ||
		upload.With["overwrite"] != false || upload.With["if-no-files-found"] != "error" {
		t.Fatal("ready receipt must retain the exact approved inventory from this attempt")
	}
	for _, tc := range []struct {
		mode, owner, result, staged string
		accept                      bool
	}{
		{"ready", "android", "skipped", "", true},
		{"ready", "android", "success", "true", false},
		{"append", "android", "success", "true", true},
		{"append", "windows", "success", "true", false},
		{"append", "android", "failure", "true", false},
		{"append", "android", "success", "false", false},
		{"append", "android", "skipped", "", false},
	} {
		results := []map[string]string{}
		for _, owner := range releaseCoordinatorOwnerResults() {
			name := strings.TrimSuffix(strings.TrimPrefix(owner["owner"].(string), "build-"), ".yml")
			entry := map[string]string{"name": name, "result": "skipped", "staged": ""}
			if name == tc.owner {
				entry["result"], entry["staged"] = tc.result, tc.staged
			}
			results = append(results, entry)
		}
		encoded, err := json.Marshal(results)
		if err != nil {
			t.Fatal(err)
		}
		env := map[string]string{
			"MODE": tc.mode, "PLATFORM": "android", "OWNERS": string(encoded),
			"PREPARED": "success", "RESOLVED": "skipped", "APPROVAL": "",
		}
		if tc.mode == "append" {
			env["RESOLVED"], env["APPROVAL"] = "success", "android:42:"+strings.Repeat("b", 64)
		}
		if out, err := runFullValidationBash(t, t.TempDir(), check.Run, env); (err == nil) != tc.accept {
			t.Fatalf("%+v: %v %s", tc, err, out)
		}
	}
}

func TestReleaseCoordinatorStageGuardRequiresEveryStagedOwner(t *testing.T) {
	step := mustStepNamed(t, mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "verify-staged"), "Require every staged owner")
	for _, defect := range []string{"none", "publish mode", "validation mode", "failed owner", "skipped owner", "unstaged owner", "missing owner", "duplicate owner", "unknown owner"} {
		t.Run(defect, func(t *testing.T) {
			owners := releaseCoordinatorOwnerResults()
			mode := "stage"
			switch defect {
			case "publish mode":
				mode = "publish"
			case "validation mode":
				mode = "validation"
			case "failed owner":
				owners[0]["result"] = "failure"
			case "skipped owner":
				owners[0]["result"] = "skipped"
			case "unstaged owner":
				owners[0]["staged"] = "false"
			case "missing owner":
				owners = owners[1:]
			case "duplicate owner":
				owners[0]["owner"] = owners[1]["owner"]
			case "unknown owner":
				owners[0]["owner"] = "build-other.yml"
			}
			data, err := json.Marshal(owners)
			if err != nil {
				t.Fatal(err)
			}
			output, err := runFullValidationBash(t, t.TempDir(), step.Run, map[string]string{"MODE": mode, "OWNER_RESULTS_JSON": string(data)})
			if (err == nil) != (defect == "none") {
				t.Fatalf("guard returned %v: %s", err, output)
			}
		})
	}
}

func TestReleaseCoordinatorCoreStageGuardRequiresOnlySuccessfulCoreOwners(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "verify-staged-core")
	step := mustStepNamed(t, job, "Require every staged core owner")
	for _, defect := range []string{"none", "unstaged Linux", "failed Android", "missing macOS", "extra Windows"} {
		t.Run(defect, func(t *testing.T) {
			full := releaseCoordinatorOwnerResults()
			owners := slices.Concat(full[:4], full[6:])
			switch defect {
			case "unstaged Linux":
				owners[0]["staged"] = "false"
			case "failed Android":
				owners[3]["result"] = "failure"
			case "missing macOS":
				owners = append(owners[:1], owners[2:]...)
			case "extra Windows":
				owners = append(owners, full[4])
			}
			data, err := json.Marshal(owners)
			if err != nil {
				t.Fatal(err)
			}
			output, err := runFullValidationBash(t, t.TempDir(), step.Run, map[string]string{"MODE": "stage", "OWNER_RESULTS_JSON": string(data)})
			if (err == nil) != (defect == "none") {
				t.Fatalf("core guard returned %v: %s", err, output)
			}
		})
	}
}

func TestReleaseCoordinatorSummaryDistinguishesValidationStageAndPublication(t *testing.T) {
	step := mustStepNamed(t, mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "result"), "Summarize and require requested outcome")
	for _, tc := range []struct {
		name, mode, defect string
		accept             bool
	}{
		{"validation complete", "validation", "", true},
		{"stage complete", "stage", "", true},
		{"publication confirmed", "publish", "", true},
		{"remote complete reused", "stage", "reused", true},
		{"retained previous generation", "stage", "previous attempt", true},
		{"generation absent", "stage", "no generation", true},
		{"validation failed", "validation", "validation failed", false},
		{"validation unexpectedly signed", "validation", "owner ran", false},
		{"stage owner failed", "stage", "failed owner", false},
		{"stage owner unstaged", "stage", "unstaged", false},
		{"stage draft verification failed", "stage", "draft failed", false},
		{"stage no release ID", "stage", "release ID missing", false},
		{"stage no candidate digest", "stage", "digest missing", false},
		{"stage unexpectedly published", "stage", "published", false},
		{"publish skipped", "publish", "publish skipped", false},
		{"publish unconfirmed", "publish", "unconfirmed", false},
		{"publish failed after output", "publish", "publish failed", false},
		{"publication must use trusted preparation", "publish", "prepare failed", false},
		{"publication requires authenticated receipt", "publish", "receipt failed", false},
		{"publish must skip native build", "publish", "producer ran", false},
		{"publish must skip validation verifier", "publish", "verifier ran", false},
		{"publish must skip validation", "publish", "validation ran", false},
		{"publish must skip staging owners", "publish", "owner ran", false},
		{"publish must skip staging verifier", "publish", "staging verifier ran", false},
		{"missing owner", "stage", "missing owner", false},
		{"duplicate owner", "stage", "duplicate owner", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owners := releaseCoordinatorOwnerResults()
			publishResult, published := "skipped", ""
			prepare, validation, stageVerification, stageResolution := "success", "success", "skipped", "skipped"
			source, candidateDigest, releaseID := strings.Repeat("b", 40), "", ""
			if tc.mode != "stage" {
				for _, owner := range owners {
					owner["result"] = "skipped"
					owner["reused"] = ""
					owner["staged"] = ""
					owner["generation_id"] = ""
					owner["generation_digest"] = ""
					owner["generation_attempt"] = ""
				}
			}
			switch tc.mode {
			case "stage":
				stageVerification, candidateDigest, releaseID = "success", strings.Repeat("c", 64), "456"
			case "publish":
				publishResult, published = "success", "true"
				validation = "skipped"
				stageResolution = "success"
				for _, owner := range owners {
					owner["built_results"] = []string{"skipped"}
					owner["verify_result"] = "skipped"
				}
			}
			switch tc.defect {
			case "reused":
				owners[0]["reused"] = "true"
			case "previous attempt":
				owners[0]["generation_attempt"] = "1"
			case "no generation":
				owners[0]["generation_id"] = ""
			case "validation failed":
				validation = "failure"
			case "prepare failed":
				prepare = "failure"
			case "receipt failed":
				stageResolution = "failure"
			case "producer ran":
				owners[0]["built_results"] = []string{"skipped", "success"}
			case "verifier ran":
				owners[0]["verify_result"] = "success"
			case "validation ran":
				validation = "success"
			case "owner ran":
				owners[0]["result"] = "success"
			case "failed owner":
				owners[0]["result"] = "failure"
			case "unstaged":
				owners[0]["staged"] = "false"
			case "draft failed":
				stageVerification = "failure"
			case "release ID missing":
				releaseID = ""
			case "digest missing":
				candidateDigest = ""
			case "staging verifier ran":
				stageVerification = "success"
			case "published":
				publishResult, published = "success", "true"
			case "publish skipped":
				publishResult, published = "skipped", ""
			case "unconfirmed":
				published = "false"
			case "publish failed":
				publishResult = "failure"
			case "missing owner":
				owners = owners[1:]
			case "duplicate owner":
				owners[0]["owner"] = owners[1]["owner"]
			}
			data, err := json.Marshal(owners)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			summaryPath := filepath.Join(dir, "summary")
			output, err := runFullValidationBash(t, dir, step.Run, map[string]string{
				"MODE": tc.mode, "VALIDATION_RESULT": validation, "PUBLISH_RESULT": publishResult, "PUBLISHED": published,
				"PREPARE_RESULT": prepare, "SOURCE_SHA": source, "STAGE_VERIFICATION_RESULT": stageVerification,
				"CANDIDATE_DIGEST": candidateDigest, "RELEASE_ID": releaseID, "STAGE_RESOLUTION_RESULT": stageResolution,
				"OWNER_RESULTS_JSON": string(data), "GITHUB_STEP_SUMMARY": summaryPath, "GITHUB_RUN_ATTEMPT": "2",
			})
			if (err == nil) != tc.accept {
				t.Fatalf("outcome returned %v: %s", err, output)
			}
			summary, err := os.ReadFile(summaryPath)
			if err != nil {
				t.Fatal(err)
			}
			fresh := tc.mode == "stage" && tc.defect != "reused" && tc.defect != "previous attempt" && tc.defect != "no generation"
			reused := tc.defect == "reused"
			if tc.accept {
				want := fmt.Sprintf("| build-linux.yml | %s | %t | %t | %t | %t | %t |", owners[0]["result"], tc.mode != "publish", tc.mode != "publish", fresh, reused, tc.mode == "stage")
				if !strings.Contains(string(summary), want) {
					t.Fatalf("summary did not reflect actual build/signing/stage results: %s", summary)
				}
				if !strings.Contains(string(summary), fmt.Sprintf("Published: %t", tc.mode == "publish")) {
					t.Fatalf("summary did not reflect actual publication: %s", summary)
				}
			}
			wantReceipt := tc.accept && tc.mode == "stage"
			if strings.Contains(string(summary), "Verified draft release ID") != wantReceipt {
				t.Fatalf("only a successful verified stage may show a promotion receipt: %s", summary)
			}
			if wantReceipt && (!strings.Contains(string(summary), source) || !strings.Contains(string(summary), candidateDigest) || !strings.Contains(string(summary), releaseID)) {
				t.Fatalf("summary did not bind source, inventory digest and release ID: %s", summary)
			}
			if tc.defect == "publish failed" && strings.Contains(string(summary), "Published: true") {
				t.Fatalf("failed finalizer cannot report published=true: %s", summary)
			}
		})
	}
}

func TestReleaseCoordinatorReceiptBindsStageResult(t *testing.T) {
	step := mustStepNamed(t, mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "result"), "Write staged candidate receipt")
	for _, tc := range []struct {
		name, mode, attempt string
	}{
		{"successful stage on retry", "stage", "2"},
		{"reject validation", "validation", "2"},
		{"reject nonnumeric attempt", "stage", "not an attempt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			values := map[string]string{
				"MODE": tc.mode, "SOURCE_VERSION": "3.0", "SOURCE_SHA": strings.Repeat("b", 40),
				"CANDIDATE_DIGEST": strings.Repeat("c", 64), "RELEASE_ID": "456",
				"GITHUB_REPOSITORY": "Picocrypt-NG/Picocrypt-NG", "GITHUB_RUN_ID": "987654321",
				"GITHUB_RUN_ATTEMPT": tc.attempt, "RUNNER_TEMP": dir,
			}
			output, err := runFullValidationBash(t, dir, step.Run, values)
			receipt, fileErr := os.ReadFile(filepath.Join(dir, "stage-receipt", "receipt.json"))
			if tc.mode != "stage" || tc.attempt != "2" {
				if err == nil || !os.IsNotExist(fileErr) {
					t.Fatalf("invalid staging context emitted a receipt: command %v, file %v, output %s", err, fileErr, output)
				}
				return
			}
			if err != nil || fileErr != nil {
				t.Fatalf("successful stage failed to emit a receipt: command %v, file %v, output %s", err, fileErr, output)
			}
			var got map[string]any
			if err := json.Unmarshal(receipt, &got); err != nil {
				t.Fatal(err)
			}
			expected := map[string]any{
				"schema": float64(1), "mode": "stage", "repository": values["GITHUB_REPOSITORY"],
				"version": values["SOURCE_VERSION"], "source_sha": values["SOURCE_SHA"], "release_id": values["RELEASE_ID"],
				"candidate_digest": values["CANDIDATE_DIGEST"], "run_id": values["GITHUB_RUN_ID"], "run_attempt": tc.attempt,
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("receipt %v does not match verified stage result %v", got, expected)
			}
		})
	}
}

func TestReleaseCoordinatorCoreReceiptBindsScopedStageResult(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "verify-staged-core")
	step := mustStepNamed(t, job, "Write core stage receipt")
	for _, invalidDigest := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid digest %t", invalidDigest), func(t *testing.T) {
			dir := t.TempDir()
			values := map[string]string{
				"MODE": "stage", "SOURCE_VERSION": "3.0", "SOURCE_SHA": strings.Repeat("b", 40),
				"CANDIDATE_DIGEST": strings.Repeat("c", 64), "RELEASE_ID": "456",
				"GITHUB_REPOSITORY": "Picocrypt-NG/Picocrypt-NG", "GITHUB_RUN_ID": "987654321",
				"GITHUB_RUN_ATTEMPT": "2", "RUNNER_TEMP": dir,
			}
			if invalidDigest {
				values["CANDIDATE_DIGEST"] = ""
			}
			output, err := runFullValidationBash(t, dir, step.Run, values)
			receipt, fileErr := os.ReadFile(filepath.Join(dir, "stage-core-receipt", "receipt.json"))
			if invalidDigest {
				if err == nil || !os.IsNotExist(fileErr) {
					t.Fatalf("unverified core candidate emitted a receipt: command %v, file %v, output %s", err, fileErr, output)
				}
				return
			}
			if err != nil || fileErr != nil {
				t.Fatalf("successful core verification failed to emit a receipt: command %v, file %v, output %s", err, fileErr, output)
			}
			var got map[string]any
			if err := json.Unmarshal(receipt, &got); err != nil {
				t.Fatal(err)
			}
			expected := map[string]any{
				"schema": float64(1), "mode": "stage-core", "repository": values["GITHUB_REPOSITORY"],
				"version": values["SOURCE_VERSION"], "source_sha": values["SOURCE_SHA"], "release_id": values["RELEASE_ID"],
				"candidate_digest": values["CANDIDATE_DIGEST"], "run_id": values["GITHUB_RUN_ID"], "run_attempt": values["GITHUB_RUN_ATTEMPT"],
			}
			if !reflect.DeepEqual(got, expected) {
				t.Fatalf("receipt %v does not match verified core result %v", got, expected)
			}
		})
	}
}

func releaseCoordinatorOwnerResults() []map[string]any {
	var owners []map[string]any
	for _, owner := range []string{"linux", "macos", "snapcraft", "android", "windows", "windows-legacy", "appimage"} {
		owners = append(owners, map[string]any{
			"owner": "build-" + owner + ".yml", "built_results": []string{"success"}, "verify_result": "success",
			"result": "success", "reused": "false", "staged": "true",
			"generation_id": "123", "generation_digest": strings.Repeat("a", 64), "generation_attempt": "2",
		})
	}
	return owners
}
