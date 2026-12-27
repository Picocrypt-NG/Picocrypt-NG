package workflowpolicy

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

func optionalAppendApproval(inputs map[string]workflowDispatchInput) bool {
	approval, ok := inputs["append_approval"]
	return ok && !approval.Required && approval.Type == "string" && approval.Default == ""
}

func TestReleaseCoordinatorModesAndRealOwnerCalls(t *testing.T) {
	content := mustReadWorkflow(t, ".github/workflows/release.yml")
	var document struct {
		On struct {
			Dispatch struct {
				Inputs map[string]struct {
					Default string
					Options []string
				}
			} `yaml:"workflow_dispatch"`
		} `yaml:"on"`
		Concurrency workflowConcurrency
		Jobs        map[string]struct{ Secrets map[string]string }
	}
	if err := yaml.Unmarshal([]byte(content), &document); err != nil {
		t.Fatal(err)
	}
	mode := document.On.Dispatch.Inputs["mode"]
	if mode.Default != "validation" || !reflect.DeepEqual(mode.Options, []string{"validation", "stage", "recover", "ready", "publish", "append"}) {
		t.Fatal("coordinator must default to validation and keep snapshot, publication and addition separate")
	}
	platform := document.On.Dispatch.Inputs["platform"]
	if platform.Default != "none" || !reflect.DeepEqual(platform.Options, []string{"none", "linux", "macos", "android", "windows", "windows-legacy", "appimage", "snapcraft"}) {
		t.Fatal("an addition must select exactly one known platform")
	}
	if document.Concurrency.Group == "${{ github.repository }}-release-publication" || document.Concurrency.CancelInProgress != false {
		t.Fatal("parent workflow must not hold the callee publication lock or cancel retained work")
	}
	mustContain(t, document.Concurrency.Group, "inputs.mode == 'publish' && 'publish'")
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	for _, owner := range []string{"linux", "macos", "snapcraft", "android", "windows", "windows-legacy", "appimage"} {
		t.Run(owner, func(t *testing.T) {
			job := mustJob(t, workflow, "owner-"+owner)
			if job.Uses != "./.github/workflows/build-"+owner+".yml" {
				t.Fatal("staging must call the real owner at the same commit")
			}
			for _, condition := range []string{
				"!cancelled()", "inputs.mode == 'stage' && needs.validation.result == 'success'",
				"inputs.mode == 'append' && inputs.platform == '" + owner + "'", "needs.resolve-stage.result == 'success'", "needs.resolve-stage.outputs.append-approval != ''",
			} {
				mustContain(t, job.If, condition)
			}
			if !strings.Contains(fmt.Sprint(job.Needs), "prepare") || !strings.Contains(fmt.Sprint(job.Needs), "validation") {
				t.Fatal("full stage must wait for prepared source and the complete validation barrier")
			}
			if !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "write", "actions": "read", "id-token": "write", "attestations": "write"}) {
				t.Fatal("only owner calls receive the exact required permission ceiling")
			}
			for input, output := range map[string]string{"source_sha": "source-sha", "version": "version", "canonical_manifest_sha256": "manifest-digest"} {
				if job.Steps != nil || job.Environment != nil || job.Outputs != nil {
					t.Fatal("caller must not duplicate owner steps, environments or outputs")
				}
				var with struct {
					Jobs map[string]struct{ With map[string]string }
				}
				if err := yaml.Unmarshal([]byte(content), &with); err != nil {
					t.Fatal(err)
				}
				if with.Jobs["owner-"+owner].With[input] != "${{ needs.prepare.outputs."+output+" }}" {
					t.Fatal("owner source input is not prepared")
				}
			}
			wantSecrets := map[string]string{}
			switch owner {
			case "android":
				for _, name := range []string{"ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD", "ANDROID_KEY_ALIAS", "ANDROID_KEY_PASSWORD"} {
					wantSecrets[name] = "${{ secrets." + name + " }}"
				}
			case "windows", "windows-legacy":
				wantSecrets["SIGNPATH_API_TOKEN"] = "${{ secrets.SIGNPATH_API_TOKEN }}"
			case "appimage":
				for _, name := range []string{"APPIMAGE_GPG_PRIVATE_KEY", "APPIMAGE_GPG_PASSPHRASE"} {
					wantSecrets[name] = "${{ secrets." + name + " }}"
				}
			}
			got := document.Jobs["owner-"+owner].Secrets
			if len(got) != len(wantSecrets) {
				t.Fatal("secrets must be explicit names, never inherited or broadened")
			}
			for key, value := range wantSecrets {
				if got[key] != value {
					t.Fatalf("missing exact secret name mapping %s", key)
				}
			}
		})
	}
}

func TestReleaseCoordinatorUsesRealRawAndSigningCarriers(t *testing.T) {
	var document struct {
		Jobs map[string]struct {
			Outputs map[string]string
			With    map[string]string
			Steps   []workflowStep
		}
	}
	if err := yaml.Unmarshal([]byte(mustReadWorkflow(t, ".github/workflows/release.yml")), &document); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"macos", "snapcraft", "android", "windows", "windows-legacy", "appimage"} {
		call := document.Jobs["owner-"+owner].With
		for input, output := range map[string]string{"raw_artifact_id": "artifact-id", "raw_artifact_digest": "artifact-digest", "raw_producing_attempt": "run-attempt"} {
			if call[input] != "${{ needs.build-"+owner+".outputs."+output+" }}" {
				t.Fatal("single-owner raw input must retain the real canonical carrier tuple")
			}
		}
		if owner == "android" || owner == "windows" || owner == "windows-legacy" || owner == "appimage" {
			for input, output := range map[string]string{"signing_input_id": "signing-input-id", "signing_input_digest": "signing-input-digest", "signing_input_attempt": "signing-input-attempt"} {
				if call[input] != "${{ needs.build-"+owner+".outputs."+output+" }}" || document.Jobs["build-"+owner].Outputs[output] != "${{ steps.build.outputs."+output+" }}" {
					t.Fatal("native carrier outputs must forward the actual original signing input, not an alias")
				}
			}
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		for input, output := range map[string]string{"artifact_id": "artifact-id", "artifact_digest": "artifact-digest", "producing_attempt": "run-attempt"} {
			if document.Jobs["owner-linux"].With[arch+"_"+input] != "${{ needs.build-"+arch+".outputs."+output+" }}" {
				t.Fatal("Linux must retain both independent raw carrier tuples")
			}
		}
	}
	if document.Jobs["owner-appimage"].With["signing_input_sha256"] != "${{ needs.build-appimage.outputs.signing-input-sha256 }}" || document.Jobs["build-appimage"].Outputs["signing-input-sha256"] != "${{ steps.build.outputs.signing-input-sha256 }}" {
		t.Fatal("AppDir tar SHA must remain separate from official ZIP digest")
	}
	call := mustHaveStepUsingPrefix(t, mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "build-appimage"), "./.github/actions/build-appimage")
	if call.With["retain-signing-input"] != "${{ inputs.mode == 'stage' || inputs.mode == 'append' }}" {
		t.Fatal("AppImage must retain its native AppDir only for operations that sign")
	}
}

// A skipped optional ancestor (e.g. verify-staged-core with early_publish off)
// must not suppress the full verification. Every direct dependency is mandatory.
func requireStageGuard(t *testing.T, job workflowJob, early bool, dependencies []any) {
	t.Helper()
	checks := []string{"!cancelled()", "inputs.mode == 'stage'"}
	if early {
		checks = append(checks, "inputs.early_publish")
	}
	for _, name := range dependencies {
		checks = append(checks, fmt.Sprintf("needs.%s.result == 'success'", name))
	}
	guard := "${{ " + strings.Join(checks, " && ") + " }}"
	if !reflect.DeepEqual(job.Needs, dependencies) || strings.Join(strings.Fields(job.If), " ") != guard {
		t.Fatal("gate must require every direct dependency without testing skipped optional ancestors")
	}
}

func TestReleaseCoordinatorVerifiesStagedOwnersBeforeIssuingReceipt(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	job := mustJob(t, workflow, "verify-staged")
	requireStageGuard(t, job, false, []any{"prepare", "owner-linux", "owner-macos", "owner-snapcraft", "owner-android", "owner-windows", "owner-windows-legacy", "owner-appimage"})
	if job.Environment != "release" || !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "write", "attestations": "read"}) {
		t.Fatal("stage verification needs draft access and read-only provenance, without signing authority")
	}
	if len(job.Steps) == 0 || job.Steps[0].Name != "Require every staged owner" {
		t.Fatal("every owner result/staged flag must be checked before any API write")
	}
	for _, owner := range []string{"linux", "macos", "snapcraft", "android", "windows", "windows-legacy", "appimage"} {
		if !strings.Contains(fmt.Sprint(job.Needs), "owner-"+owner) {
			t.Fatal("stage verification is missing an actual owner dependency")
		}
		mustContain(t, job.Env["OWNER_RESULTS_JSON"], "${{ needs.owner-"+owner+".result }}")
		mustContain(t, job.Env["OWNER_RESULTS_JSON"], "${{ needs.owner-"+owner+".outputs.staged }}")
	}
	verify := mustStepNamed(t, job, "Verify complete staged candidate")
	if verify.ID != "verify" || verify.Run != "bash .github/actions/stage-release/release-gate.sh verify-staged \"$SOURCE_VERSION\"" || verify.Env["GH_TOKEN"] != "${{ github.token }}" {
		t.Fatal("the receipt must come from complete read-only staged-candidate verification")
	}
	wantOutputs := map[string]string{"candidate-digest": "${{ steps.verify.outputs.candidate-digest }}", "release-id": "${{ steps.verify.outputs.release-id }}"}
	if !reflect.DeepEqual(job.Outputs, wantOutputs) {
		t.Fatal("receipt must bind the verified draft ID and digest")
	}
}

func TestReleaseCoordinatorCoreReceiptDoesNotDependOnWindowsSigning(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	job := mustJob(t, workflow, "verify-staged-core")
	dependencies := []any{"prepare", "owner-linux", "owner-macos", "owner-snapcraft", "owner-android", "owner-appimage"}
	requireStageGuard(t, job, true, dependencies)
	if job.Environment != "release" || !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "write", "attestations": "read"}) {
		t.Fatal("core receipt requires successful staging and the protected release environment")
	}
	if !reflect.DeepEqual(job.Outputs, map[string]string{
		"candidate-digest": "${{ steps.verify.outputs.candidate-digest }}",
		"release-id":       "${{ steps.verify.outputs.release-id }}",
	}) {
		t.Fatal("Windows append authority must be the verified core candidate ID and digest")
	}
	for _, owner := range []string{"windows", "windows-legacy"} {
		windowsJob := mustJob(t, workflow, "owner-"+owner)
		windowsDependencies := []any{"prepare", "validation", "build-" + owner, "verify-staged-core", "resolve-stage"}
		if !reflect.DeepEqual(windowsJob.Needs, windowsDependencies) ||
			!strings.Contains(windowsJob.If, "(!inputs.early_publish || needs.verify-staged-core.result == 'success')") {
			t.Fatalf("%s must wait for the core candidate only when early publication is requested", owner)
		}
	}
	verify := mustStepNamed(t, job, "Verify staged core candidate")
	if verify.ID != "verify" || verify.Run != `bash .github/actions/stage-release/release-gate.sh verify-staged "$SOURCE_VERSION"` ||
		verify.Env["GH_TOKEN"] != "${{ github.token }}" || verify.Env["RELEASE_SCOPE"] != "core" || verify.If != "" || verify.ContinueOnError != nil {
		t.Fatal("core receipt must use successful readback of the scoped staged candidate")
	}
	upload := mustStepNamed(t, job, "Upload core stage receipt")
	var steps []string
	for _, step := range job.Steps {
		steps = append(steps, step.Name)
	}
	mustContainInOrder(t, strings.Join(steps, "\n"), verify.Name, "Write core stage receipt", upload.Name)
	if upload.If != "" || upload.ContinueOnError != nil ||
		!strings.HasPrefix(upload.Uses, "actions/upload-artifact@") || upload.ID != "core-receipt" ||
		upload.With["name"] != "release-stage-core-receipt-attempt-${{ github.run_attempt }}" ||
		upload.With["path"] != "${{ runner.temp }}/stage-core-receipt/receipt.json" ||
		upload.With["if-no-files-found"] != "error" || upload.With["overwrite"] != false {
		t.Fatal("the core receipt must preserve the verified scope and use a unique immutable artifact")
	}
}

func TestReleaseCoordinatorPublishesReviewedCandidateWithoutBuilding(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	job := mustJob(t, workflow, "publish")
	for _, condition := range []string{"!cancelled()", "inputs.mode == 'publish'", "needs.prepare.result == 'success'", "needs.resolve-stage.result == 'success'"} {
		mustContain(t, job.If, condition)
	}
	if !reflect.DeepEqual(job.Needs, []any{"prepare", "resolve-stage"}) {
		t.Fatal("promotion may only depend on trusted preparation and authenticated stage receipt")
	}
	if job.Environment != "release" || !reflect.DeepEqual(job.Permissions, map[string]string{"contents": "write", "attestations": "read"}) {
		t.Fatal("publication needs release write access and read-only provenance, without signing authority")
	}
	checkout := mustHaveStepUsingPrefix(t, job, "actions/checkout@")
	if checkout.With["ref"] != "${{ github.sha }}" || checkout.With["fetch-depth"] != 0 || checkout.With["persist-credentials"] != false {
		t.Fatal("publication must run trusted main code with history, with no persisted credential")
	}
	wantEnv := map[string]string{
		"SOURCE_VERSION": "${{ needs.prepare.outputs.version }}", "RELEASE_SOURCE_SHA": "${{ needs.resolve-stage.outputs.source-sha }}",
		"RELEASE_CANDIDATE_DIGEST": "${{ needs.resolve-stage.outputs.candidate-digest }}",
		"RELEASE_DRAFT_ID":         "${{ needs.resolve-stage.outputs.release-id }}",
		"RELEASE_SCOPE":            "${{ needs.resolve-stage.outputs.release-scope }}",
	}
	if !reflect.DeepEqual(job.Env, wantEnv) {
		t.Fatal("publication must carry the authenticated receipt's candidate SHA, digest and release ID to the gate")
	}
	step := mustStepNamed(t, job, "Strictly finalize approved release")
	if step.ID != "finalize" || step.Run != "bash .github/actions/stage-release/release-gate.sh strict-finalize \"$SOURCE_VERSION\"" || step.Env["GH_TOKEN"] != "${{ github.token }}" {
		t.Fatal("publish must use strict actual publication, never legacy partial-success mode")
	}
	confirm := mustStepNamed(t, job, "Require confirmed publication")
	if confirm.Env["PUBLISHED"] != "${{ steps.finalize.outputs.published }}" || !strings.Contains(confirm.Run, `test "$PUBLISHED" = true`) {
		t.Fatal("publication cannot succeed without the actual published=true output")
	}
	if job.Outputs["published"] != "${{ steps.finalize.outputs.published }}" {
		t.Fatal("summary must consume the real finalizer result")
	}
	result := mustJob(t, workflow, "result")
	if result.Environment != nil || result.Permissions["contents"] != "read" {
		t.Fatal("outcome reporting must remain readonly")
	}
	mustStepNamed(t, result, "Summarize and require requested outcome")
}

func TestReleaseCoordinatorAuthenticatesStageReceiptBeforeProduction(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	resolver := mustJob(t, workflow, "resolve-stage")
	if resolver.Needs != "prepare" || resolver.If != "${{ inputs.mode == 'publish' || inputs.mode == 'append' }}" ||
		resolver.Environment != nil || !reflect.DeepEqual(resolver.Permissions, map[string]string{"contents": "read", "actions": "read"}) {
		t.Fatal("stage receipt authentication must be read-only and precede protected publication")
	}
	step := mustStepNamed(t, resolver, "Authenticate stage receipt")
	wantEnv := map[string]string{
		"GH_TOKEN": "${{ github.token }}", "STAGE_RECEIPT_ID": "${{ inputs.stage_receipt_id }}",
		"SOURCE_VERSION": "${{ needs.prepare.outputs.version }}",
	}
	if step.ID != "receipt" || step.Run != `bash .github/actions/stage-release/stage-receipt.sh "$STAGE_RECEIPT_ID" "$SOURCE_VERSION"` ||
		!reflect.DeepEqual(step.Env, wantEnv) {
		t.Fatal("trusted verifier must resolve the selected stage receipt and prepared version")
	}
	for _, field := range []string{"source-sha", "candidate-digest", "release-id", "release-scope"} {
		if resolver.Outputs[field] != "${{ steps.receipt.outputs."+field+" }}" {
			t.Fatalf("resolver output %s must come from the authenticated receipt", field)
		}
	}
	inspect := mustStepNamed(t, resolver, "Reject stale inventory before allocating a platform runner")
	if inspect.If != "${{ inputs.mode == 'append' }}" || inspect.ContinueOnError != nil ||
		inspect.Env["RELEASE_APPEND_APPROVAL"] != "${{ steps.addition.outputs.approval }}" ||
		inspect.Env["OWNER_WORKFLOW"] != "build-${{ inputs.platform }}.yml" ||
		resolver.Outputs["append-approval"] != "${{ steps.addition.outputs.approval }}" {
		t.Fatal("an addition must check its authenticated base before allocating a runner")
	}
	mustContainInOrder(t, inspect.Run, `test -n "$RELEASE_APPEND_APPROVAL"`, `release-gate.sh inspect-owner "$SOURCE_VERSION"`, `jq -e '.status == "missing"'`)
	review := mustStepNamed(t, resolver, "Show authenticated candidate for release approval")
	if review.Env["STAGE_RUN_ID"] != "${{ steps.receipt.outputs.stage-run-id }}" ||
		review.Env["STAGE_RUN_ATTEMPT"] != "${{ steps.receipt.outputs.stage-run-attempt }}" {
		t.Fatal("approval summary must identify the exact authenticated staging run and attempt")
	}
}

func TestReleaseCoordinatorUploadsImmutableReceiptOnlyAfterStageSuccess(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	result := mustJob(t, workflow, "result")
	write := mustStepNamed(t, result, "Write staged candidate receipt")
	upload := mustStepNamed(t, result, "Upload staged candidate receipt")
	report := mustStepNamed(t, result, "Report stage receipt")
	for _, step := range []workflowStep{write, upload, report} {
		if step.If != "${{ inputs.mode == 'stage' }}" || step.ContinueOnError != nil {
			t.Fatal("receipt steps may run only after successful staging")
		}
	}
	mustContainInOrder(t, mustReadWorkflow(t, ".github/workflows/release.yml"), "Summarize and require requested outcome", write.Name, upload.Name, report.Name)
	if !strings.HasPrefix(upload.Uses, "actions/upload-artifact@") || upload.ID != "stage-receipt" ||
		upload.With["name"] != "release-stage-receipt-attempt-${{ github.run_attempt }}" ||
		upload.With["path"] != "${{ runner.temp }}/stage-receipt/receipt.json" ||
		upload.With["if-no-files-found"] != "error" || upload.With["overwrite"] != false {
		t.Fatal("upload must keep a unique immutable per-attempt receipt, never replace prior approval")
	}
	if report.Env["RECEIPT_ARTIFACT_ID"] != "${{ steps.stage-receipt.outputs.artifact-id }}" {
		t.Fatal("operator input must be the hosting platform's immutable artifact ID")
	}
}

func TestRecoveryOnlyVerifiesTheReviewedDraft(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	input := workflow.On.WorkflowDispatch.Inputs["recovery"]
	job := mustJob(t, workflow, "verify-staged-recovery")
	if input.Type != "string" || input.Required || input.Default != nil ||
		job.Needs != "prepare" || job.If != "${{ inputs.mode == 'recover' }}" ||
		job.Environment != "release" || job.RunsOn != "ubuntu-24.04" ||
		!reflect.DeepEqual(job.Permissions, map[string]string{"contents": "write", "actions": "read", "attestations": "read"}) {
		t.Fatal("only an explicit dispatch can recheck a private draft without build or signing authority")
	}
	checkout := mustHaveStepUsingPrefix(t, job, "actions/checkout@")
	if checkout.With["ref"] != "${{ github.sha }}" || fmt.Sprint(checkout.With["fetch-depth"]) != "0" || checkout.With["persist-credentials"] != false {
		t.Fatal("run the trusted coordinator with history for the ancestry check")
	}
	verify := mustStepNamed(t, job, "Verify staged recovery candidate")
	if job.Env["RECOVERY"] != "${{ inputs.recovery }}" || job.Env["SOURCE_VERSION"] != "${{ needs.prepare.outputs.version }}" ||
		verify.ID != "verify" || verify.If != "" || verify.ContinueOnError != nil ||
		verify.Run != "bash .github/actions/stage-release/release-gate.sh verify-staged \"$SOURCE_VERSION\"" ||
		verify.Env["RELEASE_RECOVERY"] != "${{ inputs.recovery }}" || verify.Env["GH_TOKEN"] != "${{ github.token }}" {
		t.Fatal("recovery requires the full source-bound verifier before issuing a receipt")
	}
	upload := mustStepNamed(t, job, "Upload recovery stage receipt")
	if !strings.HasPrefix(upload.Uses, "actions/upload-artifact@") || upload.With["overwrite"] != false ||
		upload.With["name"] != "release-stage-recovery-receipt-attempt-${{ github.run_attempt }}" ||
		upload.With["path"] != "${{ runner.temp }}/stage-recovery-receipt/receipt.json" {
		t.Fatal("the recovery receipt must be unique to this attempt and contain only the verified payload")
	}
}

func TestReleaseCoordinatorCandidateChecksShareOwnerPublicationQueue(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	for _, name := range []string{"verify-staged", "verify-staged-core", "verify-staged-recovery", "verify-staged-ready", "publish"} {
		job := mustJob(t, workflow, name)
		if job.Concurrency.Group != "${{ github.repository }}-release-publication" || job.Concurrency.Queue != "max" || job.Concurrency.CancelInProgress != nil {
			t.Fatalf("%s must serialize with owner staging and direct dispatches", name)
		}
	}
}

func TestReleaseCoordinatorCallsMatchDeclaredOwnerSchemas(t *testing.T) {
	var coordinator struct {
		Jobs map[string]struct {
			Uses    string
			With    map[string]string
			Secrets map[string]string
		}
	}
	if err := yaml.Unmarshal([]byte(mustReadWorkflow(t, ".github/workflows/release.yml")), &coordinator); err != nil {
		t.Fatal(err)
	}
	for _, owner := range []string{"linux", "macos", "snapcraft", "android", "windows", "windows-legacy", "appimage"} {
		t.Run(owner, func(t *testing.T) {
			call := coordinator.Jobs["owner-"+owner]
			var callee struct {
				On struct {
					Call struct {
						Inputs map[string]struct {
							Required bool
							Type     string
						}
						Secrets map[string]struct{ Required bool }
						Outputs map[string]struct{ Value string }
					} `yaml:"workflow_call"`
				} `yaml:"on"`
			}
			if err := yaml.Unmarshal([]byte(mustReadWorkflow(t, strings.TrimPrefix(call.Uses, "./"))), &callee); err != nil {
				t.Fatal(err)
			}
			if len(call.With) != len(callee.On.Call.Inputs) || len(call.Secrets) != len(callee.On.Call.Secrets) {
				t.Fatal("caller must match the actual owner schema without dummy or omitted inputs/secrets")
			}
			for key, input := range callee.On.Call.Inputs {
				if key == "append_approval" {
					if input.Required || input.Type != "string" || call.With[key] != "${{ needs.resolve-stage.outputs.append-approval }}" {
						t.Fatal("only the authenticated receipt can authorize a platform addition")
					}
					continue
				}
				if key == "batch_windows_components" && owner == "windows" {
					if input.Required || input.Type != "boolean" || call.With[key] != "${{ inputs.batch_windows_components }}" {
						t.Fatal("Windows signing recipe must be fixed by the original dispatch")
					}
					continue
				}
				if key == "publish_core_first" && (owner == "windows" || owner == "windows-legacy") {
					if input.Required || input.Type != "boolean" || call.With[key] != "${{ inputs.mode == 'stage' && inputs.early_publish }}" {
						t.Fatal("Windows release appends must be selected by the original stage dispatch input")
					}
					continue
				}
				if (key == "core_release_id" || key == "core_candidate_digest") && (owner == "windows" || owner == "windows-legacy") {
					output := strings.ReplaceAll(strings.TrimPrefix(key, "core_"), "_", "-")
					if input.Required || input.Type != "string" ||
						call.With[key] != "${{ inputs.mode == 'stage' && inputs.early_publish && needs.verify-staged-core.outputs."+output+" || '' }}" {
						t.Fatalf("%s must bind the verified core candidate or be empty during full staging", key)
					}
					continue
				}
				if !input.Required || input.Type != "string" || call.With[key] == "" {
					t.Fatalf("owner input %s must bind the real required string", key)
				}
			}
			for key, secret := range callee.On.Call.Secrets {
				if !secret.Required || call.Secrets[key] != "${{ secrets."+key+" }}" {
					t.Fatalf("owner secret %s must be declared and explicitly mapped", key)
				}
			}
			for _, key := range []string{"staged", "reused", "generation_id", "generation_digest", "generation_attempt"} {
				if callee.On.Call.Outputs[key].Value == "" {
					t.Fatalf("owner must expose actual %s", key)
				}
			}
		})
	}
}
