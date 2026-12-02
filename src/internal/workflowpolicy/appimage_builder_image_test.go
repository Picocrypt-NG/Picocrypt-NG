package workflowpolicy

import (
	"slices"
	"strings"
	"testing"
)

func TestAppImageBuilderImagePublicationRequiresExplicitTrustedDispatch(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/publish-appimage-builder.yml")
	inputs := workflow.On.WorkflowDispatch.Inputs
	if len(workflow.On.OtherEvents) != 0 || !inputs["source_sha"].Required ||
		inputs["publish_image"].Type != "boolean" || inputs["publish_image"].Default != false {
		t.Fatal("AppImage image publication must be disabled by default on a source-bound manual dispatch")
	}
	kind := inputs["image_kind"]
	if !kind.Required || kind.Type != "choice" || kind.Default != "builder" ||
		!slices.Equal(kind.Options, []string{"builder", "verifier", "signer"}) {
		t.Fatal("AppImage image kind must be a fixed choice with builder as the default")
	}
	build := mustJob(t, workflow, "build")
	publish := mustJob(t, workflow, "publish")
	for _, job := range []workflowJob{build, publish} {
		for _, guard := range []string{
			"github.repository == 'Picocrypt-NG/Picocrypt-NG'",
			"github.ref == 'refs/heads/main'",
			"github.event_name == 'workflow_dispatch'",
		} {
			mustContain(t, job.If, guard)
		}
		checkout := mustStepNamed(t, job, "Checkout reviewed source")
		if checkout.With["ref"] != "${{ github.sha }}" || checkout.With["persist-credentials"] != false {
			t.Fatal("image jobs must use the exact run checkout without persisting credentials")
		}
		if job.Environment != nil {
			t.Fatal("image publication must stay outside the release signing environment")
		}
		for _, step := range job.Steps {
			if strings.Contains(step.Run, "secrets.") {
				t.Fatalf("image job step %s references secrets", step.Name)
			}
			for _, value := range step.Env {
				if strings.Contains(value, "secrets.") {
					t.Fatalf("image job step %s receives a secret", step.Name)
				}
			}
		}
	}
	mustEffectivePermission(t, workflow, build, "contents", "read")
	for _, permission := range []string{"packages", "attestations", "id-token"} {
		if build.Permissions[permission] != "" || workflow.Permissions[permission] != "" {
			t.Fatalf("unprivileged image build has %s permission", permission)
		}
		mustEffectivePermission(t, workflow, publish, permission, "write")
	}
	if publish.Needs != "build" {
		t.Fatalf("publication must use the completed build, got %v", publish.Needs)
	}
	mustContain(t, publish.If, "inputs.publish_image")
	source := mustStepNamed(t, build, "Bind reviewed source")
	mustContain(t, source.Run, `test "$APPIMAGE_SOURCE_SHA" = "$GITHUB_SHA"`)
	mustContain(t, source.Run, `test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"`)
	smoke := mustStepNamed(t, build, "Build and smoke-test unsigned AppImage")
	mustContain(t, smoke.If, "inputs.image_kind == 'builder'")
	if smoke.Uses != "./.github/actions/build-appimage" || smoke.With["retain-signing-input"] != "false" ||
		smoke.With["bootstrap-builder"] != "true" {
		t.Fatal("publication must smoke-test a freshly built builder without a signing carrier")
	}
	verifier := mustStepNamed(t, build, "Build locked verifier image")
	mustContain(t, verifier.If, "inputs.image_kind == 'verifier'")
	mustContain(t, verifier.If, "inputs.image_kind == 'signer'")
	mustContain(t, verifier.Run, `image=$(bash .github/scripts/install-appimage-verifier.sh)`)
	verifierSmoke := mustStepNamed(t, build, "Smoke-test verifier image")
	mustContain(t, verifierSmoke.If, "inputs.image_kind == 'verifier'")
	mustContain(t, verifierSmoke.Run, `--smoke-image "$APPIMAGE_VERIFIER_IMAGE_ID"`)
	signer := mustStepNamed(t, build, "Build and smoke-test signer image")
	mustContain(t, signer.If, "inputs.image_kind == 'signer'")
	for _, step := range []workflowStep{verifierSmoke, signer} {
		if step.Env["APPIMAGE_VERIFIER_IMAGE_ID"] != "${{ steps.verifier.outputs.image_id }}" {
			t.Fatal("image smoke tests must use the locally installed verifier ID")
		}
	}
	mustContain(t, signer.Run, `prepare-appimage-signer.sh fetch "$bundle"`)
	mustContain(t, signer.Run, `prepare-appimage-signer.sh build "$bundle" "$work"`)
	mustContain(t, signer.Run, `smoke-appimage-signer.py "$signer_id" "$APPIMAGE_VERIFIER_IMAGE_ID"`)
	archive := mustStepNamed(t, build, "Archive tested image")
	mustContain(t, archive.If, "inputs.publish_image")
	mustContain(t, archive.Run, `archive "$RUNNER_TEMP/appimage-toolchain.tar.gz" "$APPIMAGE_IMAGE_KIND"`)
	artifact := mustStepNamed(t, publish, "Download tested image")
	if artifact.With["artifact-ids"] != "${{ needs.build.outputs.artifact_id }}" {
		t.Fatal("publication must use the exact same-run artifact ID")
	}
	registry := mustStepNamed(t, publish, "Publish tested image")
	if build.Env["APPIMAGE_IMAGE_KIND"] != "${{ inputs.image_kind }}" ||
		registry.Env["APPIMAGE_IMAGE_KIND"] != build.Env["APPIMAGE_IMAGE_KIND"] {
		t.Fatal("build, archive and publish must bind the same immutable dispatch image kind")
	}
	mustContain(t, registry.Run, `publish "$RUNNER_TEMP/tested-appimage-toolchain/appimage-toolchain.tar.gz" "$APPIMAGE_IMAGE_KIND"`)
	if registry.Env["APPIMAGE_BUILDER_ARCHIVE_SHA256"] != "${{ needs.build.outputs.archive_sha256 }}" ||
		registry.Env["APPIMAGE_BUILDER_IMAGE_ID"] != "${{ needs.build.outputs.image_id }}" ||
		registry.Env["APPIMAGE_BUILDER_RECIPE_SHA256"] != "${{ needs.build.outputs.recipe_sha256 }}" {
		t.Fatal("publication must check the same-run archive, recipe and tested image IDs")
	}
	attest := mustStepNamed(t, publish, "Attest registry digest")
	if attest.With["subject-name"] != "${{ steps.registry.outputs.repository }}" ||
		attest.With["subject-digest"] != "${{ steps.registry.outputs.digest }}" {
		t.Fatal("attestation must bind the fixed registry name to its verified manifest digest")
	}
}
