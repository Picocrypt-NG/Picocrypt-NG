package workflowpolicy

import "testing"

func TestAppImageBuilderImagePublicationRequiresExplicitTrustedDispatch(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/publish-appimage-builder.yml")
	inputs := workflow.On.WorkflowDispatch.Inputs
	if len(workflow.On.OtherEvents) != 0 || !inputs["source_sha"].Required ||
		inputs["publish_image"].Type != "boolean" || inputs["publish_image"].Default != false {
		t.Fatal("builder image publication must be disabled by default on a source-bound manual dispatch")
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
			t.Fatal("builder jobs must use the exact run checkout without persisting credentials")
		}
	}
	mustEffectivePermission(t, workflow, build, "contents", "read")
	for _, permission := range []string{"packages", "attestations", "id-token"} {
		if build.Permissions[permission] != "" || workflow.Permissions[permission] != "" {
			t.Fatalf("unprivileged builder has %s permission", permission)
		}
		mustEffectivePermission(t, workflow, publish, permission, "write")
	}
	if publish.Needs != "build" {
		t.Fatalf("publication must use the completed build, got %v", publish.Needs)
	}
	mustContain(t, publish.If, "inputs.publish_image")
	smoke := mustStepNamed(t, build, "Build and smoke-test unsigned AppImage")
	if smoke.Uses != "./.github/actions/build-appimage" || smoke.With["retain-signing-input"] != "false" {
		t.Fatal("builder image must pass the normal unsigned AppImage path")
	}
	artifact := mustStepNamed(t, publish, "Download tested image")
	if artifact.With["artifact-ids"] != "${{ needs.build.outputs.artifact_id }}" {
		t.Fatal("publication must use the exact same-run artifact ID")
	}
	registry := mustStepNamed(t, publish, "Publish tested image")
	if registry.Env["APPIMAGE_BUILDER_ARCHIVE_SHA256"] != "${{ needs.build.outputs.archive_sha256 }}" ||
		registry.Env["APPIMAGE_BUILDER_IMAGE_ID"] != "${{ needs.build.outputs.image_id }}" {
		t.Fatal("publication must check the same-run archive and tested image IDs")
	}
	attest := mustStepNamed(t, publish, "Attest registry digest")
	if attest.With["subject-digest"] != "${{ steps.registry.outputs.digest }}" {
		t.Fatal("attestation must use the verified registry manifest digest")
	}
}
