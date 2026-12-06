package workflowpolicy

import "testing"

func TestWindowsBatchRequiresExplicitSelectionAndStillSignsOuterInstaller(t *testing.T) {
	coordinator := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	owner := mustReadWorkflowDoc(t, ".github/workflows/build-windows.yml")
	for _, workflow := range []workflowDoc{coordinator, owner} {
		input := workflow.On.WorkflowDispatch.Inputs["batch_windows_components"]
		if input.Type != "boolean" || input.Default != false || input.Required {
			t.Fatal("an existing dispatch must keep its original signing recipe on retry")
		}
	}
	sign := mustJob(t, owner, "sign")
	const components = "${{ inputs.batch_windows_components && 'windows-components' || 'windows-binaries' }}"
	if mustStepNamed(t, sign, "Sign binaries with SignPath").With["artifact-configuration-slug"] != components ||
		mustStepNamed(t, sign, "Continue approved SignPath windows-binaries").With["phase"] != components {
		t.Fatal("direct and coordinated signing must use the exact same input-specific component policy")
	}
	for _, name := range []string{"Sign uninstaller with SignPath", "Continue approved SignPath windows-uninstaller"} {
		mustContain(t, mustStepNamed(t, sign, name).If, "!inputs.batch_windows_components")
	}
	if mustStepNamed(t, sign, "Sign installer with SignPath").With["artifact-configuration-slug"] != "windows-installer" ||
		mustStepNamed(t, sign, "Continue approved SignPath windows-installer").With["phase"] != "windows-installer" {
		t.Fatal("both paths must sign the final installer after embedding the signed payload")
	}
}
