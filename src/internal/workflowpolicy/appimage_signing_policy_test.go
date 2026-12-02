package workflowpolicy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppImageLockUpdatePRUsesUnsignedSharedProducer(t *testing.T) {
	const path = ".github/workflows/pr-test-build-appimage.yml"
	workflow := mustReadWorkflowDoc(t, path)
	trigger, ok := workflow.On.OtherEvents["pull_request"].(map[string]any)
	if !ok || len(workflow.On.OtherEvents) != 1 || len(workflow.On.WorkflowDispatch.Inputs) != 0 {
		t.Fatal("lock update validation must run on an unprivileged PR event")
	}
	paths, ok := trigger["paths"].([]any)
	if !ok {
		t.Fatal("AppImage PR validation must cover the dependency-lock paths")
	}
	for _, want := range []string{".github/toolchains/appimage-release/**", ".github/toolchains/appimage-build.json", ".github/toolchains/appimage-images.json", ".github/toolchains/release-go.json"} {
		found := false
		for _, actual := range paths {
			if actual == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("AppImage PR validation misses lock input %s", want)
		}
	}
	job := mustJob(t, workflow, "pr-test-build-appimage")
	producer := mustHaveStepUsingPrefix(t, job, "./.github/actions/build-appimage")
	if len(workflow.Permissions) != 1 || workflow.Permissions["contents"] != "read" ||
		job.Environment != nil || len(job.Permissions) != 2 ||
		job.Permissions["contents"] != "read" || job.Permissions["attestations"] != "read" ||
		producer.With["retain-signing-input"] != "false" || producer.With["source-sha"] != "${{ steps.source.outputs.source-sha }}" {
		t.Fatal("lock update validation must build the exact PR checkout without signing authority")
	}
	checkout := mustHaveStepUsingPrefix(t, job, "actions/checkout@")
	if checkout.With["ref"] != "${{ github.sha }}" || checkout.With["fetch-depth"] != 2 || checkout.With["persist-credentials"] != false {
		t.Fatal("recipe change detection must compare the exact checkout and its first parent without persisted credentials")
	}
	if producer.With["bootstrap-builder"] != "${{ steps.toolchain.outputs.bootstrap-builder }}" ||
		producer.With["test-verifier-from-source"] != "${{ steps.toolchain.outputs.test-verifier-from-source }}" {
		t.Fatal("source validation must be selected independently by recipe changes")
	}
	provenance := mustStepNamed(t, job, "Verify AppImage image provenance")
	if provenance.If != "${{ steps.toolchain.outputs.pins-changed == 'true' }}" ||
		provenance.Run != "bash .github/scripts/verify-appimage-image-provenance.sh" ||
		provenance.Env["GH_TOKEN"] != "${{ github.token }}" || job.Env["GH_TOKEN"] != "" {
		t.Fatal("pin changes must verify provenance with a step-scoped read token")
	}
}

func TestAppImagePRClassifiesToolchainChangesAgainstMergeParent(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-appimage.yml"), "pr-test-build-appimage")
	step := mustStepNamed(t, job, "Detect AppImage toolchain changes")
	for _, candidate := range []struct {
		path, builder, verifier, pins string
	}{
		{"src/example.go", "false", "false", "false"},
		{".github/toolchains/appimage-release/os-packages-amd64.lock", "true", "false", "false"},
		{".github/toolchains/appimage-verifier/os-packages.lock.json", "false", "true", "false"},
		{".github/scripts/download-appimage-deb.sh", "true", "true", "false"},
		{".github/toolchains/appimage-images.json", "false", "false", "true"},
		{".github/scripts/read-appimage-image-pins.sh", "false", "false", "true"},
		{".github/scripts/verify-appimage-image-provenance.sh", "false", "false", "true"},
	} {
		t.Run(candidate.path, func(t *testing.T) {
			dir := t.TempDir()
			git := func(args ...string) string {
				t.Helper()
				cmd := exec.Command("git", append([]string{"-c", "user.name=AppImage fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
				result, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("fixture git %v: %v: %s", args, err, result)
				}
				return strings.TrimSpace(string(result))
			}
			git("init", "-q", "-b", "main")
			git("commit", "-q", "--allow-empty", "-m", "base fixture")
			git("switch", "-qc", "candidate")
			path := filepath.Join(dir, candidate.path)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("candidate fixture"), 0o600); err != nil {
				t.Fatal(err)
			}
			git("add", "--", candidate.path)
			git("commit", "-qm", "candidate fixture")
			git("switch", "-q", "main")
			git("merge", "-q", "--no-ff", "--no-edit", "candidate")
			source := git("rev-parse", "HEAD")
			for _, valid := range []bool{true, false} {
				outputPath := filepath.Join(dir, "valid-output")
				if !valid {
					tree := git("rev-parse", "HEAD^{tree}")
					if err := os.Remove(filepath.Join(dir, ".git", "objects", tree[:2], tree[2:])); err != nil {
						t.Fatal(err)
					}
					outputPath = filepath.Join(dir, "invalid-output")
				}
				cmd := exec.Command("bash", "-euo", "pipefail", "-c", step.Run)
				cmd.Dir = dir
				cmd.Env = append(os.Environ(), "GITHUB_SHA="+source, "GITHUB_OUTPUT="+outputPath)
				result, err := cmd.CombinedOutput()
				if (err == nil) != valid {
					t.Fatalf("recipe classification (valid=%t): %v: %s", valid, err, result)
				}
				data, err := os.ReadFile(outputPath)
				if !valid {
					if !os.IsNotExist(err) {
						t.Fatal("Git failure advertised a toolchain route")
					}
					continue
				}
				want := "bootstrap-builder=" + candidate.builder + "\ntest-verifier-from-source=" + candidate.verifier + "\npins-changed=" + candidate.pins + "\n"
				if err != nil || string(data) != want {
					t.Fatalf("route=%q err=%v, want %q", data, err, want)
				}
			}
		})
	}
}

// These are release-policy checks; cryptographic behavior is exercised by appimage-verifier-test.py.
func TestAppImageValidationHasNoSigningOrPublicationAuthority(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-appimage.yml")
	build := mustJob(t, workflow, "build")
	if build.If != "${{ "+appimageDirectInvocation+" }}" {
		t.Fatal("direct unsigned validation must execute on the dispatch ref without reusable rebuilding")
	}
	if build.Environment != nil {
		t.Fatalf("unsigned validation can access environment %#v", build.Environment)
	}
	mustEffectivePermission(t, workflow, build, "contents", "read")
	build.Steps = append(build.Steps, mustReadCompositeActionDoc(t, ".github/actions/build-appimage/action.yml").Runs.Steps...)
	for _, step := range build.Steps {
		for index, text := range append([]string{step.Run, step.Uses}, appImageEnvValues(step.Env)...) {
			for _, forbidden := range []string{"secrets.", "--sign", "sign-and-attest", "stage-release", "signpath"} {
				if strings.Contains(strings.ToLower(text), forbidden) {
					if forbidden == "stage-release" && index == 0 && appImageReadsOnlyOwnershipManifest(text) {
						continue
					}
					t.Fatalf("unsigned validation step %q contains %q", step.Name, forbidden)
				}
			}
		}
	}
	sign := mustJob(t, workflow, "sign")
	if sign.If != nativeSigningGuard("build-appimage") {
		t.Fatalf("production signing guard = %q", sign.If)
	}
	if releaseEnvironmentName(sign.Environment) != "release" {
		t.Fatal("production AppImage signing requires the release environment")
	}
	download := mustStepNamed(t, sign, "Download same-run signing input")
	if download.With["artifact-ids"] != "${{ inputs.signing_input_id || needs.build.outputs.signing-input-id }}" || download.With["digest-mismatch"] != "error" || download.With["merge-multiple"] != true {
		t.Fatal("signing must consume the exact source-bound immutable carrier ID for either invocation")
	}
	for _, crossRun := range []string{"github-token", "run-id", "repository", "name", "pattern"} {
		if _, exists := download.With[crossRun]; exists {
			t.Fatalf("same-run signing input must not override %s", crossRun)
		}
	}
	input := mustStepNamed(t, sign, "Check and extract signing input")
	if input.Env["EXPECTED_SHA256"] != "${{ inputs.signing_input_sha256 || needs.build.outputs.signing-input-sha256 }}" {
		t.Fatal("signing must check the source-bound AppDir tar digest separately from the carrier ZIP digest")
	}
	mustContain(t, input.Run, `sha256sum --check --strict --status`)
	mustContain(t, input.Run, `.github/scripts/extract-appimage-appdir.py`)
	for _, job := range []workflowJob{build, sign} {
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/checkout@") && (step.With["ref"] != "${{ github.sha }}" || step.With["persist-credentials"] != false) {
				t.Fatal("AppImage jobs must check out the exact workflow source SHA without stored credentials")
			}
		}
	}
	if mustJob(t, workflow, "release").Needs != "sign" {
		t.Fatal("release publication must depend on verified production signing")
	}
}

func TestAppImageProductionTrustPrecedesArtifactPublication(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-appimage.yml")
	sign := mustJob(t, workflow, "sign")
	pack := mustStepNamed(t, sign, "Build signed AppImage")
	mustContain(t, pack.Run, ".expected_fingerprint")
	mustContain(t, pack.Run, ".github/scripts/sign-appimage.sh")
	mustContain(t, pack.Env["GPG_PRIVATE_KEY"], "secrets.APPIMAGE_GPG_PRIVATE_KEY")
	container := mustReadRepoFile(t, ".github/toolchains/appimage-signer/sign.sh")
	mustContain(t, container, `--sign --sign-key "$fingerprint"`)
	mustContain(t, container, `--runtime-file /tools/runtime`)
	mustContain(t, container, `[[ $actual == "$fingerprint" ]]`)
	verify := mustStepNamed(t, sign, "Verify AppImage signature")
	whenSigning := "${{ (" + appimageDirectInvocation + ") || steps.inventory.outputs.state == 'missing' }}"
	if verify.If != whenSigning || pack.If != whenSigning || mustStepNamed(t, sign, "Upload signed artifacts").If != whenSigning ||
		(verify.ContinueOnError != nil && verify.ContinueOnError != false) {
		t.Fatal("cryptographic AppImage verification must block every fresh signing and upload; complete-owner reuse skips them together")
	}
	mustContain(t, verify.Run, `bash .github/scripts/run-appimage-verifier.sh "$APPIMAGE_VERIFIER_IMAGE" "$APP"`)
	mustContain(t, verify.Run, `bash .github/scripts/verify-appimage-zsync.sh "$APPIMAGE_SIGNER_IMAGE" "$APP"`)
	rawVerified, inputChecked, verified := false, false, false
	for _, step := range sign.Steps {
		switch step.Name {
		case "Verify AppImage raw payload":
			rawVerified = step.If == whenSigning && step.ContinueOnError != true
		case "Check and extract signing input":
			if !rawVerified {
				t.Fatal("the materials-verified raw payload must precede signing input extraction")
			}
			inputChecked = step.If == whenSigning && step.ContinueOnError != true
		case pack.Name:
			if !inputChecked {
				t.Fatal("credentialed signing must follow the blocking raw-to-carrier check")
			}
		}
		if step.Name == verify.Name {
			verified = true
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") && !verified {
			t.Fatal("production artifact upload precedes cryptographic verification")
		}
	}
	var manifest struct {
		ExpectedFingerprint string `json:"expected_fingerprint"`
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/appimage-verifier/manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	documentation := strings.ReplaceAll(mustReadRepoFile(t, "SIGNING.md"), " ", "")
	mustContain(t, documentation, manifest.ExpectedFingerprint)
}

func TestAppImageSigningToolsPulledBeforeReleaseCredentials(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-appimage.yml")
	if _, exists := workflow.Jobs["prepare-signing-tools"]; exists {
		t.Fatal("release signing must use pinned images without a source tool carrier")
	}
	sign := mustJob(t, workflow, "sign")
	provenance := mustStepNamed(t, sign, "Verify AppImage signing image provenance")
	pull := mustStepNamed(t, sign, "Pull pinned AppImage signing and verification images")
	pack := mustStepNamed(t, sign, "Build signed AppImage")
	mustEffectivePermission(t, workflow, sign, "attestations", "read")
	whenSigning := "${{ (" + appimageDirectInvocation + ") || steps.inventory.outputs.state == 'missing' }}"
	if provenance.If != whenSigning || pull.If != whenSigning || pack.If != whenSigning ||
		(provenance.ContinueOnError != nil && provenance.ContinueOnError != false) {
		t.Fatal("provenance failure must block fresh signing, and complete owner reuse must skip the same steps")
	}
	if provenance.Shell != "bash" || provenance.Run != "bash .github/scripts/verify-appimage-image-provenance.sh signer verifier" ||
		len(provenance.Env) != 1 || provenance.Env["GH_TOKEN"] != "${{ github.token }}" || sign.Env["GH_TOKEN"] != "" {
		t.Fatal("signing provenance must verify the two pinned images with a step-scoped read token")
	}
	if len(pull.Env) != 0 || strings.Contains(pull.Run, "secrets.") || (pull.ContinueOnError != nil && pull.ContinueOnError != false) {
		t.Fatal("the image pull must run without secrets and block signing on failure")
	}
	mustContainInOrder(t, pull.Run,
		"set -euo pipefail",
		`signer=$(bash .github/scripts/pull-appimage-image.sh signer)`,
		`verifier=$(bash .github/scripts/pull-appimage-image.sh verifier)`,
		`printf 'APPIMAGE_SIGNER_IMAGE=%s\n' "$signer"`,
		`printf 'APPIMAGE_VERIFIER_IMAGE=%s\n' "$verifier"`,
		`>> "$GITHUB_ENV"`)
	verified, pulled := false, false
	for _, step := range sign.Steps {
		switch step.Name {
		case provenance.Name:
			verified = true
		case pull.Name:
			if !verified {
				t.Fatal("image pull must follow the blocking role provenance check")
			}
			pulled = true
		case pack.Name:
			if !pulled {
				t.Fatal("both attested images must be available before the signing step receives the key")
			}
		}
		for _, forbidden := range []string{"sudo apt", "prepare-appimage-signer.sh", "install-appimage-verifier.sh", "appimage-signing-bundle"} {
			if strings.Contains(step.Run, forbidden) {
				t.Fatalf("release signing step %q reacquires source tools via %q", step.Name, forbidden)
			}
		}
	}
}

func TestAppImageManifestReadDoesNotPermitPublicationCommands(t *testing.T) {
	read := `canonical=$(bash .github/actions/stage-release/release-manifest.sh "$SOURCE_VERSION")`
	gate := `bash .github/actions/stage-release/release-gate.sh upload 3.0`
	for _, tc := range []struct {
		name, run string
		wantRead  bool
	}{
		{"canonical read", read, true},
		{"source digest read", `actual=$(bash .github/actions/stage-release/release-manifest.sh "$SOURCE_VERSION" | sha256sum)`, true},
		{"owner digest read", `digest=$(bash .github/actions/stage-release/release-manifest.sh "$version" | sha256sum)`, true},
		{"gate", gate, false},
		{"gate appended to read", read + "; " + gate, false},
		{"gate after read", read + "\n" + gate, false},
		{"publication action", "./.github/actions/stage-release", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := appImageReadsOnlyOwnershipManifest(tc.run); got != tc.wantRead {
				t.Fatalf("read-only ownership command = %v, want %v", got, tc.wantRead)
			}
		})
	}
}

func appImageReadsOnlyOwnershipManifest(run string) bool {
	read := false
	for _, line := range strings.Split(run, "\n") {
		if !strings.Contains(strings.ToLower(line), "stage-release") {
			continue
		}
		switch strings.TrimSpace(line) {
		case `canonical=$(bash .github/actions/stage-release/release-manifest.sh "$SOURCE_VERSION")`,
			`actual=$(bash .github/actions/stage-release/release-manifest.sh "$SOURCE_VERSION" | sha256sum)`,
			`digest=$(bash .github/actions/stage-release/release-manifest.sh "$version" | sha256sum)`:
			read = true
		default:
			return false
		}
	}
	return read
}

func appImageEnvValues(env map[string]string) []string {
	values := make([]string, 0, len(env))
	for _, value := range env {
		values = append(values, value)
	}
	return values
}
