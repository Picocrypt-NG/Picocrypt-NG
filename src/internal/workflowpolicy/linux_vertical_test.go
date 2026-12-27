package workflowpolicy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

// These are release policy and packaging-transfer checks, not product coverage.
func TestLinuxReleaseKeepsNativeBuildAndPackagingSteps(t *testing.T) {
	content := strings.ReplaceAll(mustReadRepoFile(t, ".github/actions/build-linux/action.yml"), "inputs.", "matrix.")
	var action struct {
		Runs struct {
			Steps []map[string]any `yaml:"steps"`
		} `yaml:"runs"`
	}
	if err := yaml.Unmarshal([]byte(content), &action); err != nil {
		t.Fatal(err)
	}
	var frozen []map[string]any
	active := false
	for _, step := range action.Runs.Steps {
		if step["name"] == "Prepare verified Linux build materials" {
			active = true
		}
		if active {
			name := step["name"].(string)
			run, _ := step["run"].(string)
			ubuntuSmoke := strings.Contains(run, ".github/scripts/check-ubuntu-deb.sh")
			if ubuntuSmoke && step["shell"] != "bash" {
				t.Fatal("test installation on the Ubuntu hosts outside the offline build container")
			}
			if name == "Install and smoke test native Linux packages" &&
				(step["shell"] != "bash" || step["if"] != "matrix.build_deb == 'true'" ||
					step["run"] != "bash .github/scripts/check-native-linux-packages.sh out Picocrypt-NG/Picocrypt-NG/usr") {
				t.Fatal("native package installation must use the distribution smoke containers on AMD64")
			}
			shell := "bash .github/scripts/run-linux-release-build.sh {0}"
			if name == "Run tests" {
				shell = "bash .github/scripts/run-linux-release-build.sh --native-tests {0}"
			}
			if name != "Prepare verified Linux build materials" && name != "Check Windows installer and metadata contracts" &&
				name != "Test browser PCV3 and legacy compatibility" &&
				name != "Install and smoke test native Linux packages" &&
				name != "Prepare to upload artifacts" && !ubuntuSmoke && step["shell"] != shell {
				t.Fatalf("Linux production step %s must run in the prepared offline container", name)
			}
			delete(step, "shell")
			if run, ok := step["run"].(string); ok {
				step["run"] = normalizeLinuxBuildRun(run)
			}
			if step["name"] == "Test browser PCV3 and legacy compatibility" && step["run"] == ".github/scripts/test-wasm.sh" {
				step["timeout-minutes"] = 45
			}
			if env, ok := step["env"].(map[string]any); ok {
				for name, value := range env {
					if value != "${{ matrix."+strings.ToLower(name)+" }}" {
						t.Fatalf("unexpected Linux step environment binding %s=%v", name, value)
					}
				}
				delete(step, "env")
			}
			frozen = append(frozen, step)
		}
		if step["name"] == "Prepare to upload artifacts" {
			break
		}
	}
	data, err := json.Marshal(frozen)
	if err != nil {
		t.Fatal(err)
	}
	// Freeze the native tests, WASM compatibility, GUI smoke and all three package formats.
	const want = "881d12d54a4db1a49ea59fd0cf86a802d28c59974ebd8aef51cc55a2e7b9a957"
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want {
		t.Fatalf("Linux release packaging steps changed: digest %s, want %s", got, want)
	}
}

func TestLinuxReleaseRunsWindowsToolChecksOnceOutsideOfflineBuild(t *testing.T) {
	const path = ".github/actions/build-linux/action.yml"
	const hostStep = "Check Windows installer and metadata contracts"
	const selector = "host_tests='^TestWindows(ReusablePinnedGHInstallerPowerShellParses|PayloadMetadataUsesCanonicalBytesAndRefusesInvalidFiles|ReusableInputMetadataBindsBothIndependentCarriers)$'"
	action := mustReadCompositeActionDoc(t, path)
	host := mustCompositeStepNamed(t, action, hostStep)
	if host.Shell != "bash" || host.If != "" || (host.ContinueOnError != nil && host.ContinueOnError != false) {
		t.Fatal("PowerShell and jq binary-mode checks must be required on both Linux release runners")
	}
	mustContainInOrder(t, mustReadRepoFile(t, path),
		"name: Prepare verified Linux build materials",
		"name: "+hostStep,
		"name: Run tests",
	)
	mustContainInOrder(t, host.Run, "set -euo pipefail", selector, "go -C src test -v -count=1",
		`-run "$host_tests" ./internal/workflowpolicy |`, `!passed["TestWindowsReusablePinnedGHInstallerPowerShellParses"]`,
		`!passed["TestWindowsPayloadMetadataUsesCanonicalBytesAndRefusesInvalidFiles"]`,
		`!passed["TestWindowsReusableInputMetadataBindsBothIndependentCarriers"]`, "exit 1")
	suite := mustCompositeStepNamed(t, action, "Run tests")
	if suite.Shell != "bash .github/scripts/run-linux-release-build.sh --native-tests {0}" {
		t.Fatal("the native suite must run offline with visibility of ancestor memory limits")
	}
	mustContainInOrder(t, suite.Run, "/proc/self/mountinfo", selector, `-skip "$host_tests" "${packages[@]}"`, `-skip "$host_tests" ./...`)
	wrapper := mustReadRepoFile(t, ".github/scripts/run-linux-release-build.sh")
	mustContainInOrder(t, wrapper, "test_options=()", `if [[ ${1:-} == --native-tests ]]; then`, "test_options=(--cgroupns=host)",
		"exec docker run", "--network none", "--cap-drop ALL", "--security-opt no-new-privileges", `--user "$(id -u):$(id -g)"`, `"${test_options[@]}"`)
}

func normalizeLinuxBuildRun(run string) string {
	for _, name := range []string{"ARCH", "UPX_PKG", "UPX_SHA256", "GUI_BINARY", "CLI_BINARY", "BUILD_DEB"} {
		run = strings.ReplaceAll(run, `"$`+name+`"/upx`, "$"+name+"/upx")
		run = strings.ReplaceAll(run, "$"+name, "${{ matrix."+strings.ToLower(name)+" }}")
	}
	run = strings.ReplaceAll(run, `"https://github.com/upx/upx/releases/download/v5.3.0/${{ matrix.upx_pkg }}.tar.xz"`, `https://github.com/upx/upx/releases/download/v5.3.0/${{ matrix.upx_pkg }}.tar.xz`)
	return strings.ReplaceAll(run, "timeout --kill-after=30s 45m .github/scripts/test-wasm.sh", ".github/scripts/test-wasm.sh")
}

func linuxBuildPolicyJob(t *testing.T, path string) workflowJob {
	t.Helper()
	if path != ".github/workflows/build-linux.yml" {
		return mustJob(t, mustReadWorkflowDoc(t, path), "build")
	}
	action := mustReadCompositeActionDoc(t, ".github/actions/build-linux/action.yml")
	for i := range action.Runs.Steps {
		action.Runs.Steps[i].Run = normalizeLinuxBuildRun(action.Runs.Steps[i].Run)
	}
	return workflowJob{Steps: action.Runs.Steps}
}

func TestValidationKeepsReadOnlyCeilingAndNativeLinuxSubgraph(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/release.yml")
	if !reflect.DeepEqual(workflow.Permissions, map[string]string{"contents": "read", "actions": "read"}) {
		t.Fatalf("validation permission ceiling = %#v", workflow.Permissions)
	}
	mode := workflow.On.WorkflowDispatch.Inputs["mode"]
	if mode.Default != "validation" || len(workflow.On.OtherEvents) != 0 {
		t.Fatal("the pilot must default to manual validation")
	}
	validationJobs := []string{"prepare", "verify-linux", "verify-platforms", "validation", "result"}
	for _, producer := range fullValidationProducers() {
		validationJobs = append(validationJobs, producer.job)
	}
	for _, name := range validationJobs {
		job := mustJob(t, workflow, name)
		if job.Uses != "" || job.Environment != nil || job.ContinueOnError == true {
			t.Fatalf("%s must remain an ordinary blocking job under the read-only ceiling", name)
		}
		for scope, permission := range job.Permissions {
			if permission != "none" && workflow.Permissions[scope] != permission && !isAppImageAttestationRead(name, scope, permission) {
				t.Fatalf("%s exceeds the read-only permission ceiling for %s", name, scope)
			}
		}
		for _, step := range job.Steps {
			if strings.Contains(step.Uses, "sign-and-attest") || strings.Contains(step.Uses, "stage-release") || strings.Contains(step.Run, "secrets.") {
				t.Fatalf("validation job %s contains a signing/publication capability", name)
			}
			if strings.HasPrefix(step.Uses, "actions/checkout@") && (step.With["ref"] != "${{ github.sha }}" || step.With["persist-credentials"] != false) {
				t.Fatalf("%s checkout must bind the immutable event SHA without credentials", name)
			}
		}
	}
	for _, path := range []string{".github/workflows/build-linux.yml", ".github/workflows/release.yml"} {
		w := mustReadWorkflowDoc(t, path)
		for arch, runner := range map[string]string{"amd64": "ubuntu-24.04", "arm64": "ubuntu-24.04-arm"} {
			job := mustJob(t, w, "build-"+arch)
			wantNeeds := "prepare"
			if path == ".github/workflows/release.yml" {
				wantNeeds = "[prepare resolve-stage]"
			}
			if job.RunsOn != runner || fmt.Sprint(job.Needs) != wantNeeds || len(job.Strategy.Matrix.Include) != 0 {
				t.Fatalf("%s %s must expose one native producer", path, arch)
			}
			build := mustHaveStepUsingPrefix(t, job, "./.github/actions/build-linux")
			gui, cli, deb, upxHash := "Picocrypt-NG", "Picocrypt-NG-cli", "true", "79cea8a50b6fa102d10c7b79a419cd77dead3cc2d78661de2dc5e5815dc505c1"
			if arch == "arm64" {
				gui, cli, deb, upxHash = "Picocrypt-NG-arm64", "Picocrypt-NG-cli-arm64", "false", "2a4afa860ac7aa6968f88df7841823746e5d00ba56affdf9342c2f5254fb776f"
			}
			for key, want := range map[string]string{"gui_binary": gui, "cli_binary": cli, "build_deb": deb, "upx_pkg": "upx-5.3.0-" + arch + "_linux", "upx_sha256": upxHash} {
				if build.With[key] != want {
					t.Fatalf("%s %s changed frozen Linux packaging input %s", path, arch, key)
				}
			}
			if build.With["arch"] != arch || build.With["source-sha"] != "${{ needs.prepare.outputs.source-sha }}" ||
				build.With["version"] != "${{ needs.prepare.outputs.version }}" || build.With["manifest-digest"] != "${{ needs.prepare.outputs.manifest-digest }}" {
				t.Fatalf("%s %s must bind prepare outputs", path, arch)
			}
			for _, output := range []string{"artifact-id", "artifact-digest", "run-attempt"} {
				if job.Outputs[output] != "${{ steps.build.outputs."+output+" }}" {
					t.Fatalf("%s %s loses immutable producer output %s", path, arch, output)
				}
			}
		}
	}
	prepare := mustJob(t, workflow, "prepare")
	bind := mustStepNamed(t, prepare, "Bind source and canonical manifest")
	mustContain(t, bind.Run, `case "$MODE" in`)
	mustContain(t, bind.Run, `validation) ;;`)
	verify := mustJob(t, workflow, "verify-linux")
	if verify.If != "${{ !cancelled() && (inputs.mode == 'validation' || inputs.mode == 'stage' || (inputs.mode == 'append' && inputs.platform == 'linux')) }}" {
		t.Fatal("Linux verification must handle producer failures in validation and stage while skipping cancelled runs and publication")
	}
	requireBuilds := mustStepNamed(t, verify, "Require both Linux producers")
	if verify.Steps[0].Name != requireBuilds.Name || requireBuilds.If != "" ||
		(requireBuilds.ContinueOnError != nil && requireBuilds.ContinueOnError != false) ||
		requireBuilds.Env["AMD64_RESULT"] != "${{ needs.build-amd64.result }}" ||
		requireBuilds.Env["ARM64_RESULT"] != "${{ needs.build-arm64.result }}" {
		t.Fatal("Linux verification must gate artifact access on both producer results")
	}
	mustContain(t, requireBuilds.Run, `[[ "$AMD64_RESULT" == success && "$ARM64_RESULT" == success ]]`)
	mustContain(t, mustStepNamed(t, verify, "Report Linux validation scope").Run, "Linux primary assets: built 7, verified 7")
}

func TestLinuxUnsignedOwnerDispatchVerifiesArtifactsBeforeSigning(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-linux.yml")
	verify := mustJob(t, workflow, "verify-linux")
	if workflow.On.WorkflowDispatch.Inputs["publish_release"].Default != false || len(workflow.On.OtherEvents) != 1 || workflow.On.OtherEvents["workflow_call"] == nil {
		t.Fatal("the registered Linux owner must retain its default unsigned manual dispatch")
	}
	if verify.If != "${{ always() && "+linuxDirectInvocation+" }}" || fmt.Sprint(verify.Needs) != "[prepare build-amd64 build-arm64]" {
		t.Fatal("unsigned dispatch must run the verifier and reject failed, skipped or cancelled producers")
	}
	coordinator := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/release.yml"), "verify-linux")
	if !reflect.DeepEqual(coordinator.Needs, verify.Needs) ||
		coordinator.RunsOn != verify.RunsOn || coordinator.TimeoutMinutes != verify.TimeoutMinutes || !reflect.DeepEqual(coordinator.Env, verify.Env) {
		t.Fatal("the owner and coordinator must retain the same Linux artifact source and execution boundary")
	}
	if !reflect.DeepEqual(mustHaveStepUsingPrefix(t, verify, "actions/checkout@"), mustHaveStepUsingPrefix(t, coordinator, "actions/checkout@")) {
		t.Fatal("the owner and coordinator must retain the same source-pinned Linux verifier checkout")
	}
	for _, name := range []string{
		"Require both Linux producers", "Setup pinned GitHub CLI", "Verify immutable Linux artifact metadata",
		"Download Linux AMD64 artifact", "Download Linux ARM64 artifact", "Verify Linux payload manifests",
	} {
		if !reflect.DeepEqual(mustStepNamed(t, verify, name), mustStepNamed(t, coordinator, name)) {
			t.Fatalf("%s must execute identically in the owner and coordinator", name)
		}
	}
	release := mustJob(t, workflow, "release")
	if fmt.Sprint(release.Needs) != "[prepare build-amd64 build-arm64 verify-linux]" {
		t.Fatal("Linux signing must require successful read-only artifact verification")
	}
	if release.If != "${{ github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' && inputs.publish_release && "+linuxDirectInvocation+" }}" {
		t.Fatal("artifact validation must not relax the existing main-branch publication guard")
	}
}

func TestLinuxArtifactConsumersUseExactIDsAndBlockingDigestChecks(t *testing.T) {
	for path, jobName := range map[string]string{".github/workflows/build-linux.yml": "release", ".github/workflows/release.yml": "verify-linux"} {
		job := mustJob(t, mustReadWorkflowDoc(t, path), jobName)
		var order []string
		for _, step := range job.Steps {
			if step.Name == "Verify immutable Linux artifact metadata" || step.Name == "Verify Linux payload manifests" {
				order = append(order, step.Name)
			}
			if !strings.HasPrefix(step.Uses, "actions/download-artifact@") {
				continue
			}
			order = append(order, step.Name)
			arch := "amd64"
			if strings.Contains(step.Name, "ARM64") {
				arch = "arm64"
			}
			if step.With["artifact-ids"] != "${{ needs.build-"+arch+".outputs.artifact-id }}" ||
				step.With["path"] != "artifacts/build-linux-"+arch || step.With["merge-multiple"] != true || step.With["digest-mismatch"] != "error" {
				t.Fatalf("%s %s must download one exact ID with a blocking ZIP digest and stable release path", path, step.Name)
			}
			if step.With["name"] != nil || step.With["pattern"] != nil {
				t.Fatal("artifact names must not select replacement bytes")
			}
		}
		want := []string{"Verify immutable Linux artifact metadata", "Download Linux AMD64 artifact", "Download Linux ARM64 artifact", "Verify Linux payload manifests"}
		if !reflect.DeepEqual(order, want) {
			t.Fatalf("%s artifact verification order = %v", path, order)
		}
	}
	action := mustReadCompositeActionDoc(t, ".github/actions/build-linux/action.yml")
	var outputs struct {
		Outputs map[string]struct {
			Value string `yaml:"value"`
		} `yaml:"outputs"`
	}
	if err := yaml.Unmarshal([]byte(mustReadRepoFile(t, ".github/actions/build-linux/action.yml")), &outputs); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"artifact-id", "artifact-digest"} {
		if outputs.Outputs[name].Value != "${{ steps.upload.outputs."+name+" }}" {
			t.Fatalf("%s must come directly from the official uploader", name)
		}
	}
	upload := mustCompositeStepNamed(t, action, "Upload artifacts")
	if upload.With["name"] != "build-linux-${{ inputs.arch }}-attempt-${{ github.run_attempt }}" || upload.With["overwrite"] != false || upload.With["retention-days"] != 7 {
		t.Fatal("a rerun must keep the original immutable artifact rather than overwrite it")
	}
}

func TestLinuxArtifactConsumersInstallTheChecksumLockedGitHubCLI(t *testing.T) {
	for path, job := range map[string]string{".github/workflows/build-linux.yml": "release", ".github/workflows/release.yml": "verify-linux"} {
		mustHaveStepUsingPrefix(t, mustJob(t, mustReadWorkflowDoc(t, path), job), "./.github/actions/setup-gh")
	}
	var pin struct{ Version, URL, SHA256 string }
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/github-cli.json")), &pin); err != nil {
		t.Fatal(err)
	}
	if pin.Version != "2.105.0" || pin.URL != "https://github.com/cli/cli/releases/download/v2.105.0/gh_2.105.0_linux_amd64.tar.gz" || pin.SHA256 != "79e7ab5db738c48777b696e374f8b428f0647debfb424f44d2f426370407fe2f" {
		t.Fatal("GitHub CLI must retain the previously verified official archive pin")
	}
	install := mustCompositeStepNamed(t, mustReadCompositeActionDoc(t, ".github/actions/setup-gh/action.yml"), "Install checksum-locked GitHub CLI")
	mustContainInOrder(t, install.Run, `test "$(uname -s)" = Linux`, `test "$(uname -m)" = x86_64`, `--proto '=https' --proto-redir '=https'`, `sha256sum --check --strict --status`, `--strip-components=2 "gh_${version}_linux_amd64/bin/gh"`, `banner=$("$destination/gh" --version)`, `echo "$destination" >> "$GITHUB_PATH"`)
	mustNotContain(t, install.Run, "head -")
}
