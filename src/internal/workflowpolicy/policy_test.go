package workflowpolicy

import (
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v4"
)

func TestStaticChecksWorkflowEnforcesFormatVetLintAndVuln(t *testing.T) {
	const path = ".github/workflows/pr-static-checks.yml"
	workflow := mustReadWorkflowDoc(t, path)

	// Least-privilege, like every other PR workflow.
	mustPermission(t, workflow.Permissions, "contents", "read")

	job := mustJob(t, workflow, "static-checks")

	gofmtStep := mustStepNamed(t, job, "Check formatting (gofmt)")
	mustContain(t, gofmtStep.Run, "gofmt -l")

	vetStep := mustStepNamed(t, job, "Vet")
	mustContain(t, vetStep.Run, "go vet")
	mustContain(t, vetStep.Run, "./...")

	lintStep := mustStepNamed(t, job, "Lint (golangci-lint)")
	mustContain(t, lintStep.Run, "golangci-lint run")
	mustContain(t, lintStep.Run, "./...")
	// golangci-lint must be pinned to an explicit version (the v2 config is
	// version-sensitive); @latest would make CI non-reproducible.
	mustMatch(t, lintStep.Run, `golangci-lint/v2/cmd/golangci-lint@v[0-9]+\.[0-9]+\.[0-9]+`)
	mustNotContain(t, lintStep.Run, "golangci-lint/v2/cmd/golangci-lint@latest")

	vulnStep := mustStepNamed(t, job, "Vulnerability scan (govulncheck)")
	mustContain(t, vulnStep.Run, "govulncheck")
	mustContain(t, vulnStep.Run, "./...")

	content := mustReadWorkflow(t, path)
	mustContain(t, content, "pull_request:")
}

const pinnedUVLinuxAMD64SHA256 = "bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c"

func TestStaticChecksWorkflowEnforcesToolingIntegration(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-static-checks.yml")
	job := mustJob(t, workflow, "static-checks")
	setup := mustStepNamed(t, job, "Setup uv for tooling tests")
	mustMatch(t, setup.Uses, `^astral-sh/setup-uv@[0-9a-f]{40}$`)
	if setup.With["version"] != "0.13.10" {
		t.Fatalf("tooling uv version = %#v, want pinned 0.13.10", setup.With["version"])
	}
	if setup.With["checksum"] != pinnedUVLinuxAMD64SHA256 || setup.With["require-checksums"] != true {
		t.Fatal("tooling uv must require the pinned Linux AMD64 release checksum")
	}
	step := mustStepNamed(t, job, "Test tooling integration")
	if step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) {
		t.Fatal("tooling integration must run unconditionally and propagate failures")
	}
	enabled := strings.Split(step.Env["MISE_ENABLE_TOOLS"], ",")
	slices.Sort(enabled)
	if !slices.Equal(enabled, []string{"go", "golangci-lint", "hk", "jactionlint", "ruff", "shellcheck"}) {
		t.Fatalf("tooling installation scope = %v", enabled)
	}
}

func TestReleaseUploadsNeverOverwriteExistingAssets(t *testing.T) {
	action := mustReadCompositeActionDoc(t, ".github/actions/stage-release/action.yml")
	uploadStep := mustCompositeStepNamed(t, action, "Upload assets to draft release")
	if uploadStep.Uses != "" || uploadStep.Shell != "bash" || uploadStep.Run != `bash "$GITHUB_ACTION_PATH/release-gate.sh" upload "$VERSION"` {
		t.Fatalf("release uploads must use the shared no-overwrite gate: %#v", uploadStep)
	}
	if uploadStep.Env["FILES"] != "${{ inputs.files }}" || uploadStep.Env["VERSION"] != "${{ inputs.version }}" {
		t.Fatalf("release upload gate must receive the exact lane and version: %#v", uploadStep.Env)
	}
}

func TestWorkflowAndCompositeYAMLContainNoDirectReleaseMutation(t *testing.T) {
	root := repoRoot(t)
	var paths []string
	for _, pattern := range []string{
		filepath.Join(root, ".github", "workflows", "*.yml"),
		filepath.Join(root, ".github", "workflows", "*.yaml"),
		filepath.Join(root, ".github", "actions", "*", "action.yml"),
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		paths = append(paths, matches...)
	}
	directCLI := regexp.MustCompile(`(?m)\bgh\s+release\s+(create|upload|edit)\b`)
	directAPI := regexp.MustCompile(`(?m)\bgh\s+api\b[^\n]*(/releases|releases/)`)
	legacyPublish := regexp.MustCompile(`\brelease-gate\.sh["']?\s+publish\b`)
	strictFinalize := regexp.MustCompile(`\brelease-gate\.sh["']?\s+strict-finalize\b`)
	coordinator := filepath.Join(root, ".github", "workflows", "release.yml")
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		source := strings.ReplaceAll(string(content), "\\\n", " ")
		if strings.Contains(source, "softprops/action-gh-release@") {
			t.Fatalf("%s directly invokes softprops instead of the shared release gate", path)
		}
		if directCLI.MatchString(source) || directAPI.MatchString(source) {
			t.Fatalf("%s directly mutates GitHub releases instead of the shared release gate", path)
		}
		if legacyPublish.MatchString(source) || (path != coordinator && strictFinalize.MatchString(source)) {
			t.Fatalf("%s can bypass coordinator publication", path)
		}
	}
}

var externalActionSHARefPattern = regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)

func TestExternalGitHubActionsPinnedToFullSHAWithVersionComment(t *testing.T) {
	actionRef := regexp.MustCompile(`^(?:-\s+)?uses:\s*([^@\s]+)@([0-9a-f]{40})(?:\s+#\s+v[0-9][^\s]*)?$`)
	const checkoutUses = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
	const checkoutRef = checkoutUses + " # v7.0.1"
	checkoutCount := 0
	checkSteps := func(owner string, steps []workflowStep) int {
		t.Helper()
		count := 0
		for _, step := range steps {
			if step.Uses != "" && !strings.HasPrefix(step.Uses, "./") && !externalActionSHARefPattern.MatchString(step.Uses) {
				t.Fatalf("%s parsed external uses = %q; want exactly a 40-hex immutable SHA", owner, step.Uses)
			}
			if !strings.HasPrefix(step.Uses, "actions/checkout@") {
				continue
			}
			count++
			if step.Uses != checkoutUses {
				t.Fatalf("%s checkout uses = %q, want %q", owner, step.Uses, checkoutUses)
			}
		}
		return count
	}
	workflowFiles, err := filepath.Glob(filepath.Join(repoRoot(t), ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatalf("glob workflows: %v", err)
	}
	actionFiles, err := filepath.Glob(filepath.Join(repoRoot(t), ".github", "actions", "*", "action.yml"))
	if err != nil {
		t.Fatalf("glob composite actions: %v", err)
	}

	files := make([]string, 0, len(workflowFiles)+len(actionFiles))
	files = append(files, workflowFiles...)
	files = append(files, actionFiles...)
	for _, absPath := range files {
		relPath, err := filepath.Rel(repoRoot(t), absPath)
		if err != nil {
			t.Fatalf("rel path for %s: %v", absPath, err)
		}
		activeCheckoutCount := 0
		if strings.HasPrefix(relPath, filepath.Join(".github", "workflows")+string(filepath.Separator)) {
			workflow := mustReadWorkflowDoc(t, relPath)
			for jobName, job := range workflow.Jobs {
				if job.Uses != "" && !strings.HasPrefix(job.Uses, "./") && !externalActionSHARefPattern.MatchString(job.Uses) {
					t.Fatalf("%s job %s parsed reusable workflow uses = %q; want an immutable full SHA", relPath, jobName, job.Uses)
				}
				activeCheckoutCount += checkSteps(relPath+" job "+jobName, job.Steps)
			}
		} else {
			action := mustReadCompositeActionDoc(t, relPath)
			activeCheckoutCount += checkSteps(relPath, action.Runs.Steps)
		}
		checkoutCount += activeCheckoutCount
		content := mustReadRepoFile(t, relPath)
		checkoutLineCount := 0
		for lineNo, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.Contains(trimmed, "uses:") {
				continue
			}
			if strings.Contains(trimmed, "uses: ./") {
				continue
			}
			if strings.Contains(trimmed, "uses: actions/checkout@") {
				if got := strings.TrimPrefix(trimmed, "- "); got != "uses: "+checkoutRef {
					t.Fatalf("%s:%d checkout ref = %q, want %q", relPath, lineNo+1, got, "uses: "+checkoutRef)
				}
				checkoutLineCount++
			}
			if !actionRef.MatchString(trimmed) {
				t.Fatalf("%s:%d external action must use a 40-hex SHA and same-line version comment, got %q", relPath, lineNo+1, trimmed)
			}
		}
		if checkoutLineCount != activeCheckoutCount {
			t.Fatalf("%s contains %d checkout uses lines but %d active checkout steps", relPath, checkoutLineCount, activeCheckoutCount)
		}
	}
	if checkoutCount == 0 {
		t.Fatal("no active actions/checkout references found")
	}
}

func TestSignAndAttestUsesApprovedCosign(t *testing.T) {
	const path = ".github/actions/sign-and-attest/action.yml"
	action := mustReadCompositeActionDoc(t, path)
	if action.Runs.Using != "composite" {
		t.Fatalf("sign-and-attest runs.using = %q, want composite", action.Runs.Using)
	}
	installStep := mustCompositeStepNamed(t, action, "Install cosign")

	const installerRef = "sigstore/cosign-installer@881c63bd87e38389154debd8331404ce7ca8a3ab"
	if installStep.Uses != installerRef {
		t.Fatalf("Install cosign uses = %q, want %q", installStep.Uses, installerRef)
	}
	if got := installStep.With["cosign-release"]; got != "v3.1.6" {
		t.Fatalf("Install cosign cosign-release = %#v, want v3.1.6", got)
	}

	content := mustReadRepoFile(t, path)
	const installerLine = "uses: " + installerRef + " # v4.1.4"
	mustMatch(t, content, `(?m)^\s*`+regexp.QuoteMeta(installerLine)+`\s*$`)
	if got := strings.Count(content, installerLine); got != 1 {
		t.Fatalf("cosign installer line count = %d, want exactly 1", got)
	}
	mustNotContain(t, content, "cosign-release: 'v3.1.1'")
	ownership := mustCompositeStepNamed(t, action, "Validate exact release artifact ownership")
	for _, required := range []string{"release-manifest.sh", `test "$(git rev-parse HEAD)" = "$GITHUB_SHA"`, `"$GITHUB_REPOSITORY/.github/workflows/$owner@refs/heads/main"|"$GITHUB_REPOSITORY/.github/workflows/release.yml@refs/heads/main"`, `test "$GITHUB_WORKFLOW_SHA" = "$GITHUB_SHA"`, `[ ! -L "$file" ]`, `[ -s "$file" ]`} {
		mustContain(t, ownership.Run, required)
	}
	provenance := mustCompositeStepNamed(t, action, "Generate build-provenance attestation")
	if provenance.With["subject-path"] != "${{ steps.files.outputs.paths }}" {
		t.Fatal("provenance must attest exactly the artifact paths validated for this workflow owner")
	}
	verify := mustCompositeStepNamed(t, action, "Fail-loud verify (cosign + provenance)")
	if verify.Env["SOURCE_SHA"] != "${{ github.sha }}" || verify.Env["IDENTITY"] != "https://github.com/${{ github.repository }}/.github/workflows/${{ steps.files.outputs.owner }}@refs/heads/main" {
		t.Fatal("signature and provenance must bind the current source and exact workflow identity")
	}
	if provenance.ID != "provenance" || verify.Env["PROVENANCE_BUNDLE"] != "${{ steps.provenance.outputs.bundle-path }}" || verify.Env["CALLER_REF"] != "${{ github.workflow_ref }}" || verify.Env["OWNER"] != "${{ steps.files.outputs.owner }}" {
		t.Fatal("exact verification must consume the real newly generated bundle and owner/caller context")
	}
	if mustCompositeStepNamed(t, action, "Install pinned GitHub CLI").Uses != "./.github/actions/setup-gh" {
		t.Fatal("verified certificate JSON must use the reviewed CLI pin")
	}
	mustContain(t, verify.Run, `--bundle "$PROVENANCE_BUNDLE"`)
	mustContain(t, verify.Run, `--format json > "$verified"`)
	mustContain(t, verify.Run, `verify-certificate.sh" exact "$verified" "$OWNER" "$SOURCE_SHA" "$CALLER_REF" || return 1`)
	for _, restriction := range []string{`--certificate-identity "$IDENTITY"`, `--certificate-github-workflow-sha "$SOURCE_SHA"`, "--certificate-github-workflow-ref refs/heads/main", `--certificate-github-workflow-repository "$REPO"`, `--cert-identity "$IDENTITY"`, `--signer-digest "$SOURCE_SHA"`, "--source-ref refs/heads/main", `--source-digest "$SOURCE_SHA"`, "--predicate-type https://slsa.dev/provenance/v1", "--deny-self-hosted-runners"} {
		mustContain(t, verify.Run, restriction)
	}
}

func TestReleaseJobsRequireMainBranchAndReleaseEnvironment(t *testing.T) {
	for _, tc := range releaseWorkflowCases() {
		t.Run(tc.name, func(t *testing.T) {
			workflow := mustReadWorkflowDoc(t, tc.path)
			releaseJob := mustJob(t, workflow, tc.job)
			wantGuard := directPublicationGuard(tc.name)
			if releaseJob.If != wantGuard {
				t.Fatalf("release job if = %q, want explicit manual release on main", releaseJob.If)
			}
			if got := releaseEnvironmentName(releaseJob.Environment); got != "release" {
				t.Fatalf("release job environment = %#v, want release", releaseJob.Environment)
			}

			content := mustReadWorkflow(t, tc.path)
			mustContain(t, content, "publish_release:")
		})
	}
}

func TestReleaseWorkflowsRequireManualDispatchWithoutDefaultPublication(t *testing.T) {
	for _, tc := range releaseWorkflowCases() {
		t.Run(tc.name, func(t *testing.T) {
			workflow := mustReadWorkflowDoc(t, tc.path)
			if len(workflow.On.OtherEvents) != 1 || workflow.On.OtherEvents["workflow_call"] == nil {
				t.Fatalf("release triggers = %v; want only guarded reuse alongside manual dispatch", workflow.On.OtherEvents)
			}
			input, ok := workflow.On.WorkflowDispatch.Inputs["publish_release"]
			if !ok || input.Type != "boolean" || input.Default != false || input.Required {
				t.Fatalf("publish_release input = %#v; want optional boolean default false", input)
			}
		})
	}
}

func directReleaseInvocation(owner string) string {
	return "github.workflow_ref == format('{0}/.github/workflows/" + owner + ".yml@{1}', github.repository, github.ref)"
}

func directPublicationGuard(owner string) string {
	guard := "github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' && "
	prefix := ""
	switch owner {
	case "build-windows", "build-windows-legacy":
		guard += "!inputs.signpath_test && !inputs.signpath_release_dry_run && inputs.publish_release"
		prefix = "always() && !cancelled() && needs.build.result == 'success' && needs.sign.result == 'success' && "
	case "build-android":
		guard += "inputs.publish_release"
		prefix = "!cancelled() && needs.build.result == 'success' && needs.sign.result == 'success' && "
	case "build-appimage":
		guard += "inputs.publish_release"
		prefix = "!cancelled() && needs.sign.result == 'success' && "
	default:
		guard += "inputs.publish_release"
	}
	return "${{ " + prefix + guard + " && " + directReleaseInvocation(owner) + " }}"
}

func nativeSigningGuard(owner string) string {
	direct := directReleaseInvocation(owner)
	if owner == "build-windows" || owner == "build-windows-legacy" {
		indirect := strings.Replace(direct, " == ", " != ", 1)
		return "${{ always() && !cancelled() && ((" + direct + " && needs.build.result == 'success' && github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' && (inputs.publish_release || inputs.signpath_test || inputs.signpath_release_dry_run)) || (" + indirect + " && needs.inspect.result == 'success' && needs.inspect.outputs.state == 'missing')) }}"
	}
	return "${{ always() && !cancelled() && ((" + direct + " && github.ref == 'refs/heads/main' && github.event_name == 'workflow_dispatch' && inputs.publish_release && needs.build.result == 'success') || (! (" + direct + ") && needs.inspect.result == 'success' && needs.inspect.outputs.state != 'complete')) }}"
}

func androidNativeStepGuard() string {
	return "${{ (" + directReleaseInvocation("build-android") + ") || steps.inventory.outputs.state == 'missing' }}"
}

func releaseWorkflowCases() []struct {
	name string
	path string
	job  string
} {
	return []struct {
		name string
		path string
		job  string
	}{
		{name: "build-android", path: ".github/workflows/build-android.yml", job: "release"},
		{name: "build-appimage", path: ".github/workflows/build-appimage.yml", job: "release"},
		{name: "build-linux", path: ".github/workflows/build-linux.yml", job: "release"},
		{name: "build-macos", path: ".github/workflows/build-macos.yml", job: "release"},
		{name: "build-snapcraft", path: ".github/workflows/build-snapcraft.yml", job: "release"},
		{name: "build-windows", path: ".github/workflows/build-windows.yml", job: "release"},
		{name: "build-windows-legacy", path: ".github/workflows/build-windows-legacy.yml", job: "release"},
	}
}

func TestAppImageSigningSecretsRequireReleaseEnvironment(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-appimage.yml")
	signJob := mustJob(t, workflow, "sign")

	if signJob.If != nativeSigningGuard("build-appimage") {
		t.Fatalf("AppImage signing job if = %q, want explicit publication on main", signJob.If)
	}
	if got := releaseEnvironmentName(signJob.Environment); got != "release" {
		t.Fatalf("AppImage signing job environment = %#v, want release", signJob.Environment)
	}

	buildStep := mustStepNamed(t, signJob, "Build signed AppImage")
	if _, ok := buildStep.Env["GPG_PRIVATE_KEY"]; !ok {
		t.Fatal("AppImage signing job must scope the GPG private key to the isolated signing step")
	}
	if _, ok := buildStep.Env["APPIMAGETOOL_SIGN_PASSPHRASE"]; !ok {
		t.Fatal("AppImage signing job should keep the AppImage passphrase scoped to its build step")
	}
}

func releaseEnvironmentName(env any) string {
	switch v := env.(type) {
	case string:
		return v
	case map[string]any:
		if name, ok := v["name"].(string); ok {
			return name
		}
	}
	return ""
}

func TestBuildPermissionsStayLeastPrivilege(t *testing.T) {
	buildAndroid := mustReadWorkflowDoc(t, ".github/workflows/build-android.yml")
	mustPermission(t, buildAndroid.Permissions, "contents", "read")
	mustEffectivePermission(t, buildAndroid, mustJob(t, buildAndroid, "build"), "contents", "read")
	mustPermission(t, mustJob(t, buildAndroid, "release").Permissions, "contents", "write")

	buildLinux := mustReadWorkflowDoc(t, ".github/workflows/build-linux.yml")
	mustPermission(t, buildLinux.Permissions, "contents", "read")
	for _, name := range []string{"prepare", "build-amd64", "build-arm64"} {
		mustEffectivePermission(t, buildLinux, mustJob(t, buildLinux, name), "contents", "read")
	}
	mustEffectivePermission(t, buildLinux, mustJob(t, buildLinux, "release"), "contents", "write")

	buildMacOS := mustReadWorkflowDoc(t, ".github/workflows/build-macos.yml")
	mustPermission(t, buildMacOS.Permissions, "contents", "read")
	mustEffectivePermission(t, buildMacOS, mustJob(t, buildMacOS, "build"), "contents", "read")
	mustEffectivePermission(t, buildMacOS, mustJob(t, buildMacOS, "release"), "contents", "write")

	buildWindows := mustReadWorkflowDoc(t, ".github/workflows/build-windows.yml")
	mustPermission(t, buildWindows.Permissions, "contents", "read")
	mustEffectivePermission(t, buildWindows, mustJob(t, buildWindows, "build"), "contents", "read")
	mustEffectivePermission(t, buildWindows, mustJob(t, buildWindows, "release"), "contents", "write")

	buildSnapcraft := mustReadWorkflowDoc(t, ".github/workflows/build-snapcraft.yml")
	mustPermission(t, buildSnapcraft.Permissions, "contents", "read")
	mustEffectivePermission(t, buildSnapcraft, mustJob(t, buildSnapcraft, "build-snapcraft"), "contents", "read")
	mustEffectivePermission(t, buildSnapcraft, mustJob(t, buildSnapcraft, "release"), "contents", "write")

	buildAppImage := mustReadWorkflowDoc(t, ".github/workflows/build-appimage.yml")
	mustPermission(t, buildAppImage.Permissions, "contents", "read")
	mustEffectivePermission(t, buildAppImage, mustJob(t, buildAppImage, "build"), "contents", "read")
	mustEffectivePermission(t, buildAppImage, mustJob(t, buildAppImage, "release"), "contents", "write")
}

func TestAppImageWorkflowIsPortableSmokeTestedAndPinned(t *testing.T) {
	const path = ".github/workflows/build-appimage.yml"
	workflow := mustReadWorkflowDoc(t, path)
	build := mustJob(t, workflow, "build")
	build.Steps = mustReadCompositeActionDoc(t, ".github/actions/build-appimage/action.yml").Runs.Steps

	// Portability floor. AppImage was dropped once "for better portability"
	// (Changelog v1.34); building on the newest runner's glibc reproduces that, so the
	// build job pins the oldest supported runner (ubuntu-22.04, glibc 2.35).
	if build.RunsOn != "ubuntu-22.04" {
		t.Fatalf("AppImage build runner = %q, want ubuntu-22.04 portability floor", build.RunsOn)
	}

	// Versioned producer inputs must be hashed before any downloaded code executes.
	fetch := mustStepNamed(t, build, "Fetch and verify AppImage tooling")
	if fetch.If != "" || (fetch.ContinueOnError != nil && fetch.ContinueOnError != false) {
		t.Fatal("AppImage tooling verification must be unconditional and blocking")
	}
	mustContain(t, fetch.Run, `bash .github/scripts/install-appimage-build-tools.sh "$RUNNER_TEMP/picocrypt-release-materials/appimage-tools"`)
	installer := mustReadRepoFile(t, ".github/scripts/install-appimage-build-tools.sh")
	mustContainInOrder(t, installer, `--output "$destination/$name" "$url"`, `actual=$(sha256sum < "$destination/$name")`, `[[ ${actual%% *} == "$expected" ]]`, `chmod +x "$destination/linuxdeploy" "$destination/appimagetool"`)
	var manifest struct {
		Tools []struct {
			Name, Version, URL, SHA256 string
			SourceCommit               string `json:"source_commit"`
			AssetID                    int64  `json:"asset_id"`
		} `json:"tools"`
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/appimage-build.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	wantTools := map[string]string{
		"linuxdeploy":  "linuxdeploy/linuxdeploy",
		"appimagetool": "AppImage/appimagetool",
		"runtime":      "AppImage/type2-runtime",
	}
	for _, tool := range manifest.Tools {
		repository, known := wantTools[tool.Name]
		if !known || !regexp.MustCompile(`^[0-9][0-9A-Za-z.-]*$`).MatchString(tool.Version) ||
			!strings.HasPrefix(tool.URL, "https://github.com/"+repository+"/releases/download/"+tool.Version+"/") ||
			!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(tool.SHA256) ||
			!regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(tool.SourceCommit) || tool.AssetID <= 0 {
			t.Fatalf("AppImage producer input lacks a versioned source and asset pin: %+v", tool)
		}
		delete(wantTools, tool.Name)
	}
	if len(wantTools) != 0 {
		t.Fatalf("AppImage producer inputs missing: %v", wantTools)
	}

	// The produced AppImage must be smoke-tested, or a broken bundle (a shared library
	// that fails to resolve) ships silently. --version drives the embedded CLI
	// (cli.Execute), which exits before Fyne/OpenGL init, so it proves every bundled and
	// host-provided library resolves at process start without needing a display.
	smoke := mustStepNamed(t, build, "Smoke test AppImage")
	if smoke.If != "" || (smoke.ContinueOnError != nil && smoke.ContinueOnError != false) {
		t.Fatal("AppImage smoke execution must be unconditional and blocking")
	}
	for _, command := range []string{
		`VERSION=$(cat VERSION)`,
		`APP="Picocrypt-NG-${VERSION}-x86_64.AppImage"`,
		`out=$("./$APP" --version)`,
		`grep -qi picocrypt <<< "$out"`,
	} {
		mustMatch(t, smoke.Run, `(?m)^[\t ]*`+regexp.QuoteMeta(command)+`[\t ]*$`)
	}
}

func TestMacOSReleaseWorkflowInjectsRootVersionIntoBundleMetadata(t *testing.T) {
	action := mustReadCompositeActionDoc(t, ".github/actions/build-macos/action.yml")
	packageStep := mustCompositeStepNamed(t, action, "Package as .app in a .dmg")

	mustContain(t, packageStep.Run, `plutil -replace CFBundleShortVersionString -string "$(cat VERSION)"`)
	mustContain(t, packageStep.Run, `plutil -replace CFBundleVersion -string "$(cat VERSION)"`)
}

func TestMacOSReleaseWorkflowPublishesCLIFromFlatArtifact(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-macos.yml")
	action := mustReadCompositeActionDoc(t, ".github/actions/build-macos/action.yml")
	releaseJob := mustJob(t, workflow, "release")

	stageStep := mustCompositeStepNamed(t, action, "Stage release artifacts")
	mustContain(t, stageStep.Run, "cp Picocrypt-NG.dmg release-staging/")
	mustContain(t, stageStep.Run, "cp src/Picocrypt-NG-cli-macos release-staging/")
	mustContain(t, stageStep.Run, "test -s release-staging/Picocrypt-NG-cli-macos")

	uploadStep := mustCompositeStepNamed(t, action, "Upload artifacts")
	if uploadStep.With["path"] != "release-staging/" {
		t.Fatalf("macOS upload artifact path = %#v, want flat release-staging/", uploadStep.With["path"])
	}

	mustContainInOrder(t, mustReadWorkflow(t, ".github/workflows/build-macos.yml"),
		"Verify immutable macOS artifact metadata", "Download artifact", "Verify macOS payload manifest", "Sign and attest artifacts")
	mustContain(t, mustStepNamed(t, releaseJob, "Verify macOS payload manifest").Run,
		"bash .github/actions/verify-platform-artifacts/verify-artifacts.sh payload")

	releaseStep := mustStepNamed(t, releaseJob, "Stage release assets")
	files, ok := releaseStep.With["files"].(string)
	if !ok {
		t.Fatalf("macOS release files input = %#v, want string", releaseStep.With["files"])
	}
	mustContain(t, files, "artifacts/build-macos/Picocrypt-NG-cli-macos")
}

func TestWindowsReleaseWorkflowPassesRootVersionToNSIS(t *testing.T) {
	buildJob := windowsBuildPolicyJob(t, ".github/workflows/build-windows.yml", "build")
	nsisStep := mustStepNamed(t, buildJob, "Build NSIS installer")

	mustContainInOrder(t, nsisStep.Run,
		`$version = (Get-Content -Path "VERSION" -Raw).Trim()`,
		`& $env:NSIS_EXE`,
		`"-DVERSION=$version"`,
	)
}

func TestWindowsReleaseAuthenticodeSigningPrecedesPackagingAndSigstore(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-windows.yml")
	buildJob := windowsBuildPolicyJob(t, ".github/workflows/build-windows.yml", "build")
	unsignedUpload := mustStepNamed(t, buildJob, "Upload artifact")
	if got := unsignedUpload.With["name"]; got != "unsigned-windows-attempt-${{ github.run_attempt }}" {
		t.Fatalf("unsigned Windows artifact name = %#v, want per-attempt unsigned-windows carrier", got)
	}
	if got := unsignedUpload.With["retention-days"]; got != windowsSigningInputRetention {
		t.Fatalf("unsigned Windows artifact retention = %#v, want enough time for all coordinator requests", got)
	}

	signJob := mustJob(t, workflow, "sign")

	if signJob.If != nativeSigningGuard("build-windows") {
		t.Fatalf("Windows SignPath job if = %q, want main release, test signing, or release-signing dry-run guard", signJob.If)
	}
	if signJob.TimeoutMinutes != 210 {
		t.Fatalf("Windows SignPath job timeout = %d minutes, want 210 for three one-hour approval windows plus packaging", signJob.TimeoutMinutes)
	}
	if got := releaseEnvironmentName(signJob.Environment); got != "release" {
		t.Fatalf("Windows SignPath job environment = %#v, want release", signJob.Environment)
	}
	mustPermission(t, signJob.Permissions, "actions", "read")
	mustPermission(t, signJob.Permissions, "contents", "read")
	if got := signJob.Env["SIGNPATH_PRODUCTION_CERTIFICATE_SHA256"]; got != "${{ vars.SIGNPATH_PRODUCTION_CERTIFICATE_SHA256 }}" {
		t.Fatalf("production certificate trust anchor = %q, want protected GitHub variable", got)
	}
	if got := signJob.Env["SIGNPATH_SIGNING_POLICY_SLUG"]; got != "${{ inputs.signpath_test && 'test-signing' || 'release-signing' }}" {
		t.Fatalf("Windows SignPath policy routing = %q, want explicit test/release policies", got)
	}
	if got := signJob.Env["SIGNPATH_TEST"]; got != "${{ inputs.signpath_test && 'true' || 'false' }}" {
		t.Fatalf("Windows test-signing verification mode = %q, want exact boolean routing", got)
	}
	if _, ok := signJob.Permissions["contents"]; !ok {
		t.Fatal("Windows SignPath job must declare contents: read explicitly")
	}
	validateMode := mustStepNamed(t, signJob, "Reject conflicting SignPath modes")
	if validateMode.If != "${{ inputs.signpath_test && inputs.signpath_release_dry_run }}" {
		t.Fatalf("Windows SignPath mode validation if = %q, want mutually exclusive test and release dry-run modes", validateMode.If)
	}
	mustContain(t, validateMode.Run, "cannot both be enabled")

	orderedSigningSteps := []string{
		"Download unsigned build artifact",
		"Stage unsigned binaries for SignPath",
		"Upload unsigned binaries for SignPath",
		"Sign binaries with SignPath",
		"Verify signed binaries before packaging",
		"Export unsigned NSIS uninstaller",
		"Upload unsigned uninstaller for SignPath",
		"Sign uninstaller with SignPath",
		"Verify signed uninstaller",
		"Build NSIS installer from signed components",
		"Upload unsigned installer for SignPath",
		"Sign installer with SignPath",
		"Verify final Authenticode artifacts",
		"Upload signed Windows artifacts",
	}
	lastIndex := -1
	for _, name := range orderedSigningSteps {
		index := -1
		for candidateIndex, step := range signJob.Steps {
			if step.Name == name {
				index = candidateIndex
				break
			}
		}
		if index < 0 {
			t.Fatalf("Windows SignPath job is missing step %q", name)
		}
		if index <= lastIndex {
			t.Fatalf("Windows SignPath step %q is out of order; want %s", name, strings.Join(orderedSigningSteps, " < "))
		}
		lastIndex = index
	}

	for _, tc := range []struct {
		name              string
		configurationSlug string
		uploadStepID      string
		outputDirectory   string
	}{
		{name: "Sign binaries with SignPath", configurationSlug: "${{ inputs.batch_windows_components && 'windows-components' || 'windows-binaries' }}", uploadStepID: "upload-signpath-binaries", outputDirectory: "signpath-signed-binaries"},
		{name: "Sign uninstaller with SignPath", configurationSlug: "windows-uninstaller", uploadStepID: "upload-signpath-uninstaller", outputDirectory: "signpath-signed-uninstaller"},
		{name: "Sign installer with SignPath", configurationSlug: "windows-installer", uploadStepID: "upload-signpath-installer", outputDirectory: "signpath-signed-installer"},
	} {
		step := mustStepNamed(t, signJob, tc.name)
		if step.Uses != reviewedWindowsSignPathAction {
			t.Fatalf("%s action = %q, want %q", tc.name, step.Uses, reviewedWindowsSignPathAction)
		}
		for key, want := range map[string]any{
			"api-token":                              "${{ secrets.SIGNPATH_API_TOKEN }}",
			"organization-id":                        "d6e78672-6bae-47d3-b2b8-fa464705b34e",
			"project-slug":                           "${{ vars.SIGNPATH_PROJECT_SLUG }}",
			"signing-policy-slug":                    "${{ env.SIGNPATH_SIGNING_POLICY_SLUG }}",
			"artifact-configuration-slug":            tc.configurationSlug,
			"github-artifact-id":                     "${{ steps." + tc.uploadStepID + ".outputs.artifact-id }}",
			"wait-for-completion":                    true,
			"wait-for-completion-timeout-in-seconds": 3600,
			"output-artifact-directory":              tc.outputDirectory,
		} {
			if got := step.With[key]; got != want {
				t.Fatalf("%s input %s = %#v, want %#v", tc.name, key, got, want)
			}
		}
	}

	verifyFinal := mustStepNamed(t, signJob, "Verify final Authenticode artifacts")
	mustContain(t, verifyFinal.Run, "Get-AuthenticodeSignature")
	mustContain(t, verifyFinal.Run, "GetCertHashString")
	mustContain(t, verifyFinal.Run, "SIGNPATH_PRODUCTION_CERTIFICATE_SHA256")
	mustContain(t, verifyFinal.Run, "TimeStamperCertificate")
	mustContain(t, verifyFinal.Run, "Picocrypt-NG-Setup.exe")
	mustContain(t, verifyFinal.Run, "7z.exe")
	mustContain(t, verifyFinal.Run, "Picocrypt-NG.exe")
	mustContain(t, verifyFinal.Run, "Picocrypt-NG-cli.exe")
	mustContain(t, verifyFinal.Run, "Uninstall.exe")
	mustContain(t, verifyFinal.Run, "Get-FileHash")
	for _, name := range []string{
		"Verify signed binaries before packaging",
		"Verify signed uninstaller",
		"Verify final Authenticode artifacts",
	} {
		if got := mustStepNamed(t, signJob, name).ContinueOnError; got != nil && got != false {
			t.Fatalf("Windows verification step %q continue-on-error = %#v, want blocking", name, got)
		}
	}

	uploadSigned := mustStepNamed(t, signJob, "Upload signed Windows artifacts")
	if got := uploadSigned.With["name"]; got != "${{ inputs.signpath_test && 'signed-windows-TEST-DO-NOT-PUBLISH' || 'signed-windows' }}" {
		t.Fatalf("signed Windows artifact name = %#v, want visibly distinct self-signed test output", got)
	}
	if got := uploadSigned.With["retention-days"]; got != 1 {
		t.Fatalf("signed Windows artifact retention = %#v, want 1 day", got)
	}

	releaseJob := mustJob(t, workflow, "release")
	needs, ok := releaseJob.Needs.([]any)
	if !ok || len(needs) != 2 || needs[0] != "build" || needs[1] != "sign" {
		t.Fatalf("Windows release needs = %#v, want [build sign] so unsigned artifacts cannot bypass SignPath", releaseJob.Needs)
	}
	mustContain(t, releaseJob.If, "!inputs.signpath_test")
	mustContain(t, releaseJob.If, "!inputs.signpath_release_dry_run")
	downloadSigned := mustStepNamed(t, releaseJob, "Download signed artifact")
	if got := downloadSigned.With["name"]; got != "signed-windows" {
		t.Fatalf("Windows release artifact name = %#v, want signed-windows", got)
	}
	orderedReleaseSteps := []string{"Download signed artifact", "Sign and attest artifacts", "Stage release assets"}
	lastIndex = -1
	for _, name := range orderedReleaseSteps {
		index := -1
		for candidateIndex, step := range releaseJob.Steps {
			if step.Name == name {
				index = candidateIndex
				break
			}
		}
		if index < 0 || index <= lastIndex {
			t.Fatalf("Windows release steps must be ordered as %s", strings.Join(orderedReleaseSteps, " < "))
		}
		lastIndex = index
	}
}

func TestWindowsLegacyReleaseUsesSignPathBeforeSigstore(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-windows-legacy.yml")
	buildJob := windowsBuildPolicyJob(t, ".github/workflows/build-windows-legacy.yml", "build")
	unsignedUpload := mustStepNamed(t, buildJob, "Upload artifact")
	if got := unsignedUpload.With["name"]; got != "unsigned-windows-legacy-attempt-${{ github.run_attempt }}" {
		t.Fatalf("unsigned legacy artifact name = %#v, want per-attempt unsigned-windows-legacy carrier", got)
	}
	if got := unsignedUpload.With["retention-days"]; got != windowsSigningInputRetention {
		t.Fatalf("unsigned legacy artifact retention = %#v, want enough time for coordinator continuation", got)
	}

	signJob := mustJob(t, workflow, "sign")
	if signJob.If != nativeSigningGuard("build-windows-legacy") {
		t.Fatalf("legacy SignPath job if = %q, want main release, test signing, or release-signing dry-run guard", signJob.If)
	}
	if signJob.TimeoutMinutes != 75 {
		t.Fatalf("legacy SignPath job timeout = %d minutes, want 75 for a one-hour approval window plus verification", signJob.TimeoutMinutes)
	}
	if got := releaseEnvironmentName(signJob.Environment); got != "release" {
		t.Fatalf("legacy SignPath job environment = %#v, want release", signJob.Environment)
	}
	mustPermission(t, signJob.Permissions, "actions", "read")
	mustPermission(t, signJob.Permissions, "contents", "read")
	if got := signJob.Env["SIGNPATH_PRODUCTION_CERTIFICATE_SHA256"]; got != "${{ vars.SIGNPATH_PRODUCTION_CERTIFICATE_SHA256 }}" {
		t.Fatalf("legacy production certificate trust anchor = %q, want protected GitHub variable", got)
	}
	if got := signJob.Env["SIGNPATH_SIGNING_POLICY_SLUG"]; got != "${{ inputs.signpath_test && 'test-signing' || 'release-signing' }}" {
		t.Fatalf("legacy SignPath policy routing = %q, want explicit test/release policies", got)
	}
	if got := signJob.Env["SIGNPATH_TEST"]; got != "${{ inputs.signpath_test && 'true' || 'false' }}" {
		t.Fatalf("legacy test-signing verification mode = %q, want exact boolean routing", got)
	}
	validateMode := mustStepNamed(t, signJob, "Reject conflicting SignPath modes")
	if validateMode.If != "${{ inputs.signpath_test && inputs.signpath_release_dry_run }}" {
		t.Fatalf("legacy SignPath mode validation if = %q, want mutually exclusive test and release dry-run modes", validateMode.If)
	}
	mustContain(t, validateMode.Run, "cannot both be enabled")

	signStep := mustStepNamed(t, signJob, "Sign legacy CLI with SignPath")
	if signStep.Uses != reviewedWindowsSignPathAction {
		t.Fatalf("legacy SignPath action = %q, want %q", signStep.Uses, reviewedWindowsSignPathAction)
	}
	for key, want := range map[string]any{
		"api-token":                              "${{ secrets.SIGNPATH_API_TOKEN }}",
		"organization-id":                        "d6e78672-6bae-47d3-b2b8-fa464705b34e",
		"project-slug":                           "${{ vars.SIGNPATH_PROJECT_SLUG }}",
		"signing-policy-slug":                    "${{ env.SIGNPATH_SIGNING_POLICY_SLUG }}",
		"artifact-configuration-slug":            "windows-legacy-cli",
		"github-artifact-id":                     "${{ steps.upload-signpath-legacy.outputs.artifact-id }}",
		"wait-for-completion":                    true,
		"wait-for-completion-timeout-in-seconds": 3600,
		"output-artifact-directory":              "signpath-signed-legacy",
	} {
		if got := signStep.With[key]; got != want {
			t.Fatalf("legacy SignPath input %s = %#v, want %#v", key, got, want)
		}
	}

	verifyStep := mustStepNamed(t, signJob, "Verify legacy Authenticode signature")
	mustContain(t, verifyStep.Run, "Get-AuthenticodeSignature")
	mustContain(t, verifyStep.Run, "GetCertHashString")
	mustContain(t, verifyStep.Run, "SIGNPATH_PRODUCTION_CERTIFICATE_SHA256")
	mustContain(t, verifyStep.Run, "TimeStamperCertificate")
	if got := verifyStep.ContinueOnError; got != nil && got != false {
		t.Fatalf("legacy verification continue-on-error = %#v, want blocking", got)
	}
	uploadSigned := mustStepNamed(t, signJob, "Upload signed Windows legacy artifact")
	if got := uploadSigned.With["name"]; got != "${{ inputs.signpath_test && 'signed-windows-legacy-TEST-DO-NOT-PUBLISH' || 'signed-windows-legacy' }}" {
		t.Fatalf("signed legacy artifact name = %#v, want visibly distinct self-signed test output", got)
	}
	if got := uploadSigned.With["retention-days"]; got != 1 {
		t.Fatalf("signed legacy artifact retention = %#v, want 1 day", got)
	}

	releaseJob := mustJob(t, workflow, "release")
	needs, ok := releaseJob.Needs.([]any)
	if !ok || len(needs) != 2 || needs[0] != "build" || needs[1] != "sign" {
		t.Fatalf("legacy release needs = %#v, want [build sign]", releaseJob.Needs)
	}
	mustContain(t, releaseJob.If, "!inputs.signpath_test")
	mustContain(t, releaseJob.If, "!inputs.signpath_release_dry_run")
	downloadStep := mustStepNamed(t, releaseJob, "Download signed artifact")
	if got := downloadStep.With["name"]; got != "signed-windows-legacy" {
		t.Fatalf("legacy signed artifact name = %#v, want signed-windows-legacy", got)
	}
}

func TestWindowsSignPathReleaseDryRunUsesProductionVerificationWithoutPublishing(t *testing.T) {
	for _, tc := range []struct {
		path             string
		signedUploadStep string
	}{
		{path: ".github/workflows/build-windows.yml", signedUploadStep: "Upload signed Windows artifacts"},
		{path: ".github/workflows/build-windows-legacy.yml", signedUploadStep: "Upload signed Windows legacy artifact"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			workflow := mustReadWorkflowDoc(t, tc.path)
			input, ok := workflow.On.WorkflowDispatch.Inputs["signpath_release_dry_run"]
			if !ok {
				t.Fatal("workflow_dispatch must expose signpath_release_dry_run so the production certificate path can be tested without publishing")
			}
			if input.Required || input.Default != false || input.Type != "boolean" {
				t.Fatalf("signpath_release_dry_run = %#v, want optional boolean defaulting to false", input)
			}
			mustContain(t, input.Description, "without uploading signed output or publishing a GitHub release")

			signJob := mustJob(t, workflow, "sign")
			mustContain(t, signJob.If, "inputs.signpath_release_dry_run")
			if got := signJob.Env["SIGNPATH_SIGNING_POLICY_SLUG"]; got != "${{ inputs.signpath_test && 'test-signing' || 'release-signing' }}" {
				t.Fatalf("release dry-run policy route = %q, want release-signing whenever signpath_test is false", got)
			}
			if got := signJob.Env["SIGNPATH_TEST"]; got != "${{ inputs.signpath_test && 'true' || 'false' }}" {
				t.Fatalf("release dry-run verification mode = %q, want production verification whenever signpath_test is false", got)
			}
			uploadSigned := mustStepNamed(t, signJob, tc.signedUploadStep)
			if uploadSigned.If != "${{ "+directReleaseInvocation(strings.TrimSuffix(filepath.Base(tc.path), ".yml"))+" && !inputs.signpath_release_dry_run }}" {
				t.Fatalf("release dry-run signed artifact upload if = %q, want production-signed dry-run output to remain inside the job", uploadSigned.If)
			}

			releaseJob := mustJob(t, workflow, "release")
			mustContain(t, releaseJob.If, "!inputs.signpath_release_dry_run")
		})
	}
}

type signPathArtifactConfiguration struct {
	XMLName xml.Name           `xml:"artifact-configuration"`
	ZIP     signPathZIPElement `xml:"zip-file"`
}

type signPathZIPElement struct {
	PEFiles []signPathPEFile `xml:"pe-file"`
}

type signPathPEFile struct {
	Path string                   `xml:"path,attr"`
	Sign signPathAuthenticodeSign `xml:"authenticode-sign"`
}

type signPathAuthenticodeSign struct {
	HashAlgorithm  string `xml:"hash-algorithm,attr"`
	Description    string `xml:"description,attr"`
	DescriptionURL string `xml:"description-url,attr"`
}

func mustAllowOnlySignPathElements(t *testing.T, content, namespace string, wantFiles []string) {
	t.Helper()

	decoder := xml.NewDecoder(strings.NewReader(content))
	stack := make([]xml.Name, 0, 4)
	counts := make(map[string]int)
	peIndex := 0

	checkAttributes := func(element xml.StartElement, want map[string]string, allowDefaultNamespace bool) {
		t.Helper()

		got := make(map[string]string)
		for _, attribute := range element.Attr {
			if allowDefaultNamespace && attribute.Name.Space == "" && attribute.Name.Local == "xmlns" {
				if attribute.Value != namespace {
					t.Fatalf("%s default namespace = %q, want %q", element.Name.Local, attribute.Value, namespace)
				}
				continue
			}
			if attribute.Name.Space != "" {
				t.Fatalf("%s has unexpected namespaced attribute %s:%s", element.Name.Local, attribute.Name.Space, attribute.Name.Local)
			}
			got[attribute.Name.Local] = attribute.Value
		}
		if len(got) != len(want) {
			t.Fatalf("%s attributes = %#v, want exactly %#v", element.Name.Local, got, want)
		}
		for name, value := range want {
			if got[name] != value {
				t.Fatalf("%s attribute %s = %q, want %q", element.Name.Local, name, got[name], value)
			}
		}
	}

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("decode SignPath XML token: %v", err)
		}

		switch token := token.(type) {
		case xml.StartElement:
			if token.Name.Space != namespace {
				t.Fatalf("element %s namespace = %q, want %q", token.Name.Local, token.Name.Space, namespace)
			}
			parent := ""
			if len(stack) > 0 {
				parent = stack[len(stack)-1].Local
			}
			counts[token.Name.Local]++
			switch token.Name.Local {
			case "artifact-configuration":
				if parent != "" || counts[token.Name.Local] != 1 {
					t.Fatal("artifact-configuration must be the single root element")
				}
				checkAttributes(token, map[string]string{}, true)
			case "zip-file":
				if parent != "artifact-configuration" || counts[token.Name.Local] != 1 {
					t.Fatal("zip-file must be the single artifact-configuration child")
				}
				checkAttributes(token, map[string]string{}, false)
			case "pe-file":
				if parent != "zip-file" || peIndex >= len(wantFiles) {
					t.Fatalf("unexpected pe-file at index %d", peIndex)
				}
				checkAttributes(token, map[string]string{"path": wantFiles[peIndex]}, false)
				peIndex++
			case "authenticode-sign":
				if parent != "pe-file" || counts[token.Name.Local] > len(wantFiles) {
					t.Fatal("each pe-file must contain one authenticode-sign directive")
				}
				checkAttributes(token, map[string]string{
					"hash-algorithm": "sha256",
				}, false)
			default:
				t.Fatalf("unexpected SignPath artifact configuration element %q", token.Name.Local)
			}
			stack = append(stack, token.Name)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != token.Name {
				t.Fatalf("unexpected closing element %q", token.Name.Local)
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if strings.TrimSpace(string(token)) != "" {
				t.Fatalf("unexpected text in SignPath artifact configuration: %q", string(token))
			}
		case xml.ProcInst:
			if token.Target != "xml" {
				t.Fatalf("unexpected XML processing instruction %q", token.Target)
			}
		case xml.Directive:
			t.Fatalf("unexpected XML directive %q", string(token))
		}
	}

	if len(stack) != 0 || counts["artifact-configuration"] != 1 || counts["zip-file"] != 1 || peIndex != len(wantFiles) || counts["authenticode-sign"] != len(wantFiles) {
		t.Fatalf("SignPath XML tree counts = %#v, PE files = %d/%d", counts, peIndex, len(wantFiles))
	}
}

func TestSignPathArtifactConfigurationsAllowlistOnlyReleaseExecutables(t *testing.T) {
	const namespace = "http://signpath.io/artifact-configuration/v1"

	for _, tc := range []struct {
		path      string
		wantFiles []string
	}{
		{path: "dist/signpath/windows-binaries.xml", wantFiles: []string{"Picocrypt-NG-portable.exe", "Picocrypt-NG-cli.exe"}},
		{path: "dist/signpath/windows-components.xml", wantFiles: []string{"Picocrypt-NG-portable.exe", "Picocrypt-NG-cli.exe", "Uninstall.exe"}},
		{path: "dist/signpath/windows-uninstaller.xml", wantFiles: []string{"Uninstall.exe"}},
		{path: "dist/signpath/windows-installer.xml", wantFiles: []string{"Picocrypt-NG-Setup.exe"}},
		{path: "dist/signpath/windows-legacy-cli.xml", wantFiles: []string{"Picocrypt-NG-cli-Legacy.exe"}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			content := mustReadRepoFile(t, tc.path)
			mustAllowOnlySignPathElements(t, content, namespace, tc.wantFiles)

			var configuration signPathArtifactConfiguration
			if err := xml.Unmarshal([]byte(content), &configuration); err != nil {
				t.Fatalf("parse SignPath artifact configuration: %v", err)
			}
			if configuration.XMLName.Space != namespace {
				t.Fatalf("artifact configuration namespace = %q, want %q", configuration.XMLName.Space, namespace)
			}
			if len(configuration.ZIP.PEFiles) != len(tc.wantFiles) {
				t.Fatalf("PE file count = %d, want %d exact release files", len(configuration.ZIP.PEFiles), len(tc.wantFiles))
			}
			for i, wantFile := range tc.wantFiles {
				pe := configuration.ZIP.PEFiles[i]
				if pe.Path != wantFile {
					t.Fatalf("PE file %d path = %q, want %q", i, pe.Path, wantFile)
				}
				if pe.Sign.HashAlgorithm != "sha256" || pe.Sign.Description != "" || pe.Sign.DescriptionURL != "" {
					t.Fatalf("PE file %q Authenticode settings = %#v, want sha256 with subscription-managed identity", pe.Path, pe.Sign)
				}
			}
		})
	}
}

func TestLinuxUPXDownloadsRemainChecksumGated(t *testing.T) {
	for _, path := range []string{
		".github/workflows/build-linux.yml",
		".github/workflows/pr-test-build-linux.yml",
	} {
		build := linuxBuildPolicyJob(t, path)
		compress := mustStepNamed(t, build, "Compress with upx")
		if compress.If != "" || (compress.ContinueOnError != nil && compress.ContinueOnError != false) {
			t.Fatal("Linux UPX verification must be unconditional and blocking")
		}
		if path == ".github/workflows/build-linux.yml" {
			if compress.Shell != "bash .github/scripts/run-linux-release-build.sh {0}" {
				t.Fatal("official packaging must run the verified local UPX without networking")
			}
			mustContain(t, compress.Run, `"$RELEASE_UPX" --lzma`)
			mustContainInOrder(t, mustReadRepoFile(t, ".github/scripts/prepare-linux-release.sh"),
				"fetch \"https://github.com/upx/upx/releases/download/", "tar -xJf")
			continue
		}
		commands := []string{
			`wget -O upx\.tar\.xz https://github\.com/upx/upx/releases/download/v[0-9]+\.[0-9]+\.[0-9]+/\$\{\{ matrix\.upx_pkg \}\}\.tar\.xz`,
			regexp.QuoteMeta(`echo "${{ matrix.upx_sha256 }}  upx.tar.xz" | sha256sum --check --strict --status`),
			regexp.QuoteMeta(`tar -xf upx.tar.xz`),
			regexp.QuoteMeta(`${{ matrix.upx_pkg }}/upx --lzma "src/${{ matrix.gui_binary }}"`),
			regexp.QuoteMeta(`${{ matrix.upx_pkg }}/upx --lzma "src/${{ matrix.cli_binary }}"`),
		}
		previous := -1
		for _, command := range commands {
			match := regexp.MustCompile(`(?m)^[\t ]*` + command + `[\t ]*$`).FindStringIndex(compress.Run)
			if match == nil || match[0] <= previous {
				t.Fatalf("%s requires active download, checksum, extraction and compression commands in order", path)
			}
			previous = match[0]
		}
	}
}

func TestLinuxPRGatesRequireEveryNativeTestGroup(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml")
	gate := mustJob(t, workflow, "pr-test-build-linux")
	if gate.If != "${{ always() }}" {
		t.Fatalf("Linux aggregate if = %q, want final gate to inspect all results even after cancellation", gate.If)
	}

	if impact := mustJob(t, workflow, "impact"); impact.Uses != "./.github/workflows/pr-impact.yml" {
		t.Fatal("Linux PR must use the shared classification")
	}
	build := mustJob(t, workflow, "build")
	needs, ok := build.Needs.([]any)
	if !ok || !slices.Equal(needs, []any{"tests", "browser"}) ||
		build.If != "${{ !cancelled() && needs.tests.result == 'success' && needs.browser.result == 'success' }}" || build.Name != "pr-test-build-linux-${{ matrix.arch }}" {
		t.Fatalf("native build must only allocate runners after both required test groups succeed: %+v", build)
	}
	buildCheck := mustStepNamed(t, build, "Require Linux native and browser tests to pass")
	if build.Steps[0].Name != buildCheck.Name || buildCheck.If != "" ||
		(build.ContinueOnError != nil && build.ContinueOnError != false) ||
		(buildCheck.ContinueOnError != nil && buildCheck.ContinueOnError != false) {
		t.Fatal("native build must fail immediately when a required test group fails")
	}
	if buildCheck.Env["NATIVE_RESULT"] != "${{ needs.tests.result }}" || buildCheck.Env["BROWSER_RESULT"] != "${{ needs.browser.result }}" {
		t.Fatal("packaging must consume both test results")
	}
	browser := mustJob(t, workflow, "browser")
	if browser.Needs != "impact" || browser.If != fullLinuxWork || (browser.ContinueOnError != nil && browser.ContinueOnError != false) || browser.RunsOn != "ubuntu-24.04" {
		t.Fatal("browser compatibility checks must run independently on Linux AMD64")
	}
	for _, name := range []string{"Test browser PCV3 and legacy compatibility", "Test PCV3 pure packages in browser/WASM", "Test Unicode 18 normalization conformance"} {
		step := mustStepNamed(t, browser, name)
		if step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) || step.Run == "" {
			t.Fatalf("%s must run and propagate failure", name)
		}
	}
	tests := mustJob(t, workflow, "tests")
	if tests.Needs != "impact" || tests.If != fullLinuxWork || tests.Strategy.FailFast == nil || *tests.Strategy.FailFast || (tests.ContinueOnError != nil && tests.ContinueOnError != false) {
		t.Fatal("all native test groups must execute and propagate failures")
	}
	lanes := tests.Strategy.Matrix.Include
	if len(lanes) != 3 || lanes[0].Arch != "amd64" || lanes[0].Runner != "ubuntu-24.04" || lanes[0].Shard != 0 ||
		lanes[1].Arch != "amd64" || lanes[1].Runner != "ubuntu-24.04" || lanes[1].Shard != 1 ||
		lanes[2].Arch != "arm64" || lanes[2].Runner != "ubuntu-24.04-arm" || lanes[2].Shard != 0 {
		t.Fatalf("native Linux lanes = %+v, want both AMD64 race shards and native ARM64", lanes)
	}
}

func TestLinuxWorkflowsBoundRaceParallelismAndSelectOnlyCLIIntegration(t *testing.T) {
	for _, path := range []string{
		".github/workflows/build-linux.yml",
		".github/workflows/pr-test-build-linux.yml",
	} {
		t.Run(path, func(t *testing.T) {
			workflow := mustReadWorkflowDoc(t, path)
			build := linuxBuildPolicyJob(t, path)
			testStep := mustStepNamed(t, build, "Run tests")
			testRun := testStep.Run
			raceSelectors := []string{`"${packages[@]}"`}
			if path == ".github/workflows/pr-test-build-linux.yml" {
				raceStep := mustStepNamed(t, mustJob(t, workflow, "tests"), "Run native tests")
				if raceStep.Env["SHARD_INDEX"] != "${{ matrix.shard }}" {
					t.Fatal("native race shard selection must follow its matrix index")
				}
				if raceStep.If != "" || (raceStep.ContinueOnError != nil && raceStep.ContinueOnError != false) {
					t.Fatal("native test execution must be unconditional and propagate failures")
				}
				if testStep.If != "matrix.arch == 'amd64'" || (testStep.ContinueOnError != nil && testStep.ContinueOnError != false) ||
					!strings.Contains(testStep.Run, "-count=1") {
					t.Fatal("the native AMD64 CLI integration must execute uncached and propagate failures")
				}
				for _, required := range []string{
					"set -euo pipefail",
					"CGO_ENABLED=1 go list -race -tags migrated_fynedo ./... | LC_ALL=C sort",
					"if [ -z \"$packages\" ]; then",
					"selected+=(\"$package\")",
					"if (( ${#selected[@]} == 0 )); then",
					"PICOCRYPT_RUN_CLI_INTEGRATION=1 CGO_ENABLED=1 go test -v -count=1 -tags migrated_fynedo -p 1 -timeout 15m ./...",
				} {
					mustContain(t, raceStep.Run, required)
				}
				testRun = raceStep.Run + "\n" + testRun
				raceSelectors = []string{`"${other[@]}"`, "./internal/cli", "./internal/cli"}
				mustContainInOrder(t, raceStep.Run,
					`selected+=("$package")`,
					`ui_assigned=false`,
					`for package in "${selected[@]}"; do`,
					`if [ "$package" = "Picocrypt-NG/internal/cli" ]; then`,
					`cli_assigned=true`,
					`elif [ "$package" = "Picocrypt-NG/internal/ui" ]; then`,
					`ui_assigned=true`,
					`other+=("$package")`,
					`if (( ${#other[@]} > 0 )); then`,
					`if [ "$ui_assigned" = true ]; then`,
					`bash ../.github/scripts/test-linux-ui-race.sh`,
					`if [ "$cli_assigned" = true ]; then`,
					`-skip '^TestCLIRoundTrip$' ./internal/cli`,
					`PICOCRYPT_TEST_CLI_ROUNDTRIP_ISOLATE=1 CGO_ENABLED=1 go test`,
					`-run '^TestCLIRoundTrip$' ./internal/cli`,
				)
			} else {
				for _, required := range []string{
					"set -euo pipefail",
					"CGO_ENABLED=1 go list -race -tags migrated_fynedo ./...",
					`awk '$0 != "Picocrypt-NG/internal/ui"'`,
					`if [[ -z "$package_list" ]]; then`,
					`mapfile -t packages <<< "$package_list"`,
				} {
					mustContain(t, testRun, required)
				}
			}
			mustContain(t, testRun, "bash ../.github/scripts/test-linux-ui-race.sh")

			raceLineIndex := -1
			integrationLineIndex := -1
			raceLineCount := 0
			integrationLineCount := 0
			for lineIndex, line := range strings.Split(testRun, "\n") {
				if strings.Contains(line, "go test") && strings.Contains(line, "-race") {
					if path == ".github/workflows/pr-test-build-linux.yml" && !strings.Contains(line, "-count=1") {
						t.Fatal("native PR race shards must execute against the current runner")
					}
					if raceLineCount >= len(raceSelectors) {
						t.Fatalf("unexpected Linux race invocation: %q", strings.TrimSpace(line))
					}
					raceSelector := raceSelectors[raceLineCount]
					raceLineCount++
					raceLineIndex = lineIndex
					for _, required := range []string{"-p 1", "-timeout 15m", raceSelector} {
						if !strings.Contains(line, required) {
							t.Fatalf("Linux race test line %q is missing %q", strings.TrimSpace(line), required)
						}
					}
				}
				if strings.Contains(line, "PICOCRYPT_RUN_CLI_INTEGRATION=1") &&
					strings.Contains(line, "go test") &&
					strings.Contains(line, "./internal/cli/...") {
					integrationLineCount++
					integrationLineIndex = lineIndex
					for _, required := range []string{"-timeout 15m", "-run '^TestCLIIntegration$'", "./internal/cli/..."} {
						if !strings.Contains(line, required) {
							t.Fatalf("Linux CLI integration line %q is missing %q", strings.TrimSpace(line), required)
						}
					}
					if strings.Contains(line, "-race") {
						t.Fatalf("Linux CLI integration line must not use -race: %q", strings.TrimSpace(line))
					}
				}
			}
			if raceLineCount != len(raceSelectors) {
				t.Fatalf("Linux Run tests race invocation count = %d, want %d", raceLineCount, len(raceSelectors))
			}
			if integrationLineCount != 1 {
				t.Fatalf("Linux Run tests CLI integration line count = %d, want exactly 1", integrationLineCount)
			}
			if integrationLineIndex <= raceLineIndex {
				t.Fatal("Linux CLI integration line must follow the race test line")
			}
		})
	}
	launcher := mustReadRepoFile(t, ".github/scripts/test-linux-ui-race.sh")
	mustContain(t, launcher, "CGO_ENABLED=1 go test -c -race -tags migrated_fynedo -p 1")
	mustContain(t, launcher, `-test.list '^(Test|Fuzz|Example)'`)
	mustContainInOrder(t, launcher,
		`if [[ -z "$parents" ]]; then`,
		`while IFS= read -r parent; do`,
		`if ! "$test_binary" -test.run "^${parent}$" -test.count=1 -test.timeout=15m -test.v; then`,
		`failed=$((failed + 1))`,
		`done <<< "$parents"`,
		`if (( failed > 0 )); then`,
		"exit 1",
	)
}

func TestMacOSWorkflowsRunCLIInputContract(t *testing.T) {
	const raceCommand = "go test -v -race -p 1 -timeout 15m ./internal/encoding/... ./internal/header/... ./internal/keyfile/... ./internal/util/..."
	const contractCommand = "PICOCRYPT_TEST_CLI_MACOS_PURGE=1 bash ../.github/scripts/test-macos-cli-contract.sh"

	for _, tc := range []struct {
		path string
		job  string
	}{
		{path: ".github/workflows/build-macos.yml", job: "build"},
		{path: ".github/workflows/pr-test-build-macos.yml", job: "pr-test-build-macos"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			job := mustJob(t, mustReadWorkflowDoc(t, tc.path), tc.job)
			if tc.path == ".github/workflows/build-macos.yml" {
				job.Steps = mustReadCompositeActionDoc(t, ".github/actions/build-macos/action.yml").Runs.Steps
			}
			testStep := mustStepNamed(t, job, "Run tests")

			raceLineIndex := -1
			contractLineIndex := -1
			contractLineCount := 0
			for lineIndex, line := range strings.Split(testStep.Run, "\n") {
				line = strings.TrimSpace(line)
				if strings.Contains(line, "go test") && !strings.Contains(line, "-p 1") {
					t.Fatalf("macOS KDF-heavy package commands must be serialized: %q", line)
				}
				if line == raceCommand {
					raceLineIndex = lineIndex
				}
				isCLITestLine := false
				if strings.Contains(line, "go test") {
					for _, field := range strings.Fields(line) {
						if field == "./internal/cli" || field == "./internal/cli/..." {
							isCLITestLine = true
							break
						}
					}
				}
				if isCLITestLine {
					t.Fatalf("unexpected second macOS CLI test entry point: %q", line)
				}
				if line == contractCommand {
					contractLineCount++
					contractLineIndex = lineIndex
				}
			}
			if raceLineIndex < 0 {
				t.Fatalf("macOS Run tests step is missing selected race command %q", raceCommand)
			}
			if contractLineCount != 1 {
				t.Fatalf("macOS CLI input contract line count = %d, want exactly 1", contractLineCount)
			}
			if contractLineIndex <= raceLineIndex {
				t.Fatal("macOS CLI input contract line must follow the selected race command")
			}
		})
	}
}

func TestMacOSPRBuildsOnlyAfterNativeTests(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-macos.yml")
	job := mustJob(t, workflow, "pr-test-build-macos")
	native := mustStepNamed(t, job, "Run native test suite")
	mustContainInOrder(t, mustReadWorkflow(t, ".github/workflows/pr-test-build-macos.yml"),
		"- name: Upload native macOS memory diagnostics",
		"- name: Run native file operations race tests",
		"- name: "+native.Name,
		"- name: Run tests",
		"- name: Build GUI",
		"- name: Build CLI-only (no graphics dependencies)",
		"- name: Package as .app in a .dmg",
		"- name: Upload artifacts",
	)
	for _, name := range []string{
		"Run tests",
		"Build GUI",
		"Build CLI-only (no graphics dependencies)",
		"Package as .app in a .dmg",
		"Upload artifacts",
	} {
		step := mustStepNamed(t, job, name)
		if step.If != "" || step.ContinueOnError != nil {
			t.Fatalf("%s must retain default success gating after the native suite", name)
		}
	}
}

func TestWindowsWorkflowsUseSharedGUIResourceBuild(t *testing.T) {
	for _, lane := range []struct {
		path string
		job  string
	}{
		{".github/workflows/build-windows.yml", "build"},
		{".github/workflows/pr-test-build-windows.yml", "pr-test-build-windows"},
	} {
		t.Run(lane.path, func(t *testing.T) {
			job := windowsBuildPolicyJob(t, lane.path, lane.job)
			step := mustStepNamed(t, job, "Build GUI")
			if step.Shell != "pwsh" || step.Run != "& .github/scripts/build-windows-gui.ps1\n" ||
				step.If != "" || step.ContinueOnError != nil {
				t.Fatal("Windows GUI must use the same blocking PE resource build in PR and release CI")
			}
			content := windowsBuildPolicyContent(t, lane.path)
			mustContainInOrder(t, content, "- name: Build GUI", "- name: Compress with upx")
			mustNotContain(t, content, "reshacker_setup.exe")
			mustContain(t, mustStepNamed(t, job, "Compress with upx").Run, "src/Picocrypt-NG-gui.exe")
		})
	}
}

func TestWindowsDownloadsAreBoundedAndChecksumGated(t *testing.T) {
	const upxURL = "https://github.com/upx/upx/releases/download/v5.3.0/upx-5.3.0-win64.zip"
	cases := []struct {
		name     string
		path     string
		job      string
		step     string
		output   string
		url      string
		hashEnv  string
		consumer string
	}{
		{
			name: "release-upx", path: ".github/workflows/build-windows.yml",
			job: "build", step: "Compress with upx",
			output: "upx.zip", url: upxURL,
			hashEnv: "UPX_SHA256", consumer: "Expand-Archive -DestinationPath upx upx.zip",
		},
		{
			name: "pr-upx", path: ".github/workflows/pr-test-build-windows.yml",
			job: "pr-test-build-windows", step: "Compress with upx",
			output: "upx.zip", url: upxURL,
			hashEnv: "UPX_SHA256", consumer: "Expand-Archive -DestinationPath upx upx.zip",
		},
		{
			name: "legacy-release-upx", path: ".github/workflows/build-windows-legacy.yml",
			job: "build", step: "Compress with upx",
			output: "upx.zip", url: upxURL,
			hashEnv: "UPX_SHA256", consumer: "Expand-Archive -DestinationPath upx upx.zip",
		},
		{
			name: "legacy-pr-upx", path: ".github/workflows/pr-test-build-windows-legacy.yml",
			job: "pr-test-build-windows-legacy", step: "Compress with upx",
			output: "upx.zip", url: upxURL,
			hashEnv: "UPX_SHA256", consumer: "Expand-Archive -DestinationPath upx upx.zip",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			step := mustStepNamed(t, windowsBuildPolicyJob(t, tc.path, tc.job), tc.step)
			if step.Shell != "pwsh" {
				t.Fatalf("download step shell = %q, want pwsh", step.Shell)
			}
			mustUseBoundedCurlDownload(t, step.Run, tc.output, tc.url, tc.hashEnv, tc.consumer)
		})
	}
}

func TestLinuxDebPackagingDoesNotUseExternalScaffold(t *testing.T) {
	for _, path := range []string{
		".github/workflows/build-linux.yml",
		".github/workflows/pr-test-build-linux.yml",
	} {
		t.Run(path, func(t *testing.T) {
			content := mustReadWorkflow(t, path)
			if path == ".github/workflows/build-linux.yml" {
				content = mustReadRepoFile(t, ".github/actions/build-linux/action.yml")
				mustContain(t, mustReadRepoFile(t, ".github/toolchains/linux-release/os-packages-amd64.lock"), "librsvg2-bin")
			} else {
				mustContain(t, content, "librsvg2-bin")
			}
			mustNotContain(t, content, "github.com/user-attachments/files/21703014/Picocrypt-NG.zip")
			mustContain(t, content, "xmllint --noout images/key.svg")
			mustContain(t, content, `install -d "$package_root/usr/share/icons/hicolor/scalable/apps"`)
			mustContain(t, content, `install -m 0644 images/key.svg`)
			mustContain(t, content, `"$package_root/usr/share/icons/hicolor/scalable/apps/io.github.picocrypt_ng.Picocrypt-NG.svg"`)
			mustContain(t, content, `install -m 0644 dist/linux/io.github.picocrypt_ng.Picocrypt-NG.desktop`)
			mustContain(t, content, `sed -i 's|^Exec=.*|Exec=/usr/bin/picocrypt-ng-gui %f|'`)
			mustNotContain(t, content, `s|^Icon=`)
			mustNotContain(t, content, `s|^StartupWMClass=`)
			mustContainInOrder(t, content, `dpkg-deb -Zxz --build --root-owner-group "$package_root"`,
				`PICOCRYPT_TEST_DEB="$PWD/${package_root}.deb" go -C src test -count=1 -tags deb_package -run '^TestBuiltDebDesktopAssets$' ./internal/distmeta`)
		})
	}
}

func TestAndroidPRWorkflowRunsBoundedDeviceSuites(t *testing.T) {
	const (
		runner    = "ReactiveCircus/android-emulator-runner@a421e43855164a8197daf9d8d40fe71c6996bb0d"
		command   = "bash ../.github/scripts/run-android-device-tests.sh "
		roundtrip = "io.github.picocrypt_ng.picocrypt_ng.OperationManagerIntegrationTest#encrypt_retry_save_then_decrypt_recovers_the_original_bytes"
	)

	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-android.yml")
	job := mustJob(t, workflow, "pr-test-build-android")
	wantByAPI := map[int]struct {
		arch     string
		diskSize string
		memory   string
		target   string
		script   string
	}{
		// Exercise 32-bit storage and staging at the Android 8 compatibility floor.
		26: {
			arch:     "x86",
			diskSize: "2048M",
			memory:   "3583",
			target:   "google_apis",
			script:   command + "26 " + roundtrip + " io.github.picocrypt_ng.picocrypt_ng.FileCopyServiceTest io.github.picocrypt_ng.picocrypt_ng.StagingServiceInstrumentedTest io.github.picocrypt_ng.picocrypt_ng.GoBridgeProgressMappingTest io.github.picocrypt_ng.picocrypt_ng.LegacyForceDeviceTest io.github.picocrypt_ng.picocrypt_ng.OperationNotificationTest io.github.picocrypt_ng.picocrypt_ng.Pcv3DeviceBehaviorTest io.github.picocrypt_ng.picocrypt_ng.DialogFocusTest io.github.picocrypt_ng.picocrypt_ng.ui.components.D1CommentsUiTest io.github.picocrypt_ng.picocrypt_ng.ProviderCopyBoundaryTest io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileMetadataBoundaryTest io.github.picocrypt_ng.picocrypt_ng.MainActivityStateTest io.github.picocrypt_ng.picocrypt_ng.Pcv3UiContractTest#archiveCancellationAcknowledgementKeepsProgressVisibleUntilSettlement io.github.picocrypt_ng.picocrypt_ng.ui.components.WorkButtonTest#workButton_waits_for_selected_pcv3_keyfile_before_encryption && bash ../.github/scripts/run-android-journal-restart-test.sh 26",
		},
		// Activity security and Compose state must work on the target-SDK runtime.
		36: {
			arch:     "x86_64",
			diskSize: "2048M",
			memory:   "6144",
			target:   "default",
			script:   command + "36 " + roundtrip + " io.github.picocrypt_ng.picocrypt_ng.GoBridgeProgressMappingTest io.github.picocrypt_ng.picocrypt_ng.LegacyForceDeviceTest io.github.picocrypt_ng.picocrypt_ng.MainActivityUITest io.github.picocrypt_ng.picocrypt_ng.OperationNotificationTest io.github.picocrypt_ng.picocrypt_ng.Pcv3DeviceBehaviorTest io.github.picocrypt_ng.picocrypt_ng.DialogFocusTest io.github.picocrypt_ng.picocrypt_ng.ui.components.D1CommentsUiTest io.github.picocrypt_ng.picocrypt_ng.Pcv3UiContractTest io.github.picocrypt_ng.picocrypt_ng.ui.components.PasswordCardTest io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileCardWriterPolicyTest io.github.picocrypt_ng.picocrypt_ng.ui.components.ProgressCardTest io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileClearLifecycleTest io.github.picocrypt_ng.picocrypt_ng.ui.components.WorkButtonTest io.github.picocrypt_ng.picocrypt_ng.ProviderCopyBoundaryTest io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileMetadataBoundaryTest io.github.picocrypt_ng.picocrypt_ng.MainActivityStateTest && bash ../.github/scripts/run-android-journal-restart-test.sh 36",
		},
	}
	seen := make(map[int]struct{}, len(wantByAPI))

	for _, step := range job.Steps {
		if !strings.HasPrefix(step.Uses, "ReactiveCircus/android-emulator-runner@") {
			continue
		}
		if step.Uses != runner {
			t.Fatalf("Android emulator runner = %q, want exact reviewed SHA %q", step.Uses, runner)
		}

		apiLevel, ok := step.With["api-level"].(int)
		if !ok {
			t.Fatalf("step %q api-level = %#v, want integer", step.Name, step.With["api-level"])
		}
		want, ok := wantByAPI[apiLevel]
		if !ok {
			t.Fatalf("unexpected Android emulator API level %d", apiLevel)
		}
		if _, duplicate := seen[apiLevel]; duplicate {
			t.Fatalf("Android emulator API level %d is configured more than once", apiLevel)
		}
		seen[apiLevel] = struct{}{}

		if got := step.With["target"]; got != want.target {
			t.Errorf("API %d target = %#v, want %s", apiLevel, got, want.target)
		}
		if got := step.With["arch"]; got != want.arch {
			t.Errorf("API %d arch = %#v, want %s", apiLevel, got, want.arch)
		}
		if got := step.With["disk-size"]; got != want.diskSize {
			t.Errorf("API %d disk-size = %#v, want %s", apiLevel, got, want.diskSize)
		}
		emulatorOptions, ok := step.With["emulator-options"].(string)
		if !ok {
			t.Fatalf("API %d emulator-options = %#v, want string", apiLevel, step.With["emulator-options"])
		}
		mustMatch(t, emulatorOptions, `(?:^|\s)-memory\s+`+want.memory+`(?:\s|$)`)
		if step.TimeoutMinutes != 22 {
			t.Errorf("API %d timeout-minutes = %d, want 22", apiLevel, step.TimeoutMinutes)
		}
		wantAVD := fmt.Sprintf("picocrypt-ci-api%d", apiLevel)
		if got := step.With["avd-name"]; got != wantAVD || step.Env["PICOCRYPT_EXPECTED_AVD"] != wantAVD {
			t.Errorf("API %d restart gate AVD = %#v/%q, want %s", apiLevel, got, step.Env["PICOCRYPT_EXPECTED_AVD"], wantAVD)
		}
		if got := step.With["emulator-port"]; got != 5554 || step.Env["ANDROID_SERIAL"] != "emulator-5554" {
			t.Errorf("API %d restart gate emulator = %#v/%q, want 5554/emulator-5554", apiLevel, got, step.Env["ANDROID_SERIAL"])
		}
		if got := step.With["working-directory"]; got != "android" {
			t.Errorf("API %d working-directory = %#v, want android", apiLevel, got)
		}
		if got := step.With["script"]; got != want.script {
			t.Errorf("API %d script = %#v, want exact on-device suite %q", apiLevel, got, want.script)
		}
		if step.If != "" {
			t.Errorf("API %d step if = %q, want unconditional compatibility gate", apiLevel, step.If)
		}
		if step.ContinueOnError != nil && step.ContinueOnError != false {
			t.Errorf("API %d continue-on-error = %#v, want absent or false", apiLevel, step.ContinueOnError)
		}
	}

	for apiLevel := range wantByAPI {
		if _, ok := seen[apiLevel]; !ok {
			t.Errorf("missing on-device suite for API %d", apiLevel)
		}
	}
}

func TestAndroidPRWorkflowBuildsReleaseWithR8(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-android.yml")
	job := mustJob(t, workflow, "pr-test-build-android")
	if impact := mustJob(t, workflow, "impact"); impact.Uses != "./.github/workflows/pr-impact.yml" {
		t.Fatal("Android PR must use the shared classification")
	}
	if job.Needs != "impact" || job.If != "${{ !cancelled() && (needs.impact.result != 'success' || needs.impact.outputs.scope != 'docs') }}" {
		t.Fatal("only positively classified documentation may skip Android builds")
	}
	gate := mustJob(t, workflow, "required")
	if gate.Name != "pr-test-build-android" || gate.If != "${{ always() }}" || !reflect.DeepEqual(gate.Needs, []any{"impact", "pr-test-build-android"}) || gate.ContinueOnError == true {
		t.Fatal("the required Android status must inspect both classification and actual build result")
	}
	check := mustStepNamed(t, gate, "Require Android checks unless the PR is documentation-only")
	if check.If != "" || check.ContinueOnError == true || check.Env["EXPECTED"] != "${{ needs.impact.result == 'success' && needs.impact.outputs.scope == 'docs' && 'skipped' || 'success' }}" || check.Env["RESULT"] != "${{ needs.pr-test-build-android.result }}" {
		t.Fatal("a missing or failed classification requires successful Android execution")
	}
	for _, expected := range []string{"success", "skipped"} {
		for _, result := range []string{"success", "skipped", "failure", "cancelled", ""} {
			cmd := exec.Command("bash", "-eu", "-c", check.Run)
			cmd.Env = []string{"EXPECTED=" + expected, "RESULT=" + result}
			if err := cmd.Run(); (err == nil) != (result == expected) {
				t.Fatalf("required Android status: expected=%q result=%q err=%v", expected, result, err)
			}
		}
	}
	if job.ContinueOnError != nil && job.ContinueOnError != false {
		t.Fatalf("PR Android job continue-on-error = %#v, want absent or false", job.ContinueOnError)
	}

	releaseStep := mustStepNamed(t, job, "Build Release APK")
	if got := strings.TrimSpace(releaseStep.Run); got != "./gradlew :app:assembleRelease" {
		t.Fatalf("release build step run = %q, want exact blocking release assemble command", got)
	}
	if releaseStep.If != "" {
		t.Fatalf("release build step if = %q, want unconditional PR gate", releaseStep.If)
	}
	if releaseStep.ContinueOnError != nil && releaseStep.ContinueOnError != false {
		t.Fatalf("release build step continue-on-error = %#v, want absent or false", releaseStep.ContinueOnError)
	}
	if releaseStep.WorkingDirectory != "android" {
		t.Fatalf("release build step working-directory = %q, want android", releaseStep.WorkingDirectory)
	}

	appGradle := mustReadRepoFile(t, "android/app/build.gradle.kts")
	mustContain(t, appGradle, "isMinifyEnabled = true")
	mustContain(t, appGradle, "isShrinkResources = true")
}

func TestAndroidBuildWorkflowsRunFullLint(t *testing.T) {
	testCases := []struct {
		name string
		path string
		job  string
	}{
		{name: "pull request", path: ".github/workflows/pr-test-build-android.yml", job: "pr-test-build-android"},
		{name: "release", path: ".github/workflows/build-android.yml", job: "build"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			job := mustJob(t, mustReadWorkflowDoc(t, tc.path), tc.job)
			if tc.path == ".github/workflows/build-android.yml" {
				job = androidBuildPolicyJob(t, job)
			}
			lintStep := mustStepNamed(t, job, "Run Android Lint")
			if got := strings.TrimSpace(lintStep.Run); got != "./gradlew lint" {
				t.Fatalf("Android lint step run = %q, want exact full lint command", got)
			}
			if lintStep.WorkingDirectory != "android" {
				t.Fatalf("Android lint step working-directory = %q, want android", lintStep.WorkingDirectory)
			}
			if lintStep.If != "" {
				t.Fatalf("Android lint step if = %q, want unconditional gate", lintStep.If)
			}
			if lintStep.ContinueOnError != nil && lintStep.ContinueOnError != false {
				t.Fatalf("Android lint step continue-on-error = %#v, want absent or false", lintStep.ContinueOnError)
			}
		})
	}
}

func TestAndroidReleaseWorkflowKeepsSigningSecretsOutOfBuildJob(t *testing.T) {
	const path = ".github/workflows/build-android.yml"
	workflow := mustReadWorkflowDoc(t, path)
	buildJob := androidBuildPolicyJob(t, mustJob(t, workflow, "build"))
	workflow.Jobs["build"] = buildJob
	signJob := mustJob(t, workflow, "sign")
	releaseJob := mustJob(t, workflow, "release")
	mustStepNamed(t, buildJob, "Build Go Mobile AAR")
	mustStepNamed(t, buildJob, "Run Unit Tests")
	mustStepNamed(t, buildJob, "Build unsigned release APKs")
	if fmt.Sprint(signJob.Needs) != "[build inspect]" || fmt.Sprint(releaseJob.Needs) != "[build sign]" {
		t.Fatalf("Android signing/publication dependencies = %#v/%#v, want build then [build sign]", signJob.Needs, releaseJob.Needs)
	}
	if signJob.If != nativeSigningGuard("build-android") || releaseEnvironmentName(signJob.Environment) != "release" {
		t.Fatal("Android key use must require explicit release dispatch on main and the release environment")
	}
	roles := map[string]map[string]string{
		"build": {"contents": "read"}, "inspect": {"contents": "read"},
		"sign":    {"contents": "read", "actions": "read"},
		"release": {"contents": "write", "id-token": "write", "attestations": "write"},
		"attest":  {"contents": "read", "actions": "read", "id-token": "write", "attestations": "write"},
		"stage":   {"contents": "write", "actions": "read"},
	}
	if len(workflow.Jobs) != len(roles) {
		t.Fatal("Android release graph contains an unreviewed role")
	}
	for name, job := range workflow.Jobs {
		wantPermissions, ok := roles[name]
		if !ok || !reflect.DeepEqual(job.Permissions, wantPermissions) {
			t.Fatalf("Android %s has permissions outside its reviewed role: %#v", name, job.Permissions)
		}
		for _, permission := range []string{"contents", "actions", "id-token", "attestations", "packages"} {
			want := wantPermissions[permission]
			if want == "" {
				want = "none"
			}
			mustEffectivePermission(t, workflow, job, permission, want)
		}
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/checkout@") && step.With["persist-credentials"] != false {
				t.Fatalf("Android %s checkout must not retain Git credentials", name)
			}
			if name == "sign" || name == "release" {
				if strings.HasPrefix(step.Uses, "actions/cache@") || strings.Contains(step.Run, "gradlew") || strings.Contains(step.Uses, "gradle/actions/") {
					t.Fatalf("Android %s must not execute Gradle/plugins or restore a build cache", name)
				}
			}
		}
	}
	signing := mustStepNamed(t, signJob, "Sign verified APKs with the offline SDK")
	expectedSecrets := map[string]string{
		"ANDROID_KEYSTORE_BASE64":   "${{ secrets.ANDROID_KEYSTORE_BASE64 }}",
		"ANDROID_KEYSTORE_PASSWORD": "${{ secrets.ANDROID_KEYSTORE_PASSWORD }}",
		"ANDROID_KEY_PASSWORD":      "${{ secrets.ANDROID_KEY_PASSWORD }}",
		"ANDROID_KEY_ALIAS":         "${{ secrets.ANDROID_KEY_ALIAS }}",
	}
	if len(signing.Env) != len(expectedSecrets) {
		t.Fatal("SDK signing must receive only the four scoped Android credentials")
	}
	for key, value := range expectedSecrets {
		if signing.Env[key] != value {
			t.Fatalf("SDK signing env %s = %q, want exact scoped secret", key, signing.Env[key])
		}
	}
	// Count all secret expressions, including bracket notation and unknown YAML
	// fields: the four explicit SDK env entries are the only permitted uses.
	if got := len(regexp.MustCompile(`\bsecrets\s*(?:\.|\[)`).FindAllString(mustReadWorkflow(t, path), -1)); got != len(expectedSecrets) {
		t.Fatalf("Android release contains %d secret references; only the four SDK env entries are permitted", got)
	}
	mustContain(t, signing.Run, ".github/scripts/sign-android-apks.sh")
	run := mustReadRepoFile(t, ".github/scripts/sign-android-apks.sh")
	mustContainInOrder(t, run, "set +x", "umask 077", "mktemp -d", "run-release-signing-container.sh", "mv -T --no-clobber")
	sandbox := mustReadRepoFile(t, ".github/scripts/run-release-signing-container.sh")
	mustContainInOrder(t, sandbox, "docker create", "--pull never", "--network none", "--read-only", "--log-driver none", "docker start --attach --interactive")
	mustContain(t, sandbox, "docker rm --force")
	for _, forbidden := range []string{"$GITHUB_ENV", "$GITHUB_OUTPUT", "gradlew", "curl", "sdkmanager", "javac"} {
		mustNotContain(t, run, forbidden)
	}
	prepare := mustStepNamed(t, signJob, "Build Android signing image before loading secrets")
	mustContain(t, prepare.Run, ".github/scripts/prepare-android-signing-tools.sh build")
	container := mustReadRepoFile(t, ".github/toolchains/android-signer/Dockerfile")
	mustContain(t, container, "javac -cp /signer/apksigner.jar")
	launcher := mustReadRepoFile(t, ".github/scripts/AndroidApkSigner.java")
	for _, required := range []string{`System.getenv("ANDROID_KEY_ALIAS")`, "ApkSignerTool.main", `"env:ANDROID_KEYSTORE_PASSWORD"`, `"env:ANDROID_KEY_PASSWORD"`, `"--alignment-preserved", "true"`, `"--v1-signing-enabled", "false"`, `"--v4-signing-enabled", "false"`} {
		mustContain(t, launcher, required)
	}
	download := mustStepNamed(t, signJob, "Download source-bound unsigned APKs")
	if download.With["artifact-ids"] != "${{ inputs.signing_input_id || needs.build.outputs.artifact-id }}" || download.With["merge-multiple"] != true || download.With["path"] != "unsigned-release" {
		t.Fatal("Android signer must download only the immutable carrier selected for its invocation")
	}
	if buildJob.Outputs["artifact-id"] != "${{ steps.build.outputs.signing-input-id }}" || signJob.Outputs["artifact-id"] != "${{ steps.upload-signed.outputs.artifact-id }}" {
		t.Fatal("Android signer must keep the original unsigned bundle ID, separate from canonical validation")
	}
	validate := mustStepNamed(t, signJob, "Validate unsigned signing inputs before loading secrets")
	for key, value := range map[string]string{"MANIFEST_SHA256": "${{ needs.build.outputs.manifest-sha256 || steps.signing-metadata.outputs.manifest-sha256 }}", "AAR_SHA256": "${{ needs.build.outputs.aar-sha256 || steps.signing-metadata.outputs.aar-sha256 }}", "VERSION": "${{ needs.build.outputs.version || inputs.version }}", "VERSION_CODE": "${{ needs.build.outputs.version-code || steps.signing-metadata.outputs.version-code }}"} {
		if validate.Env[key] != value {
			t.Fatalf("unsigned signing input %s is not bound to the build-job output", key)
		}
	}
	for _, oracle := range []string{`test "$(git rev-parse HEAD)" = "$GITHUB_SHA"`, `test "$(<VERSION)" = "$VERSION"`, `"$MANIFEST_SHA256"`, ".source == $source", ".aarSha256 == $aar", `"$digest"`, "zipalign\" -c -P 16", "io.github.picocrypt_ng.picocrypt_ng unsigned"} {
		mustContain(t, validate.Run, oracle)
	}
	signedDownload := mustStepNamed(t, releaseJob, "Download verified signed APKs")
	if signedDownload.With["artifact-ids"] != "${{ needs.sign.outputs.artifact-id }}" || signedDownload.With["path"] != "out" || signedDownload.With["merge-multiple"] != true {
		t.Fatal("Android publication must use only the verified signer-job artifact ID")
	}
}

func TestAndroidBuildWorkflowsMatchPinnedJDK21(t *testing.T) {
	var config struct {
		Tools map[string]string `toml:"tools"`
	}
	if _, err := toml.Decode(mustReadRepoFile(t, "mise.toml"), &config); err != nil {
		t.Fatalf("decode mise toolchain configuration: %v", err)
	}
	javaVersion, ok := strings.CutPrefix(config.Tools["java"], "temurin-")
	javaVersion = strings.TrimSuffix(javaVersion, ".0.LTS")
	if !ok || !regexp.MustCompile(`^21\.[0-9]+\.[0-9]+(?:\.[0-9]+)?\+[0-9]+$`).MatchString(javaVersion) {
		t.Fatalf("mise Java toolchain = %q, want a fixed Temurin JDK 21 release", config.Tools["java"])
	}

	var lock struct {
		JDK struct{ URL, SHA256 string }
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/android-signer/manifest.json")), &lock); err != nil {
		t.Fatal(err)
	}
	wantURL := "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-" +
		strings.ReplaceAll(javaVersion, "+", "%2B") + "/OpenJDK21U-jdk_x64_linux_hotspot_" +
		strings.ReplaceAll(javaVersion, "+", "_") + ".tar.gz"
	if lock.JDK.URL != wantURL || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(lock.JDK.SHA256) {
		t.Fatalf("expected a SHA-256 pin for %s", wantURL)
	}
	for workflow, build := range map[string]string{
		"build-android":         "build",
		"pr-test-build-android": "pr-test-build-android",
		"android-instrumented":  "android-instrumented",
	} {
		doc := mustReadWorkflowDoc(t, ".github/workflows/"+workflow+".yml")
		job := mustJob(t, doc, build)
		if workflow == "build-android" {
			job = androidBuildPolicyJob(t, job)
			prepare := mustStepNamed(t, job, "Prepare verified Android build tools")
			mustContain(t, prepare.Run, ".github/scripts/prepare-android-release-sdk.sh")
		}
		doc.Jobs[build] = job
		for name, current := range doc.Jobs {
			installed := false
			for _, step := range current.Steps {
				if strings.HasPrefix(step.Uses, "actions/setup-java@") {
					t.Fatalf("%s/%s must not resolve the JDK through setup-java", workflow, name)
				}
				if strings.Contains(step.Run, "prepare-android-jdk.sh") {
					if name != build || installed || step.Run != "bash .github/scripts/prepare-android-jdk.sh" ||
						step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) {
						t.Fatalf("%s/%s must use a single blocking verified JDK installation", workflow, name)
					}
					installed = true
				}
				if name == build && strings.Contains(step.Run, "VerifyGradleDistribution.java") && !installed {
					t.Fatalf("%s must install the verified JDK before invoking Java", workflow)
				}
			}
			if name == build && !installed {
				t.Fatalf("%s missing verified JDK", workflow)
			}
		}
	}
}

func TestAndroidReleasePublishesAllFourABIsAndUniversal(t *testing.T) {
	releaseWorkflow := mustReadWorkflowDoc(t, ".github/workflows/build-android.yml")
	build := androidBuildPolicyJob(t, mustJob(t, releaseWorkflow, "build"))
	sign := mustJob(t, releaseWorkflow, "sign")
	bind := mustStepNamed(t, build, "Bind unsigned APKs to the source and AAR")
	validate := mustStepNamed(t, sign, "Validate unsigned signing inputs before loading secrets")
	prepare := mustStepNamed(t, mustJob(t, releaseWorkflow, "sign"), "Verify exact signed release APK contract")
	release := mustJob(t, releaseWorkflow, "release")
	attest := mustStepNamed(t, release, "Sign and attest artifacts")
	stage := mustStepNamed(t, release, "Stage release assets")
	for _, artifact := range []string{
		"Picocrypt-NG-android-armeabi-v7a.apk",
		"Picocrypt-NG-android-arm64-v8a.apk",
		"Picocrypt-NG-android-x86.apk",
		"Picocrypt-NG-android-x86_64.apk",
		"Picocrypt-NG-android-universal.apk",
	} {
		mustContain(t, prepare.Run, artifact)
		mustContain(t, fmt.Sprint(attest.With["paths"]), "out/"+artifact)
		mustContain(t, fmt.Sprint(stage.With["files"]), "out/"+artifact+".sigstore.json")
	}
	for _, abi := range []string{"armeabi-v7a", "arm64-v8a", "x86", "x86_64", "universal"} {
		mustContain(t, bind.Run, `"app-`+abi+`-release-unsigned.apk": $`)
	}
	mustContain(t, validate.Run, `(.apks | keys) == ["app-arm64-v8a-release-unsigned.apk", "app-armeabi-v7a-release-unsigned.apk", "app-universal-release-unsigned.apk", "app-x86-release-unsigned.apk", "app-x86_64-release-unsigned.apk"]`)
	mustContain(t, validate.Run, `expected_files=$(printf '%s\n' app-arm64-v8a-release-unsigned.apk app-armeabi-v7a-release-unsigned.apk app-universal-release-unsigned.apk app-x86-release-unsigned.apk app-x86_64-release-unsigned.apk build-inputs.json)`)
	mustContain(t, mustReadRepoFile(t, ".github/toolchains/android-signer/sign.sh"), "for abi in armeabi-v7a arm64-v8a x86 x86_64 universal; do")
}

func TestAndroidReleaseWorkflowsRunExactArtifactVerifier(t *testing.T) {
	verifierPath := filepath.Join(repoRoot(t), "android", "verify-release-apks.sh")
	info, err := os.Stat(verifierPath)
	if err != nil {
		t.Fatalf("stat Android release APK verifier: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("Android release APK verifier mode = %v, want executable", info.Mode().Perm())
	}
	verifier := mustReadRepoFile(t, "android/verify-release-apks.sh")
	// Keep Java native-access warnings out of the pinned apksigner diagnostic
	// without filtering stderr, which would weaken the fail-closed check.
	mustContain(t, verifier, `apksigner_command=("$APKSIGNER" -J-enable-native-access=ALL-UNNAMED)`)
	mustContain(t, verifier, `"${apksigner_command[@]}" verify --Werr --verbose --print-certs "$apk"`)

	for _, tc := range []struct {
		name, path, job, step, kind, directory string
	}{
		{"unsigned PR build", ".github/workflows/pr-test-build-android.yml", "pr-test-build-android", "Verify exact release APK contract", "unsigned", "android"},
		{"unsigned release build", ".github/workflows/build-android.yml", "build", "Verify exact unsigned release APK contract", "unsigned", "android"},
		{"signed release", ".github/workflows/build-android.yml", "sign", "Verify exact signed release APK contract", "signed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			job := mustJob(t, mustReadWorkflowDoc(t, tc.path), tc.job)
			if tc.path == ".github/workflows/build-android.yml" && tc.job == "build" {
				job = androidBuildPolicyJob(t, job)
			}
			step := mustStepNamed(t, job, tc.step)
			if step.WorkingDirectory != tc.directory {
				t.Fatalf("verifier working-directory = %q, want %q", step.WorkingDirectory, tc.directory)
			}
			if tc.kind == "signed" {
				mustContainInOrder(t, step.Run, `android/verify-release-apks.sh signed-apks "$VERSION" "$VERSION_CODE" io.github.picocrypt_ng.picocrypt_ng signed`, "mkdir out", "cp signed-apks/app-armeabi-v7a-release.apk", "cp signed-apks/app-arm64-v8a-release.apk", "cp signed-apks/app-x86-release.apk", "cp signed-apks/app-x86_64-release.apk", "cp signed-apks/app-universal-release.apk")
				if step.Env["VERSION"] != "${{ needs.build.outputs.version || inputs.version }}" || step.Env["VERSION_CODE"] != "${{ needs.build.outputs.version-code || steps.signing-metadata.outputs.version-code }}" {
					t.Fatal("signed verifier must check source-bound build version metadata")
				}
			} else {
				wantRun := strings.Join([]string{`./verify-release-apks.sh \`, `  app/build/outputs/apk/release \`, `  "$ORG_GRADLE_PROJECT_PICOCRYPT_VERSION_NAME" \`, `  "$ORG_GRADLE_PROJECT_PICOCRYPT_VERSION_CODE" \`, `  io.github.picocrypt_ng.picocrypt_ng \`, `  unsigned`}, "\n")
				if strings.TrimSpace(step.Run) != wantRun {
					t.Fatalf("unsigned verifier = %q, want %q", step.Run, wantRun)
				}
			}
			wantIf := ""
			if tc.kind == "signed" {
				wantIf = androidNativeStepGuard()
			}
			if step.If != wantIf || (step.ContinueOnError != nil && step.ContinueOnError != false) {
				t.Fatal("APK contract verification must block every freshly signed or unsigned candidate")
			}
			anchor, present := step.Env["PICOCRYPT_ANDROID_SIGNING_CERT_SHA256_FILE"]
			if tc.kind == "signed" {
				if !present || anchor != "android/release-signing-cert-sha256.txt" {
					t.Fatal("signed verifier must use the tracked production certificate fingerprint")
				}
			} else if present {
				t.Fatal("unsigned verifier must not have a signing trust override")
			}
		})
	}
}

func TestAndroidReleaseSigningTrustAnchorAndPublicationOrder(t *testing.T) {
	const trustedDigest = "e2f2a971231aa0b86882c63b87b689c71632c6d55168b1ce856952d07f6172b7"
	if anchor := mustReadRepoFile(t, "android/release-signing-cert-sha256.txt"); anchor != trustedDigest+"\n" {
		t.Fatalf("Android signing trust anchor = %q, want exact production certificate SHA-256", anchor)
	}
	workflow := mustReadWorkflowDoc(t, ".github/workflows/build-android.yml")
	for _, tc := range []struct {
		job   string
		steps []string
	}{
		{"build", []string{"Verify Android gomobile build policy", "Build Go Mobile AAR", "Run Unit Tests", "Run Android Lint", "Build unsigned release APKs", "Verify exact unsigned release APK contract", "Bind unsigned APKs to the source and AAR", "Upload unsigned release APKs"}},
		{"sign", []string{"Download source-bound unsigned APKs", "Fetch locked Android signing tools", "Build Android signing image before loading secrets", "Validate unsigned signing inputs before loading secrets", "Sign verified APKs with the offline SDK", "Verify exact signed release APK contract", "Upload signed release APKs"}},
		{"release", []string{"Download verified signed APKs", "Get version tag", "Sign and attest artifacts", "Generate release notes", "Stage release assets"}},
	} {
		job := mustJob(t, workflow, tc.job)
		if tc.job == "build" {
			job = androidBuildPolicyJob(t, job)
			if step := mustStepNamed(t, job, "Verify Android gomobile build policy"); strings.TrimSpace(step.Run) != "bash .github/scripts/test-android-gomobile-policy.sh" {
				t.Fatal("Android release must run the shared gomobile build policy before building its AAR")
			}
		}
		last := -1
		for _, name := range tc.steps {
			index := -1
			for i, step := range job.Steps {
				if step.Name == name {
					index = i
					wantIf := ""
					if tc.job == "sign" {
						wantIf = androidNativeStepGuard()
					}
					if step.If != wantIf || (step.ContinueOnError != nil && step.ContinueOnError != false) {
						t.Fatalf("Android %s step %s must run for each fresh candidate and block on failure", tc.job, name)
					}
					break
				}
			}
			if index <= last {
				t.Fatalf("Android %s step %s missing/out of order", tc.job, name)
			}
			last = index
		}
	}
}

func TestCurrentReleaseBodyContract(t *testing.T) {
	root := repoRoot(t)
	version := strings.TrimSpace(mustReadRepoFile(t, "VERSION"))
	const sourceSHA = "0123456789abcdef0123456789abcdef01234567"
	generate := func(t *testing.T, version, changelog string) string {
		t.Helper()
		command := exec.Command("bash", filepath.Join(root, ".github/actions/release-body/gen-release-body.sh"), version, changelog, "-")
		command.Env = append(os.Environ(), "GITHUB_SHA="+sourceSHA)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("generate release body: %v\n%s", err, output)
		}
		return string(output)
	}
	notesFor := func(t *testing.T, body, version string) string {
		t.Helper()
		_, notes, found := strings.Cut(body, "\n## What's new in "+version+"\n")
		if !found {
			t.Fatal("release body is missing the current changelog section")
		}
		notes, _, found = strings.Cut(notes, "\nFull changelog:")
		if !found {
			t.Fatal("release body is missing the full changelog link")
		}
		return notes
	}

	body := generate(t, version, filepath.Join(root, "Changelog.md"))
	mustContainInOrder(t, body, "| **x86** (32-bit) |", "**SHA-256**", "**Assets**", "**Show all assets**", "- 🌐 **Web version**")
	notes := notesFor(t, body, version)
	if strings.TrimSpace(notes) == "" {
		t.Fatal("release body must include notes for VERSION")
	}
	mustNotContain(t, notes, "\n- - ")
	mustNotContain(t, notes, "Unreleased development version")
	mustNotContain(t, notes, "v2.19")
	mustNotContain(t, notes, "experimental PCV3")
	mustContain(t, body, "source_commit="+sourceSHA)
	for artifact, owner := range map[string]string{
		"Picocrypt-NG": "build-linux.yml", "Picocrypt-NG-cli": "build-linux.yml", "Picocrypt-NG.deb": "build-linux.yml",
		"Picocrypt-NG-x86_64.pkg.tar.zst": "build-linux.yml", "Picocrypt-NG-x86_64.rpm": "build-linux.yml",
		"Picocrypt-NG-arm64": "build-linux.yml", "Picocrypt-NG-cli-arm64": "build-linux.yml",
		"Picocrypt-NG.dmg": "build-macos.yml", "Picocrypt-NG-cli-macos": "build-macos.yml",
		"Picocrypt-NG-portable.exe": "build-windows.yml", "Picocrypt-NG-cli.exe": "build-windows.yml", "Picocrypt-NG-Setup.exe": "build-windows.yml",
		"Picocrypt-NG-cli-Legacy.exe":          "build-windows-legacy.yml",
		"Picocrypt-NG-android-armeabi-v7a.apk": "build-android.yml", "Picocrypt-NG-android-arm64-v8a.apk": "build-android.yml",
		"Picocrypt-NG-android-x86.apk": "build-android.yml", "Picocrypt-NG-android-x86_64.apk": "build-android.yml", "Picocrypt-NG-android-universal.apk": "build-android.yml",
		"Picocrypt-NG-" + version + "-x86_64.AppImage": "build-appimage.yml", "Picocrypt-NG-" + version + "-x86_64.AppImage.zsync": "build-appimage.yml",
		"picocrypt-ng_" + version + "_amd64.snap": "build-snapcraft.yml",
	} {
		mustContain(t, body, "  "+artifact+") workflow="+owner+" ;;")
	}
	mustContain(t, body, `identity="https://github.com/Picocrypt-NG/Picocrypt-NG/.github/workflows/$workflow@refs/heads/main"`)
	for _, restriction := range []string{`--certificate-identity "$identity"`, `--certificate-github-workflow-sha "$source_commit"`, "--certificate-github-workflow-ref refs/heads/main", "--certificate-github-workflow-repository Picocrypt-NG/Picocrypt-NG", `--cert-identity "$identity"`, `--signer-digest "$source_commit"`, "--source-ref refs/heads/main", `--source-digest "$source_commit"`, "--predicate-type https://slsa.dev/provenance/v1", "--deny-self-hosted-runners"} {
		mustContain(t, body, restriction)
	}
	mustContain(t, body, "set -eu")
	mustContain(t, body, "standalone cosign bundle does not establish caller identity")
	mustContain(t, body, `test "$(git rev-parse HEAD)" = "$source_commit"`)
	mustContain(t, body, `--format json > "$file.verified-provenance.json"`)
	mustContain(t, body, `bash "$policy" online "$file.verified-provenance.json" "$workflow" "$source_commit"`)
	mustNotContain(t, body, "--certificate-identity-regexp")

	for _, rawHTML := range []string{"<ul", "</ul>", "<li", "</li>", "<strong", "</strong>", "<code", "</code>"} {
		mustNotContain(t, body, rawHTML)
	}
	mustNotContain(t, body, "production signing remains pending")

	for _, supported := range []string{
		"Picocrypt-NG-android-armeabi-v7a.apk",
		"Picocrypt-NG-android-arm64-v8a.apk",
		"Picocrypt-NG-android-x86.apk",
		"Picocrypt-NG-android-x86_64.apk",
		"Picocrypt-NG-android-universal.apk",
		"Android 8.0+",
	} {
		mustContain(t, body, supported)
	}
	mustNotContain(t, body, "Android 8.0+ on 64-bit ARM or x86-64 devices")

	t.Run("selects only the requested version", func(t *testing.T) {
		changelog := filepath.Join(t.TempDir(), "Changelog.md")
		const fixture = "# v3.0.1\n\n- Patch release notes.\n\n# v3.0\n\n<ul>\n<li>✓ <strong>Base release notes.</strong></li>\n</ul>\n\n# v2.19\n\n- Older notes.\n"
		if err := os.WriteFile(changelog, []byte(fixture), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ version, want string }{
			{"3.0.1", "- Patch release notes."},
			{"3.0", "- **Base release notes.**"},
		} {
			if got := strings.TrimSpace(notesFor(t, generate(t, tc.version, changelog), tc.version)); got != tc.want {
				t.Errorf("release notes for %s = %q, want %q", tc.version, got, tc.want)
			}
		}
	})
}

func TestAndroidGradleSupplyChainVerificationConfigured(t *testing.T) {
	// The Gradle action authenticates the wrapper JAR; the distribution
	// preflight compares the configured ZIP pin to Gradle's published sum.
	const verify = "java .github/scripts/VerifyGradleDistribution.java"
	wrapperAction := regexp.MustCompile(`^gradle/actions/wrapper-validation@[0-9a-f]{40}$`)
	for name, steps := range map[string][]workflowStep{
		"PR build":      mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-android.yml"), "pr-test-build-android").Steps,
		"device tests":  mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/android-instrumented.yml"), "android-instrumented").Steps,
		"release build": mustReadCompositeActionDoc(t, ".github/actions/build-android/action.yml").Runs.Steps,
	} {
		distribution, jar := false, false
		for _, step := range steps {
			if strings.Contains(step.Run, "./gradlew") {
				break
			}
			if step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) {
				continue
			}
			distribution = distribution || strings.TrimSpace(step.Run) == verify
			jar = jar || (wrapperAction.MatchString(step.Uses) && len(step.With) == 0)
		}
		if !distribution || !jar {
			t.Errorf("%s must verify the official distribution and wrapper JAR before Gradle runs", name)
		}
	}

	metadata := mustReadRepoFile(t, "android/gradle/verification-metadata.xml")
	mustContain(t, metadata, "<verification-metadata")
	mustContain(t, metadata, "<verify-metadata>true</verify-metadata>")
	mustMatch(t, metadata, `<sha256 value="[0-9a-f]{64}"`)

	var dependabot struct {
		Updates []struct {
			PackageEcosystem string `yaml:"package-ecosystem"`
			Directory        string `yaml:"directory"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal([]byte(mustReadRepoFile(t, ".github/dependabot.yml")), &dependabot); err != nil {
		t.Fatalf("unmarshal dependabot yaml: %v", err)
	}
	for _, want := range []struct {
		ecosystem string
		directory string
	}{
		{ecosystem: "gomod", directory: "src/"},
		{ecosystem: "gradle", directory: "android/"},
		{ecosystem: "github-actions", directory: "/"},
	} {
		found := false
		for _, update := range dependabot.Updates {
			if update.PackageEcosystem == want.ecosystem && update.Directory == want.directory {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("dependabot updates missing package-ecosystem %q with directory %q together", want.ecosystem, want.directory)
		}
	}
}

func TestAndroidGradleVerificationPrereleaseMetadataIsExplicitlyScoped(t *testing.T) {
	var metadata struct {
		Components []struct {
			Group   string `xml:"group,attr"`
			Name    string `xml:"name,attr"`
			Version string `xml:"version,attr"`
		} `xml:"components>component"`
	}
	if err := xml.Unmarshal([]byte(mustReadRepoFile(t, "android/gradle/verification-metadata.xml")), &metadata); err != nil {
		t.Fatalf("parse Gradle verification metadata XML: %v", err)
	}

	// These are accepted build-tool/test-platform metadata entries, not app
	// runtime/library upgrades. Any future prerelease metadata needs explicit
	// review before being added here.
	allowedPrereleaseComponents := map[string]struct{}{
		"com.android.tools.build.jetifier:jetifier-core:1.0.0-beta10":              {},
		"com.android.tools.build.jetifier:jetifier-processor:1.0.0-beta10":         {},
		"com.google.testing.platform:android-device-provider-local:0.0.9-alpha03":  {},
		"com.google.testing.platform:android-device-provider-local:0.0.9-alpha04":  {},
		"com.google.testing.platform:android-driver-instrumentation:0.0.9-alpha03": {},
		"com.google.testing.platform:android-driver-instrumentation:0.0.9-alpha04": {},
		"com.google.testing.platform:android-test-plugin:0.0.9-alpha03":            {},
		"com.google.testing.platform:android-test-plugin:0.0.9-alpha04":            {},
		"com.google.testing.platform:core:0.0.9-alpha03":                           {},
		"com.google.testing.platform:core:0.0.9-alpha04":                           {},
		"com.google.testing.platform:core-proto:0.0.9-alpha03":                     {},
		"com.google.testing.platform:core-proto:0.0.9-alpha04":                     {},
		"com.google.testing.platform:launcher:0.0.9-alpha03":                       {},
		"com.google.testing.platform:launcher:0.0.9-alpha04":                       {},
		"org.junit:junit-bom:5.11.0-M2":                                            {},
	}
	presentAllowed := make(map[string]struct{}, len(allowedPrereleaseComponents))

	var unreviewed []string
	for _, component := range metadata.Components {
		if !isPrereleaseVersion(component.Version) {
			continue
		}
		id := component.Group + ":" + component.Name + ":" + component.Version
		if _, ok := allowedPrereleaseComponents[id]; ok {
			presentAllowed[id] = struct{}{}
			continue
		}
		unreviewed = append(unreviewed, id)
	}
	if len(unreviewed) > 0 {
		t.Fatalf("Gradle verification metadata contains unreviewed prerelease components:\n%s", strings.Join(unreviewed, "\n"))
	}
	for id := range allowedPrereleaseComponents {
		if _, ok := presentAllowed[id]; !ok {
			t.Fatalf("allowlisted Gradle prerelease metadata entry %q is not present", id)
		}
	}
}

func TestGradleWrapperLineEndingsAreGoverned(t *testing.T) {
	attributes := mustReadRepoFile(t, ".gitattributes")
	for _, want := range []struct {
		path string
		eol  string
	}{
		{path: "/android/gradlew", eol: "lf"},
		{path: "/android/gradlew.bat", eol: "crlf"},
	} {
		pattern := `(?m)^` + regexp.QuoteMeta(want.path) + `\s+text\s+eol=` + want.eol + `$`
		if !regexp.MustCompile(pattern).MatchString(attributes) {
			t.Errorf(".gitattributes must pin %s as text eol=%s", want.path, want.eol)
		}
	}
}

var prereleaseVersionPattern = regexp.MustCompile(`(?i)(?:^|[-.])(?:alpha|beta|rc|m[0-9]+|milestone|snapshot|eap|preview|canary|dev)(?:[0-9]+)?(?:$|[-.])`)

func isPrereleaseVersion(version string) bool {
	return prereleaseVersionPattern.MatchString(version)
}

func TestPrereleaseVersionPatternCoversCommonMarkers(t *testing.T) {
	for _, version := range []string{
		"0.0.9-alpha03",
		"1.0.0-beta10",
		"5.11.0-M2",
		"1.0.0-milestone-1",
		"1.0.0-SNAPSHOT",
		"2.0.0-eap1",
		"2.0.0-preview.1",
		"2.0.0-canary",
		"2.0.0-dev-20260707",
	} {
		if !isPrereleaseVersion(version) {
			t.Errorf("isPrereleaseVersion(%q) = false, want true", version)
		}
	}

	for _, version := range []string{
		"1.0.0",
		"1.0.0-release",
		"1.0.0-device",
		"1.0.0-previewable",
	} {
		if isPrereleaseVersion(version) {
			t.Errorf("isPrereleaseVersion(%q) = true, want false", version)
		}
	}
}

func TestAndroidGomobileBuildUsesReproducibleLinkerFlags(t *testing.T) {
	content := mustReadRepoFile(t, "android/build-gomobile.sh")

	mustContain(t, content, `REQUIRED_GO_VERSION="go1.27.5"`)
	mustContain(t, content, `-ldflags="$GOMOBILE_LDFLAGS"`)
	mustContain(t, content, `-s -w -buildid=`)
}

func TestAndroidInstrumentedWorkflowIsManualAndPinned(t *testing.T) {
	const (
		focusedClasses  = "io.github.picocrypt_ng.picocrypt_ng.FileCopyServiceTest,io.github.picocrypt_ng.picocrypt_ng.StagingServiceInstrumentedTest,io.github.picocrypt_ng.picocrypt_ng.GoBridgeProgressMappingTest,io.github.picocrypt_ng.picocrypt_ng.MainActivityUITest,io.github.picocrypt_ng.picocrypt_ng.DialogFocusTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.D1CommentsUiTest,io.github.picocrypt_ng.picocrypt_ng.OperationNotificationTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.PasswordCardTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileCardWriterPolicyTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.ProgressCardTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.DecryptOptionsCardTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.ErrorDialogTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.FileCardTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.KeyfileClearLifecycleTest,io.github.picocrypt_ng.picocrypt_ng.ui.components.WorkButtonTest,io.github.picocrypt_ng.picocrypt_ng.MainActivityStateTest"
		extendedClasses = "io.github.picocrypt_ng.picocrypt_ng.OperationManagerIntegrationTest io.github.picocrypt_ng.picocrypt_ng.LegacyForceDeviceTest"
	)

	content := mustReadWorkflow(t, ".github/workflows/android-instrumented.yml")
	mustContain(t, content, "workflow_dispatch:")
	mustContain(t, content, "test_scope:")
	mustContain(t, content, "default: focused")
	mustContain(t, content, "- focused")
	mustContain(t, content, "- extended")
	mustMatch(t, content, `ReactiveCircus/android-emulator-runner@[0-9a-f]{40}`)
	mustNotContain(t, content, "connectedDebugAndroidTest \\")

	// Keep the manual instrumented workflow on the target-SDK runtime.
	instrJob := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/android-instrumented.yml"), "android-instrumented")
	instrEmulator := mustHaveStepUsingPrefix(t, instrJob, "ReactiveCircus/android-emulator-runner@")
	if got := instrEmulator.With["api-level"]; got != 36 {
		t.Fatalf("instrumented emulator api-level = %v, want 36", got)
	}
	if got := instrEmulator.With["disk-size"]; got != "2048M" {
		t.Fatalf("instrumented emulator disk-size = %v, want 2048M", got)
	}
	if got := instrEmulator.With["avd-name"]; got != "picocrypt-ci-api36" || instrEmulator.Env["PICOCRYPT_EXPECTED_AVD"] != "picocrypt-ci-api36" {
		t.Fatalf("instrumented restart gate AVD = %#v/%q, want picocrypt-ci-api36", got, instrEmulator.Env["PICOCRYPT_EXPECTED_AVD"])
	}
	if got := instrEmulator.With["emulator-port"]; got != 5554 || instrEmulator.Env["ANDROID_SERIAL"] != "emulator-5554" {
		t.Fatalf("instrumented restart gate emulator = %#v/%q, want 5554/emulator-5554", got, instrEmulator.Env["ANDROID_SERIAL"])
	}
	wantScript := `case "$PICOCRYPT_TEST_SCOPE" in focused|extended) ;; *) echo "Unsupported test scope" >&2; exit 1 ;; esac; bash ../.github/scripts/run-android-device-tests.sh 36 ` + strings.ReplaceAll(focusedClasses, ",", " ") + ` ${{ inputs.test_scope == 'extended' && '` + extendedClasses + `' || '' }} && bash ../.github/scripts/run-android-journal-restart-test.sh 36`
	if got := instrEmulator.Env["PICOCRYPT_TEST_SCOPE"]; got != "${{ inputs.test_scope }}" {
		t.Fatalf("instrumented scope env = %q, want dispatch input", got)
	}
	if got := instrEmulator.With["script"]; got != wantScript {
		t.Fatalf("instrumented script = %#v, want exact focused and extended selectors %q", got, wantScript)
	}
}

func TestWindowsLegacyPRWorkflowIsCLIOnly(t *testing.T) {
	content := mustReadWorkflow(t, ".github/workflows/pr-test-build-windows-legacy.yml")
	mustContain(t, content, "Picocrypt-NG-cli-Legacy.exe")
	mustContain(t, content, "Build CLI-only legacy binary")
	mustNotContain(t, content, "Build GUI with GLES")
	mustNotContain(t, content, "Add icon, manifest, and version info")
	mustNotContain(t, content, "Mesa3D")
}

func TestWindowsLegacyReleaseWorkflowIsCLIOnly(t *testing.T) {
	content := windowsBuildPolicyContent(t, ".github/workflows/build-windows-legacy.yml")
	mustContain(t, content, "Picocrypt-NG-cli-Legacy.exe")
	mustContain(t, content, "Build CLI-only legacy binary")
	mustNotContain(t, content, "Build GUI with GLES")
	mustNotContain(t, content, "Add icon, manifest, and version info")
	mustNotContain(t, content, "Mesa3D")
}

func TestWindowsLegacyWorkflowsBuildFreshSourceToolchain(t *testing.T) {
	for _, tc := range []struct{ path, job string }{
		{".github/workflows/pr-test-build-windows-legacy.yml", "pr-test-build-windows-legacy"},
		{".github/workflows/build-windows-legacy.yml", "build"},
	} {
		job := windowsBuildPolicyJob(t, tc.path, tc.job)
		mustNotHaveStepNamed(t, job, "Cache go-legacy-win7")
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/cache@") && strings.Contains(fmt.Sprint(step.With["path"]), "go-legacy") {
				t.Fatalf("%s must not restore executable legacy toolchains from cache", tc.path)
			}
		}
		build := mustStepNamed(t, job, "Build patched Go 1.27.5 for Windows 7/8")
		if build.Shell != "pwsh" || build.If != "" || build.ContinueOnError != nil {
			t.Fatal("legacy compiler source build must run unconditionally and fail closed")
		}
		mustContainInOrder(t, build.Run, ".github/scripts/build-legacy-go.ps1", "-ManifestPath '.github/toolchains/legacy-go/manifest.json'", `-OutputRoot 'C:\go-legacy'`)
	}
	builder := mustReadRepoFile(t, ".github/scripts/build-legacy-go.ps1")
	mustContainInOrder(t, builder, "if (Test-Path -LiteralPath $OutputRoot)", "Refusing to reuse an existing toolchain directory", "New-Item -ItemType Directory -Path $OutputRoot")
	for _, flag := range []string{"--fail", "--location", "--proto '=https'", "--proto-redir '=https'", "--connect-timeout 30", "--max-time 300", "--retry-max-time 600", "--remove-on-error"} {
		mustContain(t, builder, flag)
	}
	mustContainInOrder(t, builder, "Get-VerifiedSource $manifest.bootstrap_windows_amd64.url", "Get-VerifiedSource $manifest.source.url", "Expand-Archive -LiteralPath $bootstrapArchive")
	mustContainInOrder(t, builder, "Get-VerifiedSource $patch.url $patch.sha256", "git -C $goRoot apply --check", "git -C $goRoot apply --")
	mustContainInOrder(t, builder, "$env:GOROOT_BOOTSTRAP = Join-Path $bootstrapRoot 'go'", "$env:GOAMD64 = 'v1'", "cmd.exe /d /c make.bat", "assert-windows-legacy-pe.ps1")
}

func TestGoToolchainsStayOnApprovedVersions(t *testing.T) {
	type workflowLane struct {
		path string
		job  string
	}
	requiredLanes := []workflowLane{
		{path: ".github/workflows/android-instrumented.yml", job: "android-instrumented"},
		{path: ".github/workflows/build-android.yml", job: "build"},
		{path: ".github/workflows/build-appimage.yml", job: "build"},
		{path: ".github/workflows/build-linux.yml", job: "build-amd64"},
		{path: ".github/workflows/build-linux.yml", job: "build-arm64"},
		{path: ".github/workflows/build-macos.yml", job: "build"},
		{path: ".github/workflows/build-windows.yml", job: "build"},
		{path: ".github/workflows/pr-static-checks.yml", job: "static-checks"},
		{path: ".github/workflows/pr-test-build-android.yml", job: "pr-test-build-android"},
		{path: ".github/workflows/pr-test-build-linux.yml", job: "build"},
		{path: ".github/workflows/pr-test-build-linux.yml", job: "tests"},
		{path: ".github/workflows/pr-test-build-linux.yml", job: "production-kdf"},
		{path: ".github/workflows/pr-test-build-macos.yml", job: "pr-test-build-macos"},
		{path: ".github/workflows/pr-test-build-windows.yml", job: "pr-test-build-windows"},
	}

	workflowFiles, err := filepath.Glob(filepath.Join(repoRoot(t), ".github", "workflows", "*.yml"))
	if err != nil {
		t.Fatalf("glob workflows: %v", err)
	}

	var releaseGo struct {
		Version string
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/release-go.json")), &releaseGo); err != nil {
		t.Fatal(err)
	}
	if releaseGo.Version != "go1.27.5" {
		t.Fatalf("locked release Go version = %q, want go1.27.5", releaseGo.Version)
	}
	setupGoSteps := make(map[workflowLane]int, len(requiredLanes))
	for _, absPath := range workflowFiles {
		relPath, err := filepath.Rel(repoRoot(t), absPath)
		if err != nil {
			t.Fatalf("rel path for %s: %v", absPath, err)
		}
		relPath = filepath.ToSlash(relPath)
		workflow := mustReadWorkflowDoc(t, relPath)
		for jobName, job := range workflow.Jobs {
			lane := workflowLane{path: relPath, job: jobName}
			for _, step := range job.Steps {
				switch step.Uses {
				case "./.github/actions/build-linux":
					job.Steps = append(job.Steps, linuxBuildPolicyJob(t, ".github/workflows/build-linux.yml").Steps...)
				case "./.github/actions/build-appimage", "./.github/actions/build-android",
					"./.github/actions/build-macos", "./.github/actions/build-snapcraft",
					"./.github/actions/build-windows", "./.github/actions/build-windows-legacy":
					action := mustReadCompositeActionDoc(t, strings.TrimPrefix(step.Uses, "./")+"/action.yml")
					job.Steps = append(job.Steps, action.Runs.Steps...)
				}
			}
			for _, step := range job.Steps {
				if strings.Contains(step.Run, "bash .github/scripts/prepare-release-go.sh ") {
					setupGoSteps[lane]++
					continue
				}
				if !strings.HasPrefix(step.Uses, "actions/setup-go@") {
					continue
				}
				setupGoSteps[lane]++
				if got := step.With["go-version"]; got != "1.27.5" {
					t.Fatalf("%s job %s go-version = %#v, want 1.27.5", relPath, jobName, got)
				}
			}
		}
	}
	for _, lane := range requiredLanes {
		if got := setupGoSteps[lane]; got != 1 {
			t.Fatalf("%s job %s setup-go steps = %d, want exactly 1", lane.path, lane.job, got)
		}
	}

	mise := mustReadRepoFile(t, "mise.toml")
	var config struct {
		Tools map[string]string
		Tasks map[string]struct{ Tools map[string]string }
	}
	if _, err := toml.Decode(mise, &config); err != nil {
		t.Fatalf("decode mise toolchain configuration: %v", err)
	}
	for tool, want := range map[string]string{
		"go":                                   "1.27.5",
		"go:golang.org/x/vuln/cmd/govulncheck": "1.11.0",
	} {
		if got := config.Tools[tool]; got != want {
			t.Errorf("desktop %s = %q, want %q", tool, got, want)
		}
	}
	// Android bindings retain the toolchain required by build-gomobile.sh,
	// even when the desktop development tools are upgraded.
	for tool, want := range map[string]string{
		"go":                                  "1.27.5",
		"go:golang.org/x/mobile/cmd/gobind":   "v0.0.0-20261210021432-8278c22f72ca",
		"go:golang.org/x/mobile/cmd/gomobile": "v0.0.0-20261210021432-8278c22f72ca",
	} {
		if got := config.Tasks["android:gomobile"].Tools[tool]; got != want {
			t.Errorf("Android %s = %q, want %q", tool, got, want)
		}
	}

	goMod := mustReadRepoFile(t, "src/go.mod")
	mustMatch(t, goMod, `(?m)^go 1\.27\.5$`)
	mustNotContain(t, goMod, "\ntoolchain ")

	staticChecks := mustReadWorkflow(t, ".github/workflows/pr-static-checks.yml")
	mustContain(t, staticChecks, "golang.org/x/vuln/cmd/govulncheck@v1.11.0")
	mustNotContain(t, staticChecks, "golang.org/x/vuln/cmd/govulncheck@latest")
}

func TestSnapcraftBuildUsesExactGoToolchain(t *testing.T) {
	content := mustReadRepoFile(t, "dist/snapcraft/snapcraft.yaml")
	mustContain(t, content, "https://go.dev/dl/go1.27.5.linux-amd64.tar.gz")
	mustContain(t, content, "sha256/174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91")
	mustContain(t, content, `PATH: "${CRAFT_STAGE}/go/bin:${PATH}"`)
	mustContain(t, content, `GOROOT: "${CRAFT_STAGE}/go"`)
	mustContain(t, content, "GOTOOLCHAIN: local")
	mustContain(t, content, `test "$(go env GOVERSION)" = "go1.27.5"`)
	mustNotContain(t, content, "source-subdir: go")
	mustNotContain(t, content, "build-snaps:\n      - go")
}

func TestWindowsLegacyWorkflowsUsePinnedLocalFork(t *testing.T) {
	for _, tc := range []struct{ path, job string }{
		{".github/workflows/build-windows-legacy.yml", "build"},
		{".github/workflows/pr-test-build-windows-legacy.yml", "pr-test-build-windows-legacy"},
	} {
		job := windowsBuildPolicyJob(t, tc.path, tc.job)
		if job.Env["GOTOOLCHAIN"] != "local" || job.Env["GOAMD64"] != "v1" || job.Env["GOEXPERIMENT"] != "" {
			t.Fatalf("%s must pin local toolchain and baseline x86-64 CPU settings", tc.path)
		}
		inspect := mustStepNamed(t, job, "Verify Go installation")
		for _, required := range []string{`C:\go-legacy\go\bin\go.exe`, `C:\go-legacy\go`, "Get-Command go -CommandType Application | Select-Object -First 1", "go env -json GOROOT GOVERSION GOTOOLCHAIN GOOS GOARCH GOAMD64 GOEXPERIMENT", "$actualGo -ne $expectedGo", "$goEnvironment.GOROOT -ne $expectedRoot", "go1.27.5", "$goEnvironment.GOAMD64 -ne 'v1'", "$goEnvironment.GOTOOLCHAIN -ne 'local'"} {
			mustContain(t, inspect.Run, required)
		}
		regression := mustStepNamed(t, job, "Run native legacy toolchain regressions")
		if regression.Shell != "pwsh" || regression.If != "" || regression.ContinueOnError != nil {
			t.Fatal("native compatibility/random-source regressions must block the legacy build")
		}
		for _, required := range []string{"run-windows-native-tests.ps1", `-GoExecutable 'C:\go-legacy\go\bin\go.exe'`, "'-count=1', '-p', '1'", "'os', 'internal/syscall/windows', 'crypto/internal/sysrand'", "'^TestReadRandomFromRtlGenRandom$', 'runtime'", "if ($LASTEXITCODE -ne 0)"} {
			mustContain(t, regression.Run, required)
		}
		verify := mustStepNamed(t, job, "Verify legacy binary toolchain")
		mustContain(t, verify.Run, "go version -m")
		mustContain(t, verify.Run, `go1\.27\.5`)
		mustContain(t, verify.Run, `GOAMD64=v1`)
		mustContain(t, verify.Run, ".github/scripts/assert-windows-legacy-pe.ps1")
		mustContainInOrder(t, windowsBuildPolicyContent(t, tc.path), "name: Build patched Go 1.27.5 for Windows 7/8", "name: Verify Go installation", "name: Run native legacy toolchain regressions", "name: Run tests", "name: Build CLI-only legacy binary", "name: Verify legacy binary toolchain", "name: Compress with upx")
	}
}

func TestWindowsLegacyToolchainInputsHaveApprovedDigests(t *testing.T) {
	var manifest struct {
		Version string `json:"version"`
		Source  struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
		} `json:"source"`
		Bootstrap struct {
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
		} `json:"bootstrap_windows_amd64"`
		Vendor  string `json:"vendor_commit"`
		Patches []struct {
			Path   string `json:"path"`
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
			Local  string `json:"local"`
		} `json:"patches"`
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/legacy-go/manifest.json")), &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "go1.27.5" || manifest.Source.URL != "https://go.dev/dl/go1.27.5.src.tar.gz" || manifest.Source.SHA256 != "72b8bac669666b1a72706f0703babf8936f316183afd4cdc479adb2a59b34779" || manifest.Bootstrap.URL != "https://go.dev/dl/go1.27.5.windows-amd64.zip" || manifest.Bootstrap.SHA256 != "d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847" || manifest.Vendor != "2f6cdc24e8e5c029eafebe42fcbe966cc0589f97" {
		t.Fatal("legacy source/bootstrap must retain the approved official Go release digests and compatibility source commit")
	}
	expected := map[string]string{
		"0001-cmd-link-syscall-set-pe-minimum-target-version-to-windows-7.patch":                          "570e24cd21fdf4b78acba041a1046e4ea96670fd3c306e39a469430ff60d799f",
		"0002-runtime-syscall-fall-back-to-loading-system-dlls-by-absolute-path.patch":                    "77c2c38b61a515771e056a8f33e9df3f63573d3984ea9ef22338161b61a4d143",
		"0003-runtime-crypto-internal-sysrand-fall-back-to-rtlgenrandom-when-processprng-is-absent.patch": "c205f48a3c2320fca53b382ec938f45ba0d91792824ab52b0ab29ccf0d2c6d1c",
		"0004-syscall-restore-windows-7-console-handle-handling-in-startprocess.patch":                    "3c532ff58c8eea2d99fde2cef76e32ee385ea46595ecd4a2962fe653f7e2376d",
		"0005-os-fall-back-to-file-id-both-dir-info-when-reading-directories.patch":                       "65e6094182fe38840e0cf6d115bd255d93d2612d60ee376add5ed88666493ea5",
		"0006-os-open-the-console-devices-by-the-names-windows-7-accepts.patch":                           "1c49ba65ee707641b523ceac484abb159141d62c691ffb9763c80e267c74d0fc",
		"0007-net-fall-back-when-wsa-flag-no-handle-inherit-is-rejected.patch":                            "18708da2f6ee2684c9a066d476d561bdde2f2facdb9d045390c66637c321de57",
		"0008-internal-poll-keep-a-handle-that-cannot-leave-its-completion-port.patch":                    "be08ba5bf402e73b4f920eb999e33515cbdc68075ad7e8166be0c0c4ff4803ca",
		"0009-internal-poll-do-not-skip-the-completion-port-for-datagram-sockets.patch":                   "2798fe0c8d4f3e2ad1daa0978044db22457bdbbe948adc51636d3defb3ae15e8",
		"0010-internal-poll-keep-file-handles-off-a-completion-port-they-cannot-leave.patch":              "128437a47db907b20b20944849a5b950b436e1d119c4c983eacd708bc529a66f",
		"0012-internal-syscall-windows-clear-the-read-only-attribute-on-a-directory.patch":                "def59f1e865fc30b017fe433a68a0a065545f1d2597bb5c169dec950eae4c93a",
		"0013-internal-syscall-windows-os-free-the-name-before-a-delete-completes.patch":                  "6adae4030f50e5a1b9280a65f04374ddff0a2e2bf1dc4431ca45a50e54a97d66",
		"0014-internal-syscall-windows-replace-a-rename-target-where-posix-rename-is-missing.patch":       "d51589b85ae5b5c0e1fc30d2eb99ff5eaf6d9a8900722398d50f097cfcbd897d",
		"0015-runtime-race-cmd-link-let-race-binaries-start-on-windows-7.patch":                           "be4f7ff668455394a845040695fdacec81eaaffe555496dd642695b7de4d7138",
	}
	if len(manifest.Patches) != len(expected) {
		t.Fatal("legacy compatibility patch catalog must contain the complete reviewed set")
	}
	previous := ""
	for _, patch := range manifest.Patches {
		if expected[patch.Path] != patch.SHA256 || patch.Path <= previous {
			t.Fatalf("unreviewed, duplicate, or misordered compatibility patch %s", patch.Path)
		}
		previous = patch.Path
		if strings.HasPrefix(patch.Path, "0010-") || strings.HasPrefix(patch.Path, "0013-") {
			if patch.Local != "patches/"+patch.Path || patch.URL != "" {
				t.Fatal("reviewed local compatibility fix must use its exact catalog path")
			}
			content, err := os.ReadFile(filepath.Join(repoRoot(t), ".github/toolchains/legacy-go", patch.Local))
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%x", sha256.Sum256(content)) != patch.SHA256 {
				t.Fatal("local compatibility patch bytes differ from their reviewed digest")
			}
		} else if patch.Local != "" || patch.URL != "https://raw.githubusercontent.com/thongtech/go-legacy-win7/"+manifest.Vendor+"/patches/"+patch.Path {
			t.Fatal("vendor compatibility patches must use the exact immutable source URL")
		}
	}
	pe := mustReadRepoFile(t, ".github/scripts/assert-windows-legacy-pe.ps1")
	for _, required := range []string{"0x8664", "0x20B", "$stream.Position = $peOffset + 64", "$stream.Position = $peOffset + 72", "$reader.ReadUInt16() -ne 6 -or $reader.ReadUInt16() -ne 1"} {
		mustContain(t, pe, required)
	}
}

func TestJobPermissionMapDisablesUnspecifiedWorkflowPermissions(t *testing.T) {
	workflow := workflowDoc{Permissions: map[string]string{"contents": "write", "id-token": "write"}}
	mustEffectivePermission(t, workflow, workflowJob{}, "id-token", "write")
	job := workflowJob{Permissions: map[string]string{"contents": "read"}}
	mustEffectivePermission(t, workflow, job, "contents", "read")
	mustEffectivePermission(t, workflow, job, "id-token", "none")
	mustEffectivePermission(t, workflow, workflowJob{Permissions: map[string]string{}}, "contents", "none")
}

func TestExternalActionSHARejectsMutableValueHiddenByYAMLComment(t *testing.T) {
	const digest = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
	for _, tc := range []struct {
		name, source string
		pinned       bool
	}{
		{"immutable", "uses: actions/cache@" + digest + " # v6.1.0", true},
		{"mutable comment spoof", "uses: actions/cache@" + digest + "-mutable # uses: actions/cache@" + digest + " # v6.1.0", false},
		{"mutable quoted ref", "uses: 'actions/cache@" + digest + "-mutable' # v6.1.0", false},
		{"major version", "uses: actions/cache@v6 # v6.1.0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var step workflowStep
			if err := yaml.Unmarshal([]byte(tc.source), &step); err != nil {
				t.Fatal(err)
			}
			if got := externalActionSHARefPattern.MatchString(step.Uses); got != tc.pinned {
				t.Fatalf("parsed ref %q immutable = %v, want %v", step.Uses, got, tc.pinned)
			}
		})
	}
}
