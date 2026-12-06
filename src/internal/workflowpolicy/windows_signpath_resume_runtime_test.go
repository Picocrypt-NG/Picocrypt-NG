//go:build linux

package workflowpolicy

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestWindowsSignPathResumeRejectsPendingExpiredAndSubstitutedRequests(t *testing.T) {
	for _, tc := range []struct{ name, want string }{
		{"bad window", "must be an integer"},
		{"invalid active wait", "SIGNPATH_ACTIVE_WAIT_MINUTES must be an integer"},
		{"pending", "Continue this run after approval"},
		{"approved while waiting", ""},
		{"denied while waiting", "unsuccessful or unexpected"},
		{"wrong origin while waiting", "origin or policy differs"},
		{"expired", "approval window expired"},
		{"input changed", "does not match the immutable original input"},
		{"wrong request", "different request ID"},
		{"wrong commit", "origin or policy differs"},
		{"wrong attempt", "origin or policy differs"},
		{"wrong run", "origin or policy differs"},
		{"retained completion", ""},
		{"approved download", ""},
		{"batch approved", ""},
		{"batch missing uninstaller", "Unexpected SignPath signed payload files"},
		{"batch substituted artifact configuration", "origin or policy differs"},
		{"unexpected filename", "Unexpected SignPath signed payload files"},
		{"extra archive member", "Unexpected SignPath signed payload files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, env := windowsReusableFixture(t, "build-windows")
			pwsh, err := exec.LookPath("pwsh")
			if err != nil {
				t.Skip("PowerShell unavailable")
			}
			phase := "windows-binaries"
			batch := strings.HasPrefix(tc.name, "batch ")
			if batch {
				phase = "windows-components"
			}
			const requestID = "11111111-2222-4333-8444-555555555555"
			digest := "sha256:" + strings.Repeat("a", 64)
			expiry := time.Now().Add(time.Hour)
			env["RUNNER_TEMP"] = dir
			env["GITHUB_STEP_SUMMARY"] = filepath.Join(dir, "summary")
			env["SIGNPATH_PHASE"], env["SIGNPATH_PROJECT_SLUG"] = phase, "test-project"
			env["SIGNPATH_INPUT_ID"], env["SIGNPATH_INPUT_DIGEST"] = "41", digest
			env["SIGNPATH_API_TOKEN"] = "fake-signpath-token"
			env["SIGNPATH_APPROVAL_WINDOW_HOURS"] = "12"
			env["SIGNPATH_ACTIVE_WAIT_MINUTES"] = "0"
			if strings.Contains(tc.name, "while waiting") {
				env["SIGNPATH_ACTIVE_WAIT_MINUTES"] = "1"
				env["FIXTURE_WAIT_SCENARIO"] = tc.name
			}
			env["SIGNPATH_COMPLETED_ARTIFACT_ID"] = ""
			env["SIGNPATH_OUTPUT_PATH"] = filepath.Join(dir, "signed-output")
			env["FIXTURE_SIGNED_ZIP"] = ""
			env["FIXTURE_REQUEST_URI"] = "https://app.signpath.io/Api/v1/d6e78672-6bae-47d3-b2b8-fa464705b34e/SigningRequests/" + requestID
			operation := "retrieve"
			if tc.name == "bad window" {
				operation, env["SIGNPATH_APPROVAL_WINDOW_HOURS"] = "inspect", "25"
			}
			if tc.name == "invalid active wait" {
				operation, env["SIGNPATH_ACTIVE_WAIT_MINUTES"] = "inspect", "46"
			}
			if tc.name == "expired" || tc.name == "retained completion" {
				expiry = time.Now().Add(-time.Hour)
			}
			checkpoint := map[string]any{
				"schema": 1, "repository": env["GITHUB_REPOSITORY"], "source_sha": env["GITHUB_SHA"], "run_id": "123",
				"attempt": "1", "phase": phase, "project": env["SIGNPATH_PROJECT_SLUG"],
				"policy": "release-signing", "request_id": requestID, "input_id": "41",
				"input_digest": digest, "expires_at": expiry.Unix(),
			}
			if tc.name == "input changed" {
				checkpoint["input_digest"] = "sha256:" + strings.Repeat("b", 64)
			}
			writeWindowsMetadataFixture(t, filepath.Join(dir, "signpath-"+phase+"-request", "request.json"), signPathResumeFixtureJSON(t, checkpoint), 0o600)
			origin := map[string]string{"url": "https://github.com/" + env["GITHUB_REPOSITORY"], "branchName": "main", "commitId": env["GITHUB_SHA"]}
			if tc.name == "wrong commit" {
				origin["commitId"] = strings.Repeat("b", 40)
			}
			status, final := "WaitingForApproval", false
			if tc.name == "retained completion" {
				env["SIGNPATH_COMPLETED_ARTIFACT_ID"] = "43"
				status, final = "Completed", true
			}
			expectedFiles := map[string]string{
				"Picocrypt-NG-cli.exe":      "signed CLI fixture",
				"Picocrypt-NG-portable.exe": "signed portable fixture",
			}
			if batch {
				expectedFiles["Uninstall.exe"] = "signed uninstaller fixture"
			}
			expectDownload := tc.name == "approved download" || tc.name == "approved while waiting" || tc.name == "batch approved"
			if batch || expectDownload || tc.name == "unexpected filename" || tc.name == "extra archive member" {
				status, final = "Completed", true
				files := maps.Clone(expectedFiles)
				if tc.name == "unexpected filename" || tc.name == "extra archive member" {
					files["unexpected.txt"] = "unexpected fixture member"
				}
				if tc.name == "batch missing uninstaller" {
					delete(files, "Uninstall.exe")
				}
				if tc.name == "unexpected filename" {
					delete(files, "Picocrypt-NG-cli.exe")
				}
				var data bytes.Buffer
				archive := zip.NewWriter(&data)
				for name, value := range files {
					entry, err := archive.Create(name)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := entry.Write([]byte(value)); err != nil {
						t.Fatal(err)
					}
				}
				if err := archive.Close(); err != nil {
					t.Fatal(err)
				}
				env["FIXTURE_SIGNED_ZIP"] = filepath.Join(dir, "signed-fixture.zip")
				writeWindowsMetadataFixture(t, env["FIXTURE_SIGNED_ZIP"], data.String(), 0o600)
				env["FIXTURE_SIGNED_URI"] = "https://app.signpath.io/Api/v1/d6e78672-6bae-47d3-b2b8-fa464705b34e/SigningRequests/" + requestID + "/SignedArtifact"
			}
			buildPath := "/actions/runs/123"
			switch tc.name {
			case "approved download":
				env["GITHUB_RUN_ATTEMPT"] = "5"
				buildPath += "/attempts/1"
			case "wrong attempt":
				env["GITHUB_RUN_ATTEMPT"] = "2"
				buildPath += "/attempts/2"
			case "wrong run":
				env["GITHUB_RUN_ATTEMPT"] = "2"
				buildPath = "/actions/runs/456/attempts/1"
			}
			detail := map[string]any{
				"projectSlug": "test-project", "signingPolicySlug": "release-signing", "artifactConfigurationSlug": phase,
				"status": status, "workflowStatus": status, "isFinalStatus": final,
				"origin": map[string]any{
					"repositoryData": origin,
					"buildData":      map[string]string{"url": "https://github.com/" + env["GITHUB_REPOSITORY"] + buildPath},
				},
			}
			if tc.name == "batch substituted artifact configuration" {
				detail["artifactConfigurationSlug"] = "windows-binaries"
			}
			statusID := requestID
			if tc.name == "wrong request" {
				statusID = "22222222-2222-4333-8444-555555555555"
			}
			env["FIXTURE_STATUS"] = signPathResumeFixtureJSON(t, map[string]any{"signingRequestId": statusID, "status": status, "workflowStatus": status, "isFinalStatus": final})
			env["FIXTURE_SIGNPATH_DETAIL"] = signPathResumeFixtureJSON(t, detail)
			const mock = "function gh { throw 'unexpected GitHub lookup' }\n" +
				"function Start-Sleep { param($Seconds); if (!$env:FIXTURE_WAIT_SCENARIO -or $global:polled) { throw 'unexpected extra wait' }; $global:polled = $true }\n" +
				"$global:polled = $false\nfunction Invoke-RestMethod {\n" +
				"    param($Uri, $Headers, $MaximumRedirection, $TimeoutSec)\n" +
				"    if ($Uri -ceq ($env:FIXTURE_REQUEST_URI + '/Status')) { return (ConvertFrom-Json $env:FIXTURE_STATUS) }\n" +
				"    if ($Uri -cne $env:FIXTURE_REQUEST_URI) { throw 'lookup of wrong request' }\n" +
				`    $detail = ConvertFrom-Json $env:FIXTURE_SIGNPATH_DETAIL
    if ($env:FIXTURE_WAIT_SCENARIO) {
        if (!$global:polled) {
            $detail.status = $detail.workflowStatus = 'WaitingForApproval'
            $detail.isFinalStatus = $false
        } elseif ($env:FIXTURE_WAIT_SCENARIO -eq 'denied while waiting') {
            $detail.status = $detail.workflowStatus = 'Denied'
            $detail.isFinalStatus = $true
        } elseif ($env:FIXTURE_WAIT_SCENARIO -eq 'wrong origin while waiting') {
            $detail.origin.repositoryData.commitId = 'changed'
        }
    }
    return $detail
` +
				"}\nfunction Invoke-WebRequest {\n" +
				"    param($Uri, $Headers, $OutFile, $MaximumRedirection, $TimeoutSec)\n" +
				"    if (!$env:FIXTURE_SIGNED_ZIP -or $Uri -cne $env:FIXTURE_SIGNED_URI) { throw 'unexpected download from fixture' }\n" +
				"    Copy-Item -LiteralPath $env:FIXTURE_SIGNED_ZIP -Destination $OutFile\n" +
				"}\n"
			writeWindowsMetadataFixture(t, filepath.Join(dir, "signpath.ps1"), mustReadRepoFile(t, ".github/actions/resumable-signpath/signpath.ps1"), 0o600)
			wrapper := filepath.Join(dir, "fixture.ps1")
			writeWindowsMetadataFixture(t, wrapper, mock+"& (Join-Path $PSScriptRoot 'signpath.ps1') -Operation "+operation+"\n", 0o600)
			cmd := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", wrapper)
			cmd.Dir = dir
			cmd.Env = os.Environ()
			for key, value := range env {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
			out, err := cmd.CombinedOutput()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("approved request refused: %v: %s", err, out)
				}
				if expectDownload {
					files, err := os.ReadDir(env["SIGNPATH_OUTPUT_PATH"])
					if err != nil || len(files) != len(expectedFiles) {
						t.Fatalf("unexpected extracted files: %v: %v", files, err)
					}
					for name, expected := range expectedFiles {
						data, err := os.ReadFile(filepath.Join(env["SIGNPATH_OUTPUT_PATH"], name))
						if err != nil || string(data) != expected {
							t.Fatalf("incorrect payload for %s: %q: %v", name, data, err)
						}
					}
					output, err := os.ReadFile(env["GITHUB_OUTPUT"])
					if err != nil || strings.TrimSpace(string(output)) != "downloaded=true" {
						t.Fatalf("downloaded payload did not reach the artifact upload step: %q: %v", output, err)
					}
				}
				return
			}
			if err == nil || !strings.Contains(string(out), tc.want) {
				t.Fatalf("continuation did not fail closed: %v: %s", err, out)
			}
			if _, err := os.Stat(env["SIGNPATH_OUTPUT_PATH"]); !os.IsNotExist(err) {
				t.Fatalf("rejected request left a signed output directory: %v", err)
			}
			if tc.name == "pending" {
				summary, readErr := os.ReadFile(env["GITHUB_STEP_SUMMARY"])
				if readErr != nil || !strings.Contains(string(summary), requestID) || !strings.Contains(string(summary), "Re-run failed jobs") {
					t.Fatalf("missing resumable signing instruction: %s: %v", summary, readErr)
				}
			}
		})
	}
}

func signPathResumeFixtureJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestWindowsSignPathRecordDoesNotWaitForGitHubReadback(t *testing.T) {
	dir, env := windowsReusableFixture(t, "build-windows")
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("PowerShell unavailable")
	}
	env["RUNNER_TEMP"] = dir
	env["SIGNPATH_PHASE"], env["SIGNPATH_PROJECT_SLUG"] = "windows-binaries", "test-project"
	env["SIGNPATH_INPUT_ID"], env["SIGNPATH_INPUT_DIGEST"] = "41", strings.Repeat("a", 64)
	env["SIGNPATH_REQUEST_ID"] = "11111111-2222-4333-8444-555555555555"
	env["SIGNPATH_APPROVAL_WINDOW_HOURS"] = ""
	writeWindowsMetadataFixture(t, filepath.Join(dir, "signpath.ps1"), mustReadRepoFile(t, ".github/actions/resumable-signpath/signpath.ps1"), 0o600)
	wrapper := filepath.Join(dir, "fixture.ps1")
	writeWindowsMetadataFixture(t, wrapper, "function gh { throw 'unexpected GitHub lookup after SignPath submission' }\n& (Join-Path $PSScriptRoot 'signpath.ps1') -Operation record\n", 0o600)
	cmd := exec.Command(pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", wrapper)
	cmd.Dir = dir
	cmd.Env = os.Environ()
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	earliest := time.Now().Add(12 * time.Hour).Unix()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fresh SignPath receipt could not be saved: %v: %s", err, out)
	}
	data, err := os.ReadFile(filepath.Join(dir, "signpath-windows-binaries-request", "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		SourceSHA   string `json:"source_sha"`
		RequestID   string `json:"request_id"`
		InputID     string `json:"input_id"`
		InputDigest string `json:"input_digest"`
		Expires     int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	latest := time.Now().Add(12 * time.Hour).Unix()
	if receipt.SourceSHA != env["GITHUB_SHA"] || receipt.RequestID != env["SIGNPATH_REQUEST_ID"] ||
		receipt.InputID != env["SIGNPATH_INPUT_ID"] || receipt.InputDigest != "sha256:"+env["SIGNPATH_INPUT_DIGEST"] ||
		receipt.Expires < earliest || receipt.Expires > latest {
		t.Fatalf("invalid default twelve-hour receipt: %+v", receipt)
	}
}

func TestWindowsSignPathRerunBudgetAppliesOnlyToNewRequests(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("PowerShell unavailable")
	}
	for _, tc := range []struct {
		name, attempt, state, wantOutput, wantError string
		warn                                        bool
	}{
		{"initial", "1", "empty", "submit=true", "", false},
		{"last documented rerun", "4", "empty", "submit=true", "", true},
		{"over budget", "5", "empty", "", "three reruns", false},
		{"receipt after cutoff", "5", "receipt", "submit=false", "", false},
		{"orphan after cutoff", "5", "orphan", "", "without its request receipt", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, env := windowsReusableFixture(t, "build-windows")
			const run = "repos/Picocrypt-NG/Picocrypt-NG/actions/runs/123"
			const phase = "windows-components"
			env["RUNNER_TEMP"] = dir
			env["SIGNPATH_PHASE"], env["SIGNPATH_PROJECT_SLUG"] = phase, "test-project"
			env["GITHUB_RUN_ATTEMPT"] = tc.attempt
			replies := map[string]any{
				run: map[string]any{"head_sha": env["GITHUB_SHA"], "head_branch": "main", "path": ".github/workflows/release.yml", "event": "workflow_dispatch", "created_at": time.Now().UTC()},
			}
			for i, suffix := range []string{"unsigned", "request", "completed"} {
				name := "signpath-" + phase + "-" + suffix
				path := run + "/artifacts?name=" + name
				if (suffix == "unsigned" && tc.state != "empty") || (suffix == "request" && tc.state == "receipt") {
					id := strconv.Itoa(41 + i)
					replies[path] = map[string]any{"total_count": 1, "artifacts": []any{map[string]string{"id": id}}}
					replies["repos/Picocrypt-NG/Picocrypt-NG/actions/artifacts/"+id] = map[string]any{
						"id": id, "name": name, "digest": "sha256:" + strings.Repeat("a", 64), "expired": false,
						"workflow_run": map[string]string{"id": "123", "head_sha": env["GITHUB_SHA"], "head_branch": "main"},
					}
				} else {
					replies[path] = map[string]any{"total_count": 0, "artifacts": []any{}}
				}
			}
			env["FIXTURE_GH_RESPONSES"] = signPathResumeFixtureJSON(t, replies)
			const wrapper = `function gh {
    $global:LASTEXITCODE = 0
    $path = $args[-1]
    $replies = ConvertFrom-Json $env:FIXTURE_GH_RESPONSES -AsHashtable
    if (!$replies.ContainsKey($path)) { throw "unexpected GitHub lookup: $path" }
    ConvertTo-Json $replies[$path] -Compress -Depth 8
}
& (Join-Path $PSScriptRoot 'signpath.ps1') -Operation inspect
`
			writeWindowsMetadataFixture(t, filepath.Join(dir, "signpath.ps1"), mustReadRepoFile(t, ".github/actions/resumable-signpath/signpath.ps1"), 0o600)
			path := filepath.Join(dir, "inspect.ps1")
			writeWindowsMetadataFixture(t, path, wrapper, 0o600)
			cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", path)
			cmd.Env = os.Environ()
			for k, v := range env {
				cmd.Env = append(cmd.Env, k+"="+v)
			}
			output, err := cmd.CombinedOutput()
			if (err != nil) != (tc.wantError != "") || !strings.Contains(string(output), tc.wantError) {
				t.Fatalf("inspect: %v: %s", err, output)
			}
			if got := strings.Contains(string(output), "::warning::"); got != tc.warn {
				t.Fatalf("boundary warning=%v, want %v: %s", got, tc.warn, output)
			}
			decision, readErr := os.ReadFile(env["GITHUB_OUTPUT"])
			if readErr != nil && !os.IsNotExist(readErr) {
				t.Fatal(readErr)
			}
			if tc.wantOutput == "" && len(decision) != 0 || !strings.Contains(string(decision), tc.wantOutput) {
				t.Fatalf("submission decision = %q; want %q", decision, tc.wantOutput)
			}
		})
	}
}
