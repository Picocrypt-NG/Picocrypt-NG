//go:build linux

package workflowpolicy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestLinuxPackagingRequiresSuccessfulNativeAndBrowserJobs(t *testing.T) {
	workflow := mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml")
	step := mustStepNamed(t, mustJob(t, workflow, "build"), "Require Linux native and browser tests to pass")
	check := func(native, browser string, wantSuccess bool) {
		t.Helper()
		cmd := exec.Command("bash", "-eu", "-c", step.Run)
		cmd.Env = []string{"NATIVE_RESULT=" + native, "BROWSER_RESULT=" + browser}
		if err := cmd.Run(); (err == nil) != wantSuccess {
			t.Fatalf("packaging gate with native=%q browser=%q: %v", native, browser, err)
		}
	}
	check("success", "success", true)
	for _, status := range []string{"failure", "cancelled", "skipped", ""} {
		check(status, "success", false)
		check("success", status, false)
	}
}

// Representative package discovery from the Linux AMD64 race suite.
func linuxShardObservedPackages() []string {
	return strings.Fields(`
Picocrypt-NG/cmd/picocrypt
Picocrypt-NG/internal/app
Picocrypt-NG/internal/argon2
Picocrypt-NG/internal/cli
Picocrypt-NG/internal/crypto
Picocrypt-NG/internal/diskspace
Picocrypt-NG/internal/distmeta
Picocrypt-NG/internal/encoding
Picocrypt-NG/internal/errors
Picocrypt-NG/internal/fileops
Picocrypt-NG/internal/header
Picocrypt-NG/internal/kdfgate
Picocrypt-NG/internal/keyfile
Picocrypt-NG/internal/log
Picocrypt-NG/internal/password
Picocrypt-NG/internal/password/legacyunicode15
Picocrypt-NG/internal/pcv3operation
Picocrypt-NG/internal/pcv3operation/internal/pcv3
Picocrypt-NG/internal/pcv3operation/internal/pcv3artifact
Picocrypt-NG/internal/pcv3operation/internal/pcv3credential
Picocrypt-NG/internal/pcv3operation/internal/pcv3crypto
Picocrypt-NG/internal/pcv3operation/internal/pcv3ranges
Picocrypt-NG/internal/pcv3operation/internal/pcv3recovery
Picocrypt-NG/internal/pcv3operation/internal/pcv3resource
Picocrypt-NG/internal/pcv3operation/internal/pcv3unicode
Picocrypt-NG/internal/pcv3operation/internal/pcv3unicode/norm18
Picocrypt-NG/internal/pcv3publication
Picocrypt-NG/internal/pcv3result
Picocrypt-NG/internal/processsecurity
Picocrypt-NG/internal/secret
Picocrypt-NG/internal/ui
Picocrypt-NG/internal/util
Picocrypt-NG/internal/volume
Picocrypt-NG/internal/wasm
Picocrypt-NG/internal/workflowpolicy
Picocrypt-NG/mobile`)
}

type linuxShardSelection struct {
	packages, commands []string
	output             string
	err                error
}

// Execute the production Bash selector. Stubs record execution dispatch without
// starting native tests, UI processes, KDFs, or additional runners.
func runLinuxShardSelection(t *testing.T, packages []string, shard, arch string) linuxShardSelection {
	t.Helper()
	step := mustStepNamed(t, mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml"), "tests"), "Run native tests")
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	write("packages", strings.Join(packages, "\n"), 0o600)
	write("bin/go", `#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == list ]]; then
  [[ $* == 'list -race -tags migrated_fynedo ./...' && $CGO_ENABLED == 1 ]]
  cat "$SHARD_FIXTURE_PACKAGES"
elif [[ $1 == test ]]; then
  printf 'CGO=%s ISOLATE=%s INTEGRATION=%s %s\n' "$CGO_ENABLED" "${PICOCRYPT_TEST_CLI_ROUNDTRIP_ISOLATE:-}" "${PICOCRYPT_RUN_CLI_INTEGRATION:-}" "$*" >> "$SHARD_FIXTURE_CALLS"
else
  exit 97
fi
`, 0o700)
	write(".github/scripts/test-linux-ui-race.sh", "#!/bin/sh\nprintf 'UI\\n' >> \"$SHARD_FIXTURE_CALLS\"\n", 0o700)
	body := strings.ReplaceAll(step.Run, "${{ matrix.arch }}", arch)
	command := exec.Command("bash", "-euo", "pipefail", "-c", body)
	command.Dir = dir
	command.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"), "SHARD_INDEX="+shard,
		"SHARD_FIXTURE_PACKAGES="+filepath.Join(dir, "packages"), "SHARD_FIXTURE_CALLS="+filepath.Join(dir, "calls"),
		"PICOCRYPT_TEST_CLI_ROUNDTRIP_ISOLATE=", "PICOCRYPT_RUN_CLI_INTEGRATION=")
	output, err := command.CombinedOutput()
	result := linuxShardSelection{output: string(output), err: err}
	for _, line := range strings.Split(result.output, "\n") {
		if strings.HasPrefix(line, "Picocrypt-NG/") && !strings.ContainsAny(line, " \t") {
			result.packages = append(result.packages, line)
		}
	}
	if calls, readErr := os.ReadFile(filepath.Join(dir, "calls")); readErr == nil {
		result.commands = strings.Split(strings.TrimSpace(string(calls)), "\n")
	} else if !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	return result
}

func TestLinuxRaceShardKeepsCostlyPackagesStableAndRunsAllDiscoveredPackages(t *testing.T) {
	const cliPackage = "Picocrypt-NG/internal/cli"
	const uiPackage = "Picocrypt-NG/internal/ui"
	const ordinaryRace = "CGO=1 ISOLATE= INTEGRATION= test -v -count=1 -tags migrated_fynedo -race -p 1 -timeout 15m "
	lanes := []struct {
		shard string
		heavy []string
		after []string
	}{
		{
			shard: "0",
			heavy: []string{
				cliPackage,
				"Picocrypt-NG/internal/pcv3operation",
				"Picocrypt-NG/internal/volume",
				"Picocrypt-NG/internal/wasm",
				"Picocrypt-NG/internal/workflowpolicy",
				"Picocrypt-NG/mobile",
			},
			after: []string{
				ordinaryRace + "-skip ^TestCLIRoundTrip$ ./internal/cli",
				"CGO=1 ISOLATE=1 INTEGRATION= test -v -count=1 -tags migrated_fynedo -race -p 1 -timeout 15m -run ^TestCLIRoundTrip$ ./internal/cli",
			},
		},
		{
			shard: "1",
			heavy: []string{
				"Picocrypt-NG/internal/pcv3operation/internal/pcv3",
				"Picocrypt-NG/internal/pcv3operation/internal/pcv3recovery",
				uiPackage,
			},
			after: []string{"UI"},
		},
	}
	for _, added := range []string{"", "Picocrypt-NG/internal/dircustody"} {
		t.Run("added="+added, func(t *testing.T) {
			packages := linuxShardObservedPackages()
			if added != "" {
				packages = append(packages, added)
			}
			slices.Sort(packages)
			discovery := slices.Clone(packages)
			slices.Reverse(discovery)
			var union []string
			for _, lane := range lanes {
				result := runLinuxShardSelection(t, discovery, lane.shard, "amd64")
				if result.err != nil {
					t.Fatalf("shard %s failed: %v\n%s", lane.shard, result.err, result.output)
				}
				union = append(union, result.packages...)
				for _, heavy := range lane.heavy {
					if !slices.Contains(result.packages, heavy) {
						t.Errorf("costly package %s moved off shard %s", heavy, lane.shard)
					}
				}
				ordinary := slices.DeleteFunc(slices.Clone(result.packages), func(path string) bool {
					return path == cliPackage || path == uiPackage
				})
				wantCommands := append([]string{ordinaryRace + strings.Join(ordinary, " ")}, lane.after...)
				if !slices.Equal(result.commands, wantCommands) {
					t.Errorf("shard %s changed native test dispatch: got %q, want %q", lane.shard, result.commands, wantCommands)
				}
			}
			slices.Sort(union)
			if !slices.Equal(union, packages) {
				t.Fatalf("the shards must execute every discovered package exactly once: got %v, want %v", union, packages)
			}
		})
	}
}

func TestLinuxRaceShardRejectsInvalidOrEmptySelection(t *testing.T) {
	for _, shard := range []string{"2", "-1", "invalid", ""} {
		t.Run("invalid-index/"+shard, func(t *testing.T) {
			result := runLinuxShardSelection(t, linuxShardObservedPackages(), shard, "amd64")
			if result.err == nil || len(result.commands) != 0 {
				t.Fatalf("invalid shard started execution: err=%v commands=%v", result.err, result.commands)
			}
		})
	}
	for _, tc := range []struct {
		name, shard string
		packages    []string
	}{
		{"empty-discovery", "0", nil},
		{"empty-shard", "1", []string{"Picocrypt-NG/internal/cli"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := runLinuxShardSelection(t, tc.packages, tc.shard, "amd64")
			if result.err == nil || len(result.commands) != 0 {
				t.Fatalf("empty selection started execution: err=%v commands=%v", result.err, result.commands)
			}
		})
	}
}

func TestLinuxNativeTestsPreserveRunnerMatrixAndARMExecution(t *testing.T) {
	job := mustJob(t, mustReadWorkflowDoc(t, ".github/workflows/pr-test-build-linux.yml"), "tests")
	var lanes []string
	for _, lane := range job.Strategy.Matrix.Include {
		lanes = append(lanes, fmt.Sprintf("%s/%s/%d", lane.Arch, lane.Runner, lane.Shard))
	}
	want := []string{"amd64/ubuntu-24.04/0", "amd64/ubuntu-24.04/1", "arm64/ubuntu-24.04-arm/0"}
	if !reflect.DeepEqual(lanes, want) {
		t.Fatalf("runner count or architecture coverage changed: %v", lanes)
	}
	arm := runLinuxShardSelection(t, nil, "0", "arm64")
	if arm.err != nil || !reflect.DeepEqual(arm.commands, []string{"CGO=1 ISOLATE= INTEGRATION=1 test -v -count=1 -tags migrated_fynedo -p 1 -timeout 15m ./..."}) {
		t.Fatalf("ARM lane must keep its full native integration command: err=%v commands=%v", arm.err, arm.commands)
	}
}
