//go:build linux

package workflowpolicy

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppImagePinnedToolchainPull(t *testing.T) {
	id := "sha256:" + strings.Repeat("a", 64)
	reference := "ghcr.io/picocrypt-ng/appimage-verifier@sha256:" + strings.Repeat("b", 64)
	script := mustReadRepoFile(t, ".github/scripts/pull-appimage-image.sh")
	reader := mustReadRepoFile(t, ".github/scripts/read-appimage-image-pins.sh")
	for _, tc := range []struct {
		name, role, pin, platform string
		pullFails, wantDocker     bool
	}{
		{"verified ref", "verifier", reference, "linux/amd64", false, true},
		{"mutable tag", "verifier", "ghcr.io/picocrypt-ng/appimage-verifier:latest", "linux/amd64", false, false},
		{"wrong role", "signer", reference, "linux/amd64", false, false},
		{"unknown role", "other", reference, "linux/amd64", false, false},
		{"missing source commit", "verifier", reference, "linux/amd64", false, false},
		{"wrong architecture", "verifier", reference, "linux/arm64", false, true},
		{"failed pull", "verifier", reference, "linux/amd64", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"scripts", "toolchains"} {
				if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			scriptPath := filepath.Join(dir, "scripts/pull-appimage-image.sh")
			readerPath := filepath.Join(dir, "scripts/read-appimage-image-pins.sh")
			pinPath := filepath.Join(dir, "toolchains/appimage-images.json")
			pins := make(map[string]map[string]string)
			for _, role := range []string{"builder", "verifier", "signer"} {
				record := map[string]string{
					"reference":  "ghcr.io/picocrypt-ng/appimage-" + role + "@sha256:" + strings.Repeat("b", 64),
					"source_sha": strings.Repeat("c", 40),
				}
				if tc.role == role {
					record["reference"] = tc.pin
					if tc.name == "missing source commit" {
						delete(record, "source_sha")
					}
				}
				pins[role] = record
			}
			lock, err := json.Marshal(pins)
			if err != nil {
				t.Fatal(err)
			}
			const docker = `#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' "$1" >> "$DOCKER_CALLS"
test "$DOCKER_CONFIG" != "$ORIGINAL_DOCKER_CONFIG"
jq -e '. == {"auths":{"ghcr.io":{}}}' "$DOCKER_CONFIG/config.json" >/dev/null

case "$1" in
    pull)
        test "$*" = "pull --platform linux/amd64 $REFERENCE"
        test "$PULL_FAILS" = false
        ;;
    image)
        test "$2" = inspect
        test "$3" = --format
        test "$4" = '{{.Id}} {{.Os}}/{{.Architecture}}'
        test "$5" = "$REFERENCE"
        printf '%s %s\n' "$IMAGE_ID" "$PLATFORM"
        ;;
    *) exit 99 ;;
esac
`
			for path, content := range map[string]string{
				scriptPath: script, readerPath: reader, pinPath: string(lock), filepath.Join(dir, "docker"): docker,
			} {
				if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			calls := filepath.Join(dir, "calls")
			originalConfig := filepath.Join(dir, "existing-docker-config")
			cmd := exec.Command("bash", scriptPath, tc.role)
			cmd.Env = append(os.Environ(),
				"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"REFERENCE="+reference, "IMAGE_ID="+id, "PLATFORM="+tc.platform,
				"DOCKER_CALLS="+calls, "DOCKER_CONFIG="+originalConfig,
				"ORIGINAL_DOCKER_CONFIG="+originalConfig, fmt.Sprintf("PULL_FAILS=%t", tc.pullFails),
			)
			out, err := cmd.Output()
			if tc.name == "verified ref" {
				if err != nil || string(out) != id+"\n" {
					t.Fatalf("pinned image = %q, error = %v", out, err)
				}
			} else if err == nil || len(out) != 0 {
				t.Fatalf("invalid input returned image %q, error = %v", out, err)
			}
			called, err := os.ReadFile(calls)
			switch {
			case !tc.wantDocker:
				if !os.IsNotExist(err) {
					t.Fatalf("invalid pin reached Docker: %q, %v", called, err)
				}
			case tc.pullFails:
				if err != nil || string(called) != "pull\n" {
					t.Fatalf("failed pull used stale local image: %q, %v", called, err)
				}
			default:
				if err != nil || string(called) != "pull\nimage\n" {
					t.Fatalf("pinned pull calls = %q, error = %v", called, err)
				}
			}
		})
	}
}
