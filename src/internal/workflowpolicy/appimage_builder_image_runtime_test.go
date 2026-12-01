//go:build linux

package workflowpolicy

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppImageBuilderImagePublishesOnlyVerifiedConfiguration(t *testing.T) {
	testAppImageImagePublication(t, "builder", []string{
		".github/toolchains/appimage-release/manifest.json",
		".github/toolchains/appimage-release/os-packages-amd64.lock",
		".github/toolchains/linux-release/Dockerfile",
		".github/scripts/prepare-debian-release-image.sh",
		".github/scripts/download-appimage-deb.sh",
	})
}

func TestAppImageVerifierImagePublishesOnlyVerifiedConfiguration(t *testing.T) {
	testAppImageImagePublication(t, "verifier", []string{
		".github/toolchains/appimage-verifier/Dockerfile",
		".github/toolchains/appimage-verifier/build.sh",
		".github/toolchains/appimage-verifier/manifest.json",
		".github/toolchains/appimage-verifier/sources.lock.json",
		".github/toolchains/appimage-verifier/os-packages.lock.json",
		".github/toolchains/appimage-verifier/nul-terminate-mkdtemp-template.patch",
		".github/scripts/install-appimage-verifier.sh",
		".github/scripts/download-appimage-deb.sh",
	})
}

func TestAppImageSignerImagePublishesOnlyVerifiedConfiguration(t *testing.T) {
	testAppImageImagePublication(t, "signer", []string{
		".github/toolchains/appimage-signer/Dockerfile",
		".github/toolchains/appimage-signer/sign.sh",
		".github/toolchains/appimage-signer/os-packages.lock.json",
		".github/toolchains/appimage-build.json",
		".github/toolchains/appimage-verifier/manifest.json",
		".github/toolchains/appimage-verifier/os-packages.lock.json",
		".github/scripts/prepare-appimage-signer.sh",
		".github/scripts/download-appimage-deb.sh",
	})
}

func TestAppImageImagePublicationRejectsUnknownKind(t *testing.T) {
	script := filepath.Join(repoRoot(t), ".github/scripts/appimage-builder-image.sh")
	result, err := exec.Command("bash", script, "publish", "image.tar.gz", "other/repository").CombinedOutput()
	if err == nil || !strings.Contains(string(result), "Unknown AppImage image kind") {
		t.Fatalf("unknown image kind: %v\n%s", err, result)
	}
}

func testAppImageImagePublication(t *testing.T, kind string, recipeFiles []string) {
	t.Helper()
	repository := "ghcr.io/picocrypt-ng/appimage-" + kind
	for _, defect := range []string{"none", "workflow ref", "workflow SHA", "checkout", "recipe", "archive", "symlink", "platform", "registry config"} {
		t.Run(defect, func(t *testing.T) {
			dir := t.TempDir()
			archive := filepath.Join(dir, "image.tar.gz")
			calls := filepath.Join(dir, "docker-calls")
			outputs := filepath.Join(dir, "outputs")
			payload := []byte("test image archive")
			source := strings.Repeat("a", 40)
			config := "sha256:" + strings.Repeat("b", 64)
			digest := "sha256:" + strings.Repeat("c", 64)
			var recipe strings.Builder
			for _, name := range recipeFiles {
				path := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				content := []byte(name + "\n")
				if err := os.WriteFile(path, content, 0o600); err != nil {
					t.Fatal(err)
				}
				fmt.Fprintf(&recipe, "%x  %s\n", sha256.Sum256(content), name)
			}
			imageFile := archive
			if defect == "symlink" {
				imageFile = filepath.Join(dir, "other")
				if err := os.Symlink(imageFile, archive); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(imageFile, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "git"), []byte("#!/bin/sh\nprintf '%s\\n' \"$FIXTURE_CHECKOUT\"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			docker := `#!/usr/bin/env bash
set -euo pipefail
test -z "${APPIMAGE_REGISTRY_TOKEN+x}"
printf '%s\n' "$*" >> "$DOCKER_CALLS"
case "$1 $2" in
  "image load") ;;
  "image inspect") printf '%s %s\n' "$APPIMAGE_BUILDER_IMAGE_ID" "$FIXTURE_PLATFORM" ;;
  "login ghcr.io") read -r token; test "$token" = fixture ;;
  "image tag") test "$3" = "$APPIMAGE_BUILDER_IMAGE_ID" ;;
  "image push") test "$3/$4" = '--platform/linux/amd64' ;;
  "buildx imagetools")
    if [[ $5 == --format ]]; then
      printf '%s\n' "$FIXTURE_DIGEST"
    else
      test "$4" = "$FIXTURE_REPOSITORY@$FIXTURE_DIGEST"
      printf '{"schemaVersion":2,"config":{"digest":"%s"},"mediaType":"application/vnd.oci.image.manifest.v1+json"}\n' "$FIXTURE_REGISTRY_CONFIG"
    fi ;;
  *) exit 90 ;;
esac
`
			if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(docker), 0o700); err != nil {
				t.Fatal(err)
			}
			values := map[string]string{
				"GITHUB_REPOSITORY": "Picocrypt-NG/Picocrypt-NG", "GITHUB_REF": "refs/heads/main",
				"GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": source, "APPIMAGE_SOURCE_SHA": source,
				"GITHUB_WORKFLOW_REF": "Picocrypt-NG/Picocrypt-NG/.github/workflows/publish-appimage-builder.yml@refs/heads/main",
				"GITHUB_WORKFLOW_SHA": source,
				"GITHUB_RUN_ID":       "12", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_ACTOR": "maintainer",
				"GITHUB_OUTPUT": outputs, "GITHUB_STEP_SUMMARY": filepath.Join(dir, "summary"), "RUNNER_TEMP": dir,
				"APPIMAGE_REGISTRY_TOKEN":   "fixture",
				"APPIMAGE_BUILDER_IMAGE_ID": config, "APPIMAGE_BUILDER_ARCHIVE_SHA256": fmt.Sprintf("%x", sha256.Sum256(payload)),
				"APPIMAGE_BUILDER_RECIPE_SHA256": fmt.Sprintf("%x", sha256.Sum256([]byte(recipe.String()))),
				"FIXTURE_CHECKOUT":               source, "FIXTURE_PLATFORM": "linux/amd64", "FIXTURE_DIGEST": digest,
				"FIXTURE_REGISTRY_CONFIG": config, "FIXTURE_REPOSITORY": repository, "DOCKER_CALLS": calls,
			}
			switch defect {
			case "workflow ref":
				values["GITHUB_WORKFLOW_REF"] = "Picocrypt-NG/Picocrypt-NG/.github/workflows/publish-appimage-verifier.yml@refs/heads/main"
			case "workflow SHA":
				values["GITHUB_WORKFLOW_SHA"] = strings.Repeat("d", 40)
			case "checkout":
				values["FIXTURE_CHECKOUT"] = strings.Repeat("d", 40)
			case "recipe":
				values["APPIMAGE_BUILDER_RECIPE_SHA256"] = strings.Repeat("d", 64)
			case "archive":
				values["APPIMAGE_BUILDER_ARCHIVE_SHA256"] = strings.Repeat("d", 64)
			case "platform":
				values["FIXTURE_PLATFORM"] = "linux/arm64"
			case "registry config":
				values["FIXTURE_REGISTRY_CONFIG"] = "sha256:" + strings.Repeat("d", 64)
			}
			script := filepath.Join(repoRoot(t), ".github/scripts/appimage-builder-image.sh")
			cmd := exec.Command("bash", script, "publish", archive)
			if kind != "builder" {
				cmd.Args = append(cmd.Args, kind)
			}
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			for key, value := range values {
				cmd.Env = append(cmd.Env, key+"="+value)
			}
			output, err := cmd.CombinedOutput()
			if (err == nil) != (defect == "none") {
				t.Fatalf("publish with %s: %v\n%s", defect, err, output)
			}
			args, _ := os.ReadFile(calls)
			results, _ := os.ReadFile(outputs)
			switch defect {
			case "none":
				mustContain(t, string(args), "image tag "+config+" "+repository+":")
				mustContain(t, string(results), "digest="+digest)
				mustContain(t, string(results), "image="+repository+"@"+digest)
			case "registry config":
				if len(results) != 0 || !strings.Contains(string(args), "image push") {
					t.Fatal("a manifest pointing to a different configuration must not yield attestation inputs")
				}
			case "platform":
				if strings.Contains(string(args), "login") || len(results) != 0 {
					t.Fatal("an image for a different platform must be refused before registry authentication")
				}
			default:
				if len(args) != 0 || len(results) != 0 {
					t.Fatal("an unverified checkout or archive must be refused before invoking Docker")
				}
			}
		})
	}
}
