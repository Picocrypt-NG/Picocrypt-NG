//go:build linux

package workflowpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestAndroidReleaseMaterialsRejectsMissingGradleInput(t *testing.T) {
	const script = ".github/scripts/release-materials.sh"
	gradleFiles := []string{
		"android/gradle/verification-metadata.xml",
		"android/gradle/wrapper/gradle-wrapper.jar",
		"android/gradle/wrapper/gradle-wrapper.properties",
	}
	required := append([]string{
		script,
		".github/toolchains/android-release.json",
		".github/toolchains/android-signer/manifest.json",
		".github/toolchains/release-go.json",
		"src/go.mod",
		"src/go.sum",
	}, gradleFiles...)
	for _, missing := range gradleFiles {
		t.Run(filepath.Base(missing), func(t *testing.T) {
			dir := t.TempDir()
			for _, path := range required {
				if path == missing {
					continue
				}
				target := filepath.Join(dir, path)
				if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte(mustReadRepoFile(t, path)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", filepath.Join(dir, script), "build-android.yml", "all")
			output, err := cmd.Output()
			if err == nil || len(output) != 0 {
				t.Fatalf("missing %s should reject the release materials without producing JSON: %v, %s", missing, err, output)
			}
		})
	}
}

func TestLinuxReleaseMaterialsRejectsSymlinkedNativePackageLock(t *testing.T) {
	const script = ".github/scripts/release-materials.sh"
	const nativeLock = ".github/toolchains/linux-release/native-packages.json"
	dir := t.TempDir()
	for _, path := range []string{
		script,
		".github/toolchains/linux-release/manifest.json",
		".github/toolchains/linux-release/Dockerfile",
		".github/toolchains/linux-release/os-packages-amd64.lock",
		".github/toolchains/release-go.json",
		"src/go.mod",
		"src/go.sum",
		nativeLock,
	} {
		destination := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
			t.Fatal(err)
		}
		if path == nativeLock {
			if err := os.Symlink(filepath.Base(nativeLock)+".target", destination); err != nil {
				t.Fatal(err)
			}
			destination += ".target"
		}
		if err := os.WriteFile(destination, []byte(mustReadRepoFile(t, path)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output, err := exec.Command("bash", filepath.Join(dir, script), "build-linux.yml", "amd64").Output()
	if err == nil || len(output) != 0 {
		t.Fatalf("symlinked native lock must stop release material generation without JSON: %v, %s", err, output)
	}
}

func TestAppImageReleaseMaterialsRemainStableDuringRecipeRefresh(t *testing.T) {
	const script = ".github/scripts/release-materials.sh"
	const packageLock = ".github/toolchains/appimage-release/os-packages-amd64.lock"
	dir := t.TempDir()
	for _, path := range []string{
		script,
		".github/scripts/read-appimage-image-pins.sh",
		".github/toolchains/appimage-images.json",
		".github/toolchains/appimage-build.json",
		".github/toolchains/appimage-release/manifest.json",
		".github/toolchains/linux-release/Dockerfile",
		".github/toolchains/release-go.json",
		packageLock,
		"src/go.mod",
		"src/go.sum",
	} {
		target := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(mustReadRepoFile(t, path)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(mode string) []byte {
		t.Helper()
		out, err := exec.Command("bash", filepath.Join(dir, script), "build-appimage.yml", "amd64", mode).CombinedOutput()
		if err != nil {
			t.Fatalf("release materials (%s): %v: %s", mode, err, out)
		}
		return out
	}
	pinned := run("pinned")
	var actual map[string]any
	if err := json.Unmarshal(pinned, &actual); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(releaseMaterialsFixture(t, "build-appimage.yml", "amd64"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(actual)
	if err != nil || !bytes.Equal(want, got) {
		t.Fatalf("pinned release materials = %s, want %s: %v", got, want, err)
	}

	newRecipe := []byte("proposed Ubuntu package update\n")
	if err := os.WriteFile(filepath.Join(dir, packageLock), newRecipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if after := run("pinned"); !bytes.Equal(pinned, after) {
		t.Fatal("changing the candidate recipe altered the active image materials")
	}
	var candidate map[string]any
	if err := json.Unmarshal(run("bootstrap"), &candidate); err != nil {
		t.Fatal(err)
	}
	if _, exists := candidate["appimage_images"]; exists ||
		candidate["packages_sha256"] != fmt.Sprintf("%x", sha256.Sum256(newRecipe)) {
		t.Fatalf("source-built payload must record its own package lock, got %v", candidate)
	}
}

func releaseMaterialsFixture(t *testing.T, owner, arch string) map[string]any {
	t.Helper()
	hash := func(path string) string {
		return fmt.Sprintf("%x", sha256.Sum256([]byte(mustReadRepoFile(t, path))))
	}

	var goRelease struct {
		Archives map[string]string
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/release-go.json")), &goRelease); err != nil {
		t.Fatal(err)
	}
	result := map[string]any{
		"go_mod_sha256": hash("src/go.mod"),
		"go_sum_sha256": hash("src/go.sum"),
	}
	switch owner {
	case "build-appimage.yml":
		const lock = ".github/toolchains/appimage-images.json"
		var images map[string]any
		if err := json.Unmarshal([]byte(mustReadRepoFile(t, lock)), &images); err != nil {
			t.Fatal(err)
		}
		result["appimage_images"] = images
		result["go_sha256"] = goRelease.Archives["linux-amd64"]
		result["toolchain_lock_sha256"] = hash(lock)
		result["appimage_build_tools_sha256"] = hash(".github/toolchains/appimage-build.json")
	case "build-android.yml":
		const lock = ".github/toolchains/android-release.json"
		var android struct {
			Packages map[string]struct {
				SHA256 string
			}
		}
		if err := json.Unmarshal([]byte(mustReadRepoFile(t, lock)), &android); err != nil {
			t.Fatal(err)
		}
		var signer struct {
			JDK struct {
				SHA256 string
			}
		}
		if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/android-signer/manifest.json")), &signer); err != nil {
			t.Fatal(err)
		}
		for name, record := range android.Packages {
			result[name] = record.SHA256
		}
		result["toolchain_lock_sha256"] = hash(lock)
		result["go_sha256"] = goRelease.Archives["linux-amd64"]
		result["jdk_sha256"] = signer.JDK.SHA256
		result["gradle_verification_sha256"] = hash("android/gradle/verification-metadata.xml")
		result["gradle_wrapper_sha256"] = hash("android/gradle/wrapper/gradle-wrapper.jar")
		result["gradle_wrapper_properties_sha256"] = hash("android/gradle/wrapper/gradle-wrapper.properties")
	case "build-snapcraft.yml":
		result["go_sha256"] = goRelease.Archives["linux-amd64"]
		result["toolchain_lock_sha256"] = hash(".github/toolchains/snap-release/manifest.json")
		result["packages_sha256"] = hash(".github/toolchains/snap-release/os-packages-amd64.lock")
		result["host_lock_sha256"] = hash(".github/toolchains/snap-host/manifest.json")
		result["host_packages_sha256"] = hash(".github/toolchains/snap-host/os-packages-amd64.lock")
		result["host_dockerfile_sha256"] = hash(".github/toolchains/snap-host/Dockerfile")
	case "build-macos.yml":
		const lock = ".github/toolchains/macos-release.json"
		var xcode map[string]string
		if err := json.Unmarshal([]byte(mustReadRepoFile(t, lock)), &xcode); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"xcode_version", "xcode_build", "sdk_version"} {
			result[key] = xcode[key]
		}
		result["os_build"], result["image_version"] = "25E113", "20261102.0473.1"
		result["go_sha256"] = goRelease.Archives["darwin-"+arch]
		result["toolchain_lock_sha256"] = hash(lock)
	case "build-linux.yml":
		const lock = ".github/toolchains/linux-release/manifest.json"
		var linux struct {
			Snapshot      string
			Architectures map[string]map[string]string
		}
		if err := json.Unmarshal([]byte(mustReadRepoFile(t, lock)), &linux); err != nil {
			t.Fatal(err)
		}
		for key, value := range linux.Architectures[arch] {
			result[key] = value
		}
		result["snapshot"] = linux.Snapshot
		result["go_sha256"] = goRelease.Archives["linux-"+arch]
		result["toolchain_lock_sha256"] = hash(lock)
		result["packages_sha256"] = hash(".github/toolchains/linux-release/os-packages-" + arch + ".lock")
		result["dockerfile_sha256"] = hash(".github/toolchains/linux-release/Dockerfile")
		if arch == "amd64" {
			const nativeLock = ".github/toolchains/linux-release/native-packages.json"
			var native struct {
				NFPM struct {
					SHA256 string
				}
			}
			if err := json.Unmarshal([]byte(mustReadRepoFile(t, nativeLock)), &native); err != nil {
				t.Fatal(err)
			}
			result["native_packages_lock_sha256"] = hash(nativeLock)
			result["nfpm_sha256"] = native.NFPM.SHA256
		}
	default:
		t.Fatalf("no fixture for %s", owner)
	}
	return result
}
