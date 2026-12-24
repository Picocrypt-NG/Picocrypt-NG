//go:build linux && amd64

package workflowpolicy

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestAndroidJDKVerifiesDownloadBeforeExtraction(t *testing.T) {
	const lock = ".github/toolchains/android-signer/manifest.json"
	const script = ".github/scripts/prepare-android-jdk.sh"
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write("jdk/bin/java", "fixture")
	write("jdk/bin/javac", "fixture")
	pack := exec.Command("tar", "-czf", "jdk.tar.gz", "jdk")
	pack.Dir = dir
	if err := pack.Run(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "jdk.tar.gz"))
	if err != nil {
		t.Fatal(err)
	}
	write("curl", `#!/bin/bash
set -eu
while [[ $1 != --output ]]; do shift; done
test "$3" = "$EXPECTED_URL"
cp jdk.tar.gz "$2"
`)
	const url = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.1_2.tar.gz"
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	for _, tc := range []struct {
		name, source, hash string
		accept             bool
	}{
		{"verified", url, digest, true},
		{"wrong digest", url, fmt.Sprintf("%x", sha256.Sum256(nil)), false},
		{"foreign source", "https://example.org/jdk.tar.gz", digest, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			write(lock, fmt.Sprintf(`{"jdk":{"url":%q,"sha256":%q}}`, tc.source, tc.hash))
			cmd := exec.Command("bash", filepath.Join(repoRoot(t), script))
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "EXPECTED_URL="+tc.source,
				"RUNNER_TEMP="+work, "GITHUB_ENV="+work+"/env", "GITHUB_PATH="+work+"/path")
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.accept {
				t.Fatalf("JDK installation: %v: %s", err, output)
			}
			home := work + "/picocrypt-android-jdk/java"
			for path, want := range map[string]string{
				work + "/env": "JAVA_HOME=" + home + "\n", work + "/path": home + "/bin\n",
				home + "/bin/java": "fixture", work + "/picocrypt-android-jdk/archive.sha256": digest + "\n",
			} {
				got, err := os.ReadFile(path)
				if tc.accept && (err != nil || string(got) != want) || !tc.accept && !os.IsNotExist(err) {
					t.Fatalf("unexpected installation state at %s: %v", path, err)
				}
			}
		})
	}
}
