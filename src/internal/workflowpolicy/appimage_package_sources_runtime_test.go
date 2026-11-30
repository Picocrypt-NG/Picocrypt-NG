//go:build linux

package workflowpolicy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppImagePackageSourcesKeepLockedBytes(t *testing.T) {
	const packagePath = "pool/main/f/fixture/fixture_1.0_amd64.deb"
	const mirror = "https://mirrors.edge.kernel.org/ubuntu/" + packagePath
	const archive = "https://archive.ubuntu.com/ubuntu/" + packagePath
	const alternate = "https://snapshot.ubuntu.com/ubuntu/20261120T000000Z/" + packagePath
	const original = "https://snapshot.ubuntu.com/ubuntu/20261126T170000Z/" + packagePath
	for _, tc := range []struct {
		name, fallback, download string
		sources                  []string
		reachesDocker            bool
	}{
		{"native", "", "valid", []string{original}, true},
		{"mirror", "20261120T000000Z", "valid", []string{mirror}, true},
		{"archive after mirror failure", "20261120T000000Z", "mirror-error", []string{mirror, archive}, true},
		{"alternate on HTTP error", "20261120T000000Z", "archive-error", []string{mirror, archive, alternate}, true},
		{"original after alternate error", "20261120T000000Z", "alternate-error", []string{mirror, archive, alternate, original}, true},
		{"all sources unavailable", "20261120T000000Z", "unavailable", []string{mirror, archive, alternate, original}, false},
		{"corrupt package", "20261120T000000Z", "corrupt", []string{mirror}, false},
		{"wrong package metadata", "20261120T000000Z", "wrong-metadata", []string{mirror}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			context := filepath.Join(dir, ".github", "toolchains", "linux-release")
			if err := os.MkdirAll(context, 0o700); err != nil {
				t.Fatal(err)
			}
			scripts := filepath.Join(dir, ".github", "scripts")
			if err := os.MkdirAll(scripts, 0o700); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			lock := filepath.Join(dir, "packages.lock")
			files := map[string]string{
				filepath.Join(context, "Dockerfile"):               "FROM scratch\n",
				filepath.Join(scripts, "download-appimage-deb.sh"): mustReadRepoFile(t, ".github/scripts/download-appimage-deb.sh"),
				lock:                       fmt.Sprintf("fixture\t1.0\tamd64\t%x\t%s\n", sha256.Sum256([]byte("locked fixture")), packagePath),
				filepath.Join(bin, "dpkg"): "#!/bin/sh\nprintf 'amd64\\n'\n",
				filepath.Join(bin, "dpkg-deb"): `#!/usr/bin/env bash
if [[ $1 == --show ]]; then
    version=1.0
    if [[ $FIXTURE_DOWNLOAD == wrong-metadata ]]; then version=2.0; fi
    printf 'fixture\t%s\tamd64' "$version"
else
    printf 'Package: fixture\nVersion: 1.0\nArchitecture: amd64\n'
fi
`,
				filepath.Join(bin, "curl"): `#!/usr/bin/env bash
set -euo pipefail
while [[ $1 != --output ]]; do shift; done
file=$2
url=$3
printf '%s\n' "$url" >> "$FIXTURE_CALLS"
if [[ $FIXTURE_DOWNLOAD == unavailable ]]; then exit 22; fi
if [[ $FIXTURE_DOWNLOAD == mirror-error || $FIXTURE_DOWNLOAD == archive-error || $FIXTURE_DOWNLOAD == alternate-error ]]; then
    [[ $url != https://mirrors.edge.kernel.org/* ]] || exit 22
fi
if [[ $FIXTURE_DOWNLOAD == archive-error || $FIXTURE_DOWNLOAD == alternate-error ]]; then
    [[ $url != https://archive.ubuntu.com/* ]] || exit 22
fi
if [[ $FIXTURE_DOWNLOAD == alternate-error && $url == *20261120T000000Z* ]]; then exit 22; fi
if [[ $FIXTURE_DOWNLOAD == corrupt ]]; then
    printf '%s' 'corrupt bytes' > "$file"
else
    printf '%s' 'locked fixture' > "$file"
fi
`,
				filepath.Join(bin, "docker"): "#!/bin/sh\ntest \"$1\" = pull && exit 71\nexit 72\n",
			}
			for path, data := range files {
				if err := os.WriteFile(path, []byte(data), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			calls := filepath.Join(dir, "calls")
			script := filepath.Join(repoRoot(t), ".github/scripts/prepare-debian-release-image.sh")
			args := []string{script, "amd64", dir, "ubuntu@sha256:" + strings.Repeat("a", 64), "20261126T170000Z", lock}
			if tc.fallback != "" {
				args = append(args, tc.fallback)
			}
			command := exec.Command("bash", args...)
			command.Dir = dir
			command.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"),
				"FIXTURE_CALLS="+calls, "FIXTURE_DOWNLOAD="+tc.download)
			output, runErr := command.CombinedOutput()
			var exitError *exec.ExitError
			if !errors.As(runErr, &exitError) || (exitError.ExitCode() == 71) != tc.reachesDocker {
				t.Fatalf("download result %v, expected image pull: %t\n%s", runErr, tc.reachesDocker, output)
			}
			if tc.download == "unavailable" {
				mustContain(t, string(output), "Failed to download locked package fixture 1.0 (amd64)")
			}
			actual, err := os.ReadFile(calls)
			if err != nil {
				t.Fatal(err)
			}
			if strings.TrimSpace(string(actual)) != strings.Join(tc.sources, "\n") {
				t.Fatalf("downloaded from %s, want %v", actual, tc.sources)
			}
		})
	}
}
