//go:build linux

package workflowpolicy

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the operator's read-only checker against the receipt digest and
// public notes produced by the real ready gate, without access to Actions.
func checkSavedAppend(t *testing.T, release releaseGateFixture, base []releaseAssetFixture, files []releaseLocalFixture, digest string) {
	t.Helper()
	root := repoRoot(t)
	canonical, err := exec.Command("bash", filepath.Join(root, releaseManifestScriptPath), "2.19").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, defect := range []string{
		"none", "pending bundle", "archive digest", "missing archive", "missing file", "archive traversal",
		"wrong generation", "failed verification", "wrong tag", "changed base", "wrong notes",
		"nested tags", "tag cycle", "invalid tag SHA", "no attachment started",
		"different retained binary", "different retained bundle", "orphan binary", "changed on readback",
	} {
		t.Run(defect, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("2.19\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			current := release
			current.Assets = append([]releaseAssetFixture(nil), base...)
			var records []map[string]string
			var data bytes.Buffer
			archive := zip.NewWriter(&data)
			add := func(name string, content []byte) {
				t.Helper()
				member, err := archive.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := member.Write(content); err != nil {
					t.Fatal(err)
				}
			}
			for i, file := range files {
				records = append(records, map[string]string{
					"name": file.Name, "path": file.Path, "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(file.Content))),
				})
				if defect != "missing file" || i != 3 {
					add(file.Name, []byte(file.Content))
				}
				if i < 2 || (i == 3 && defect == "pending bundle") {
					if i == 1 && defect == "orphan binary" {
						continue
					}
					if (i == 0 && defect == "different retained binary") || (i == 1 && defect == "different retained bundle") {
						file.Content = "changed bytes"
					}
					current.Assets = append(current.Assets, newReleaseAsset(int64(300+i), file.Name, file.Content))
				}
			}
			manifest := map[string]any{
				"schema_version": 1, "source_sha": releaseTestSHA, "version": release.TagName, "files": records,
				"repository": "Picocrypt-NG/Picocrypt-NG", "owner_workflow": "build-macos.yml",
				"run_id": "700", "run_attempt": "1", "canonical_manifest_sha256": fmt.Sprintf("%x", sha256.Sum256(canonical)),
			}
			switch defect {
			case "no attachment started":
				current.Assets = current.Assets[:len(base)]
			case "archive traversal":
				add("../escape", []byte("untrusted"))
			case "wrong generation":
				manifest["run_id"] = "701"
			case "changed base":
				current.Assets[0].ID++
			case "wrong notes":
				current.Body = "replaced"
			}
			encoded, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			add("generation-manifest.json", encoded)
			if err := archive.Close(); err != nil {
				t.Fatal(err)
			}
			hash := fmt.Sprintf("%x", sha256.Sum256(data.Bytes()))
			if defect == "archive digest" {
				hash = strings.Repeat("0", 64)
			}
			if defect != "missing archive" {
				if err := os.WriteFile(filepath.Join(dir, "saved.zip"), data.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			writeJSONFixture(t, filepath.Join(dir, "public.json"), current)
			writeJSONFixture(t, filepath.Join(dir, "proof.json"), []any{releaseIdentityRow(releaseIdentityCertificate("build-macos.yml", "release.yml"))})
			const fakeGH = `#!/bin/sh
set -eu
printf '%s\n' "$*" >> calls
case "$*" in
  "api repos/Picocrypt-NG/Picocrypt-NG/releases/42")
    if [ "$DEFECT" = "changed on readback" ] && [ -f seen ]; then exit 23; fi
    touch seen
    cat public.json ;;
  "api repos/Picocrypt-NG/Picocrypt-NG/git/ref/tags/2.19")
    [ "$DEFECT" != "wrong tag" ] || exit 24
    case "$DEFECT" in
      "nested tags"|"tag cycle") printf '{"object":{"type":"tag","sha":"%040d"}}\n' 1; exit ;;
      "invalid tag SHA") echo '{"object":{"type":"tag","sha":"not-a-sha"}}'; exit ;;
    esac
    printf '{"object":{"type":"commit","sha":"%s"}}\n' "$SOURCE" ;;
  "api repos/Picocrypt-NG/Picocrypt-NG/git/tags/"*)
    [ "$DEFECT" != "tag cycle" ] || { printf '{"object":{"type":"tag","sha":"%040d"}}\n' 1; exit; }
    if [ "$DEFECT" = "nested tags" ] && [ "${2##*/}" = "$(printf '%040d' 1)" ]; then
      printf '{"object":{"type":"tag","sha":"%040d"}}\n' 2
      exit
    fi
    printf '{"object":{"type":"commit","sha":"%s"}}\n' "$SOURCE" ;;
  "attestation verify "*) cat proof.json ;;
  *) exit 88 ;;
esac
`
			for name, script := range map[string]string{
				"git":    "#!/bin/sh\n[ \"$*\" = 'rev-parse HEAD' ] && echo \"$SOURCE\"\n",
				"cosign": "#!/bin/sh\n[ \"$1\" = verify-blob ] && [ \"$DEFECT\" != 'failed verification' ]\n",
				"gh":     fakeGH,
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("python3", "-I", filepath.Join(root, ".github/actions/signed-generation/check-saved-append.py"),
				"--platform", "macos", "--release-id", "42", "--ready-digest", digest,
				"--run-id", "700", "--attempt", "1", "--archive-sha256", hash, "saved.zip")
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "DEFECT=" + defect, "SOURCE=" + releaseTestSHA}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			valid := defect == "none" || defect == "pending bundle" || defect == "nested tags"
			if (err == nil) != valid || (!valid && len(out) > 0) {
				t.Fatalf("recovery plan: %v %s %s", err, out, stderr.String())
			}
			if valid {
				// Bind the operator's next upload to bytes checked against the archive.
				line := func(file releaseLocalFixture) string {
					return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(file.Content)), file.Name)
				}
				want := line(files[2])
				if defect != "pending bundle" {
					want = line(files[3]) + want
				}
				if string(out) != want {
					t.Fatal("only verified missing files and hashes, bundle before binary, may be listed")
				}
			}
			calls := readOptionalFile(t, filepath.Join(dir, "calls"))
			if defect == "invalid tag SHA" {
				mustNotContain(t, calls, "/git/tags/")
			}
			mustNotContain(t, calls, "--method")
			if valid && strings.Count(calls, "attestation verify ") != 2 {
				t.Fatal("both saved pairs must be verified")
			}
		})
	}
}
