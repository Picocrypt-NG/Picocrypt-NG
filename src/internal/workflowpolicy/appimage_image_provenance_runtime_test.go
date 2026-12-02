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

func TestAppImageImageProvenanceChecksSelectedRoles(t *testing.T) {
	var pins map[string]struct {
		Reference string `json:"reference"`
		SourceSHA string `json:"source_sha"`
	}
	if err := json.Unmarshal([]byte(mustReadRepoFile(t, ".github/toolchains/appimage-images.json")), &pins); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(repoRoot(t), ".github/scripts/verify-appimage-image-provenance.sh")
	for _, tc := range []struct {
		name        string
		roles       []string
		verifyRoles []string
		failedRole  string
		wrongName   string
		wantError   bool
	}{
		{name: "all pins in PR", verifyRoles: []string{"builder", "verifier", "signer"}},
		{name: "builder pin in release", roles: []string{"builder"}, verifyRoles: []string{"builder"}},
		{name: "signing pins in release", roles: []string{"signer", "verifier"}, verifyRoles: []string{"signer", "verifier"}},
		{name: "unknown role", roles: []string{"other"}, wantError: true},
		{name: "builder verification fails", roles: []string{"builder"}, verifyRoles: []string{"builder"}, failedRole: "builder", wantError: true},
		{name: "signer verification fails", roles: []string{"signer", "verifier"}, verifyRoles: []string{"signer"}, failedRole: "signer", wantError: true},
		{name: "verifier attestation names another role", roles: []string{"signer", "verifier"}, verifyRoles: []string{"signer", "verifier"}, wrongName: "verifier", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			const fakeGH = `#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' "$*" >> "$CALLS"
reference=${3#oci://}
name=${reference%@*}
role=${name##*-}
test "$role" != "$FAILED_ROLE"
if [[ $role == "$WRONG_NAME" ]]; then name=ghcr.io/picocrypt-ng/appimage-builder; fi
jq -cn --arg name "$name" --arg digest "${reference##*@sha256:}" \
    '[{verificationResult:{statement:{subject:[{name:$name,digest:{sha256:$digest}}]}}}]'
`
			if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(fakeGH), 0o700); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("bash", append([]string{script}, tc.roles...)...)
			cmd.Env = append(os.Environ(),
				"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
				"CALLS="+calls, "FAILED_ROLE="+tc.failedRole, "WRONG_NAME="+tc.wrongName,
			)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.wantError {
				t.Fatalf("provenance = %v: %s", err, out)
			}
			var want strings.Builder
			for _, role := range tc.verifyRoles {
				pin := pins[role]
				fmt.Fprintf(&want, "attestation verify oci://%s --repo Picocrypt-NG/Picocrypt-NG --signer-workflow Picocrypt-NG/Picocrypt-NG/.github/workflows/publish-appimage-builder.yml --source-ref refs/heads/main --source-digest %s --deny-self-hosted-runners --format json\n",
					pin.Reference, pin.SourceSHA)
			}
			got, err := os.ReadFile(calls)
			if err != nil && (len(tc.verifyRoles) != 0 || !os.IsNotExist(err)) {
				t.Fatal(err)
			}
			if string(got) != want.String() {
				t.Fatalf("attestation calls = %q, want %q", got, want.String())
			}
		})
	}
}
