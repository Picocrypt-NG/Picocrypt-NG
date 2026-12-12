package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Compare the entire object so adding raw diagnostics, paths or comments would
// fail even if the script-facing fields still looked right.
func requireCLIJSON(t *testing.T, got cliTestResult, exit int, want string) {
	t.Helper()
	if got.exitCode != exit || got.stderr != "" || bytes.Count(got.stdout, []byte("\n")) != 1 || !bytes.HasSuffix(got.stdout, []byte("\n")) {
		t.Fatalf("exit=%d (want %d), stdout=%d bytes, stderr=%d bytes, want one JSON line only", got.exitCode, exit, len(got.stdout), len(got.stderr))
	}
	var actual, expected map[string]any
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(got.stdout, &actual) != nil || !reflect.DeepEqual(actual, expected) {
		t.Fatalf("unexpected JSON result (redacted), want %s", want)
	}
}

func TestCLIJSONRejectsRequestsBeforePromptOrOutput(t *testing.T) {
	binary := buildCLITestBinary(t)
	dir := t.TempDir()
	mustWriteCLIContractFile(t, filepath.Join(dir, "private"), []byte("private text"))
	copyCLITestFile(t, filepath.Join("..", "..", "testdata", "golden", "pico_test_v2.txt.pcv"), filepath.Join(dir, "legacy.pcv"))
	for _, tc := range []struct {
		name, command, category string
		args                    []string
	}{
		{"unknown command", "unknown", "invalid-arguments", []string{"--json", "private-unknown"}},
		{"missing command", "unknown", "invalid-arguments", []string{"--json"}},
		{"missing command after flags", "unknown", "invalid-arguments", []string{"--json", "--temp-dir", dir}},
		{"unknown command after flags", "unknown", "invalid-arguments", []string{"--temp-dir", dir, "--json", "private-unknown"}},
		{"missing operand", "decrypt", "invalid-arguments", []string{"decrypt", "--json"}},
		{"malformed option", "encrypt", "invalid-arguments", []string{"--json", "encrypt", "private", "--split-size=private"}},
		{"missing file", "encrypt", "io", []string{"--json", "encrypt", "private-missing", "-P"}},
		{"missing keyfile", "encrypt", "io", []string{"--json", "encrypt", "private", "-k", "private-missing", "-P"}},
		{"missing comment file", "encrypt", "io", []string{"--json", "encrypt", "private", "--comment-file", "private-missing", "-P"}},
		{"occupied destination", "encrypt", "io", []string{"--json", "encrypt", "private", "-o", "legacy.pcv", "-P", "-y"}},
		{"missing verification source", "verify", "io", []string{"--json", "verify", "private-missing", "-P", "--deniability", "--pcv3-factors=password"}},
		{"stdout encrypt", "encrypt", "stdout-conflict", []string{"encrypt", "-", "--json", "-o", "-", "-p", "fixture"}},
		{"stdout decrypt", "decrypt", "stdout-conflict", []string{"--json", "decrypt", "-", "--output=-", "-p", "fixture"}},
		{"stdin without password source", "encrypt", "non-interactive", []string{"--json", "encrypt", "-", "-o", "output"}},
		{"password prompt", "decrypt", "non-interactive", []string{"decrypt", "legacy.pcv", "--json", "-o", "output"}},
		{"overwrite prompt", "decrypt", "non-interactive", []string{"--json", "decrypt", "legacy.pcv", "-P", "-o", "private"}},
		{"mandatory consent", "decrypt", "non-interactive", []string{"--json", "decrypt", "-", "--pcv3-action=force", "--pcv3-role=primary", "-p", "fixture", "-y"}},
		{"verify prompt", "verify", "non-interactive", []string{"verify", "--json", "private", "--deniability", "--pcv3-factors=password"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runCLIInputContractCommandWithOpenStdin(t, binary, dir, tc.args...)
			requireCLIJSON(t, got, 1, `{"command":"`+tc.command+`","exit_code":1,"outcome":"operation-failed","publication":"not-attempted","warnings":[],"error":"`+tc.category+`"}`)
		})
	}
	if data, err := os.ReadFile(filepath.Join(dir, "private")); err != nil || string(data) != "private text" || len(cliContractDirNames(t, dir)) != 2 {
		t.Fatal("refusal changed the destination or left output behind")
	}
}

func TestCLIJSONIsNotEnabledByFlagValuesOrOperands(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	for _, args := range [][]string{
		{"encrypt", "missing", "--comments", "--json"},
		{"encrypt", "missing", "-p", "--json"},
		{"--temp-dir", "--json", "encrypt", "missing"},
		{"encrypt", "--", "--json"},
	} {
		got := runCLIInputContractCommand(t, binary, dir, args...)
		if got.exitCode != 1 || len(got.stdout) != 0 || !strings.Contains(got.stderr, "does not exist") {
			t.Fatal("a flag value or literal operand changed the output mode")
		}
	}
}

func TestCLIJSONHelpAndVersionRemainTextOnly(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	for _, args := range [][]string{{"--json", "--help"}, {"--json", "--version"}, {"encrypt", "--json", "-h"}, {"--json", "help", "verify"}} {
		got := runCLIInputContractCommand(t, binary, dir, args...)
		if got.exitCode != 0 || got.stderr != "" || !bytes.Contains(got.stdout, []byte("Picocrypt-NG")) || bytes.Contains(got.stdout, []byte(`"exit_code"`)) {
			t.Fatalf("help/version must remain standalone text for %v", args)
		}
	}
}

func requireCLIJSONPublished(t *testing.T, got cliTestResult, command string) {
	t.Helper()
	expected := `{"command":"` + command + `","exit_code":0,"outcome":"success","publication":"published-durable","warnings":[]}`
	if !nativeCLIDirectorySyncSupported(t, t.TempDir()) {
		expected = `{"command":"` + command + `","exit_code":3,"outcome":"success","publication":"published-durability-uncertain","warnings":["durability-uncertain","cleanup-durability-uncertain"]}`
	}
	requireCLIJSON(t, got, nativePCV3FileExit(t), expected)
}

func TestCLIJSONPCV3FileResults(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	data := []byte("private plaintext")
	mustWriteCLIContractFile(t, filepath.Join(dir, "private"), data)
	checkPublished := func(command string, args ...string) {
		t.Helper()
		cmd := newCLIInputContractCommand(t, binary, dir, args...)
		cmd.Stdin = stdinFile(t, []byte("public fixture password\n"))
		requireCLIJSONPublished(t, captureCLIContractCommand(cmd), command)
	}
	checkPublished("encrypt", "--json", "encrypt", "private", "-o", "private.pcv", "--comments=private\ncomment", "-P")
	checkPublished("decrypt", "decrypt", "private.pcv", "--pcv3-factors=password", "-o", "restored", "-P", "--json")
	if got, err := os.ReadFile(filepath.Join(dir, "restored")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("JSON success did not restore the encrypted data")
	}
	fail := runCLIInputContractCommand(t, binary, dir, "--json", "decrypt", "private.pcv", "--pcv3-factors=password", "-o", "refused", "-p", "different", "-q")
	requireCLIJSON(t, fail, 1, `{"command":"decrypt","exit_code":1,"outcome":"credentials-or-damage","publication":"not-attempted","warnings":[],"error":"authentication"}`)
	assertCLIContractAbsent(t, filepath.Join(dir, "refused"))
}

func TestCLIJSONLegacyWarningsPreserveExitAndTrust(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	golden := filepath.Join("..", "..", "testdata", "golden")
	copyCLITestFile(t, filepath.Join(golden, "pico_test_v1.txt.pcv"), filepath.Join(dir, "legacy.pcv"))
	got := runCLIInputContractCommand(t, binary, dir, "--json", "decrypt", "legacy.pcv", "-p", "test", "-o", "restored")
	requireCLIJSON(t, got, 0, `{"command":"decrypt","exit_code":0,"outcome":"success","publication":"unreported","warnings":["legacy-unauthenticated-header"]}`)
	copyCLITestFile(t, filepath.Join(golden, "pico_test_v2_keyfile_single.txt.pcv"), filepath.Join(dir, "keyed.pcv"))
	copyCLITestFile(t, filepath.Join(golden, "keyfile_beta.bin"), filepath.Join(dir, "wrong.key"))
	got = runCLIInputContractCommand(t, binary, dir, "decrypt", "--json", "keyed.pcv", "-p", "test", "-k", "wrong.key", "--force", "-o", "untrusted", "-q")
	requireCLIJSON(t, got, 2, `{"command":"decrypt","exit_code":2,"outcome":"force-unverified","publication":"unreported","warnings":["legacy-password-only-authentication","force-unverified"]}`)
	clean, err := os.ReadFile(filepath.Join(dir, "restored"))
	if err != nil || string(clean) != "There is a test file for Picocrypt validation.\n" {
		t.Fatal("legacy v1 recovery failed")
	}
	if data, err := os.ReadFile(filepath.Join(dir, "untrusted")); err != nil || len(data) != len(clean) || bytes.Equal(data, clean) {
		t.Fatal("legacy force must report the actual untrusted output")
	}
}

func TestCLIJSONVerifyDistinguishesUncheckedFromVerified(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	mustWriteCLIContractFile(t, filepath.Join(dir, "private.pcv"), []byte("truncated D1"))
	got := runCLIInputContractCommand(t, binary, dir, "verify", "--json", "private.pcv", "--deniability", "--pcv3-factors=password", "-p", "fixture")
	requireCLIJSON(t, got, 1, `{"command":"verify","exit_code":1,"outcome":"credentials-or-damage","publication":"not-attempted","warnings":[],"error":"authentication","checks":{"front":"unchecked","tail":"unchecked","pair":"unchecked","payload":"unchecked"}}`)
	if data, err := os.ReadFile(filepath.Join(dir, "private.pcv")); err != nil || string(data) != "truncated D1" || len(cliContractDirNames(t, dir)) != 1 {
		t.Fatal("verification changed the source or created output")
	}
}

func TestCLIJSOND1KeyfilesOnlyNeedsNoPasswordPrompt(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	mustWriteCLIContractFile(t, filepath.Join(dir, "private"), []byte("private plaintext"))
	mustWriteCLIContractFile(t, filepath.Join(dir, "private.key"), []byte("fixture keyfile"))
	got := runCLIInputContractCommand(t, binary, dir, "--json", "encrypt", "private", "--deniability", "-k", "private.key", "-p", "", "--comments=hidden", "-o", "volume")
	requireCLIJSONPublished(t, got, "encrypt")
	got = runCLIInputContractCommand(t, binary, dir, "verify", "--json", "volume.pcv", "--deniability", "--pcv3-factors=keyfiles", "--pcv3-keyfile-order=unordered", "-k", "private.key")
	requireCLIJSON(t, got, 0, `{"command":"verify","exit_code":0,"outcome":"success","publication":"not-attempted","warnings":[],"checks":{"front":"passed","tail":"passed","pair":"passed","payload":"passed"}}`)
	got = runCLIInputContractCommand(t, binary, dir, "--json", "decrypt", "volume.pcv", "--pcv3-format=d1", "--pcv3-factors=keyfiles", "--pcv3-keyfile-order=unordered", "-k", "private.key", "-o", "restored")
	requireCLIJSONPublished(t, got, "decrypt")
	if data, err := os.ReadFile(filepath.Join(dir, "restored")); err != nil || string(data) != "private plaintext" {
		t.Fatal("D1 JSON success did not restore the encrypted data")
	}
}
