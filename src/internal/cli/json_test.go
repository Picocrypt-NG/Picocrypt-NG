package cli

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/volume"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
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
		{"unknown command with numeric Boolean", "unknown", "invalid-arguments", []string{"--json=1", "private-unknown"}},
		{"unknown command with upper-case Boolean", "unknown", "invalid-arguments", []string{"--json=TRUE", "private-unknown"}},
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
	copyCLITestFile(t, filepath.Join(golden, "pico_test_v2.txt.pcv"), filepath.Join(dir, "authenticated.pcv"))
	got = runCLIInputContractCommand(t, binary, dir, "--json", "decrypt", "authenticated.pcv", "-p", "different", "-o", "refused")
	requireCLIJSON(t, got, 1, `{"command":"decrypt","exit_code":1,"outcome":"operation-failed","publication":"unreported","warnings":[],"error":"authentication"}`)
	assertCLIContractAbsent(t, filepath.Join(dir, "refused"))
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

func TestCLIJSONRetainsOutcomeWhenStreamCleanupFails(t *testing.T) {
	staging := t.TempDir()
	mustWriteCLIContractFile(t, filepath.Join(staging, "private"), []byte("fixture"))
	result := cliJSONResult{Outcome: "success", Publication: "unreported"}
	var output bytes.Buffer
	code := result.write(&output, &cobra.Command{Use: "decrypt"}, cleanupTempFiles(staging))
	requireCLIJSON(t, cliTestResult{exitCode: code, stdout: output.Bytes()}, 1,
		`{"command":"decrypt","exit_code":1,"outcome":"success","publication":"unreported","warnings":["cleanup-incomplete"],"error":"io"}`)
}

func TestCLIJSONClassifiesEarlyEncryptionFailures(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cancelled := pcv3operation.AdmitZIPWorkingMemory(ctx, fileops.NewZIPResourceBudget())
	_, spoolBudget := fileops.CreateEncryptedSpool(t.Context(), fileops.EncryptedSpoolOptions{
		NearPath: filepath.Join(dir, "private"), MaxPhysicalBytes: 1,
	})
	oldDir, oldSpace := TempDirOverride, availableTempDirSpace
	t.Cleanup(func() { TempDirOverride, availableTempDirSpace = oldDir, oldSpace })
	TempDirOverride = dir
	availableTempDirSpace = func(string) (int64, error) { return minBuffer, nil }
	_, noSpace := chooseStdinTempDir("-")
	_, spaceChanged := encryptedStdinPhysicalBudget(minBuffer)
	spool, err := fileops.CreateEncryptedSpool(t.Context(), fileops.EncryptedSpoolOptions{
		NearPath: filepath.Join(dir, "owned"), MaxPhysicalBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := spool.File().Close(); err != nil {
		t.Fatal(err)
	}
	closeFailure := closeEncryptedStdin(spool)
	for _, tc := range []struct {
		name, category, warnings string
		err                      error
	}{
		{"cancel during ZIP admission", "cancelled", "[]", cancelled},
		{"metadata budget", "resource", "[]", fileops.ErrZIPMetadataLimit},
		{"encrypted stdin budget", "resource", "[]", spoolBudget},
		{"full temporary directory", "resource", "[]", noSpace},
		{"space lost after selection", "resource", "[]", spaceChanged},
		{"split staging space", "resource", "[]", volume.ErrTemporaryZIPDiskAdmission},
		{"input cleanup", "io", `["cleanup-incomplete"]`, volume.ErrEncryptInputCleanupIncomplete},
		{"archive cleanup and cancellation", "cancelled", `["cleanup-incomplete"]`, errors.Join(context.Canceled, fileops.ErrTempZipCleanupIncomplete)},
		{"failed stdin close", "io", `["cleanup-incomplete"]`, closeFailure},
		{"cleanup after cancellation", "cancelled", `["cleanup-incomplete"]`, errors.Join(context.Canceled, fileops.ErrEncryptedSpoolCleanupIncomplete)},
		{"cleanup after refusal", "resource", `["cleanup-incomplete"]`, errors.Join(spoolBudget, fileops.ErrEncryptedSpoolCleanupIncomplete)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result cliJSONResult
			var output bytes.Buffer
			err := finishPCV3Encryption(t.Context(), nil, tc.err, false)
			code := result.write(&output, &cobra.Command{Use: "encrypt"}, err)
			requireCLIJSON(t, cliTestResult{exitCode: code, stdout: output.Bytes()}, 1,
				`{"command":"encrypt","exit_code":1,"outcome":"operation-failed","publication":"not-attempted","warnings":`+tc.warnings+`,"error":"`+tc.category+`"}`)
		})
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

// Exercise the executable, including the publication and post-read boundary.
// No local names (including excluded ones), digests or comments may cross JSON.
func TestCLIJSOND1ArchiveExtractionKeepsOccupiedDefaultOutput(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	folder := filepath.Join(dir, "selected")
	destination := filepath.Join(dir, "restored")
	for _, path := range []string{folder, destination} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("selected bytes")
	file := filepath.Join(folder, "item.txt")
	mustWriteCLIContractFile(t, file, data)
	stampCLIContractArchiveInputs(t, file, folder)
	mustWriteCLIContractFile(t, filepath.Join(dir, "notes"), []byte("original output name"))
	run := func(args ...string) cliTestResult {
		t.Helper()
		cmd := newCLIInputContractCommand(t, binary, dir, append([]string{"--json"}, args...)...)
		cmd.Stdin = stdinFile(t, []byte("public fixture password\n"))
		return captureCLIContractCommand(cmd)
	}
	if got := run("encrypt", folder, "-P", "-o", "notes.pcv", "--deniability", "--compress"); got.exitCode != nativePCV3FileExit(t) {
		t.Fatalf("D1 archive fixture was not written: exit=%d", got.exitCode)
	}
	extracted := run("decrypt", "notes.pcv", "-P", "--pcv3-format=d1", "--pcv3-factors=password",
		"--pcv3-archive=extract", "--pcv3-extract-to", destination, "--verify-restored")
	var result struct {
		Archive struct{ Readback string }
	}
	if extracted.exitCode != nativePCV3FileExit(t) || json.Unmarshal(extracted.stdout, &result) != nil || result.Archive.Readback != "match" {
		t.Fatalf("D1 extraction fixture did not verify: exit=%d", extracted.exitCode)
	}
	if got, err := os.ReadFile(filepath.Join(destination, "selected", "item.txt")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("D1 archive was not restored", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "notes")); err != nil || string(got) != "original output name" {
		t.Fatal("D1 extraction changed the occupied default output", err)
	}
}

func TestCLIJSONArchiveSummaryAndStrictReadback(t *testing.T) {
	binary, dir := buildCLITestBinary(t), t.TempDir()
	root := filepath.Join(dir, "private-folder")
	empty := filepath.Join(root, "empty")
	if err := os.MkdirAll(empty, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "private-name")
	mustWriteCLIContractFile(t, src, []byte("abc"))
	for _, path := range []string{src, empty, root} {
		stamp := time.Unix(981173107, 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	run := func(args ...string) cliTestResult {
		t.Helper()
		cmd := newCLIInputContractCommand(t, binary, dir, append([]string{"--json"}, args...)...)
		cmd.Stdin = stdinFile(t, []byte("synthetic archive credential\n"))
		return captureCLIContractCommand(cmd)
	}
	volume := "archive.pcv"
	created := run("encrypt", "private-folder", "-P", "-o", volume, "--comments=private-comment")
	base := `{"registry":"verified","coverage":"no-declared-omissions","files":1,"directories":2,"empty_directories":1,"logical_bytes":3,"readback":"not-requested","metadata_differences":0}`
	check := func(got cliTestResult, want string) {
		t.Helper()
		var parsed struct {
			Archive json.RawMessage `json:"archive"`
		}
		if got.exitCode != nativePCV3FileExit(t) || got.stderr != "" || bytes.Count(got.stdout, []byte("\n")) != 1 || json.Unmarshal(got.stdout, &parsed) != nil || bytes.Contains(got.stdout, []byte("private-")) {
			t.Fatalf("archive command exit=%d, stdout=%d stderr=%d", got.exitCode, len(got.stdout), len(got.stderr))
		}
		var actual, expected map[string]any
		if json.Unmarshal(parsed.Archive, &actual) != nil || json.Unmarshal([]byte(want), &expected) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatal("missing or inaccurate aggregate archive evidence")
		}
	}
	check(created, base)
	dest := filepath.Join(dir, "restored")
	if err := os.Mkdir(dest, 0o700); err != nil {
		t.Fatal(err)
	}
	opened := run("decrypt", volume, "--pcv3-archive=extract", "--pcv3-extract-to", dest, "--verify-restored", "--pcv3-factors=password", "-P", "-o", "unused")
	check(opened, strings.Replace(base, `"readback":"not-requested"`, `"readback":"match","published_files":1`, 1))
	value, err := os.ReadFile(filepath.Join(dest, "private-folder", "private-name"))
	if err != nil || string(value) != "abc" {
		t.Fatal("restored bytes", err)
	}
	if entries, e := os.ReadDir(filepath.Join(dest, "private-folder", "empty")); e != nil || len(entries) != 0 {
		t.Fatal("lost empty leaf")
	}
	textDest := filepath.Join(dir, "text-restored")
	if err := os.Mkdir(textDest, 0o700); err != nil {
		t.Fatal(err)
	}
	textCmd := newCLIInputContractCommand(t, binary, dir, "decrypt", volume, "--pcv3-archive=extract",
		"--pcv3-extract-to", textDest, "--pcv3-factors=password", "-P", "-o", "unused")
	textCmd.Stdin = stdinFile(t, []byte("synthetic archive credential\n"))
	textResult := captureCLIContractCommand(textCmd)
	if textResult.exitCode != nativePCV3FileExit(t) ||
		!strings.Contains(textResult.stderr, "Verified archive (files 1, directories 2, empty directories 1, bytes 3)") ||
		!strings.Contains(textResult.stderr, "Restored 1 files, readback not-requested, metadata differences 0") {
		t.Fatalf("archive extraction without readback lost verified counts: exit=%d, stderr=%q", textResult.exitCode, textResult.stderr)
	}
	refused := run("decrypt", volume, "-P", "--pcv3-factors=password", "--verify-restored", "-o", "invalid")
	if refused.exitCode != 1 {
		t.Fatal("strict readback without extraction")
	}
	assertCLIContractAbsent(t, filepath.Join(dir, "invalid"))
}
