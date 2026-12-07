package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIRejectsInvalidInvocationBeforeReadingCredentials(t *testing.T) {
	binary := buildCLITestBinary(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "plain")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, diagnostic string
		args             []string
	}{
		{"unknown command", "unknown command", []string{"unrecognized-command"}},
		{"unknown option", "unknown flag", []string{"--bogus"}},
		{"current directory needs destination", "--output", []string{"encrypt", "."}},
		{"orphan split size", "--split", []string{"encrypt", path, "--split-size", "1"}},
		{"orphan split unit", "--split", []string{"encrypt", path, "--split-unit", "MiB"}},
		{"missing verify source", "D1 source could not be opened safely", []string{"verify", filepath.Join(dir, "missing.pcv"), "--deniability", "--pcv3-factors=password"}},
		{"competing comment sources", "--comments", []string{"encrypt", path, "--comments=x", "--comment-file", path}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := runCLIInputContractCommand(t, binary, dir, tc.args...)
			if got.exitCode != 1 || !strings.Contains(got.stderr, tc.diagnostic) || strings.Contains(got.stderr, "Password:") {
				t.Fatalf("exit=%d stderr=%q", got.exitCode, got.stderr)
			}
		})
	}
}

func TestDirectoryArchiveNameIndependentOfTrailingSeparator(t *testing.T) {
	for _, path := range []string{"documents", "documents" + string(os.PathSeparator)} {
		if got := defaultEncryptOutput(path, []string{filepath.Join("documents", "note")}, []string{path}, false, true); got != "documents.zip.pcv" {
			t.Errorf("path %q: output=%q", path, got)
		}
	}
}

func TestLegacyOverwriteAndPasswordReadFromOneStream(t *testing.T) {
	binary := buildCLITestBinary(t)
	dir := t.TempDir()
	output := filepath.Join(dir, "restored")
	if err := os.WriteFile(output, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	fixture, err := filepath.Abs(filepath.Join("..", "..", "testdata", "golden", "pico_test_v2.txt.pcv"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := newCLIInputContractCommand(t, binary, dir, "decrypt", fixture, "-P", "-q", "-o", output)
	cmd.Stdin = strings.NewReader("yes\ntest\n")
	got := captureCLIContractCommand(cmd)
	if got.exitCode != 0 {
		t.Fatalf("exit=%d stderr=%q", got.exitCode, got.stderr)
	}
	data, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(data, []byte("There is a test file for Picocrypt validation.\n")) {
		t.Fatalf("restored bytes=%q error=%v", data, err)
	}
}

func TestDecryptOperandSeparatesDirectoryAndSplitSuffixes(t *testing.T) {
	binary := buildCLITestBinary(t)
	dir := filepath.Join(t.TempDir(), "backup.pcv.2025")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := []byte("synthetic round trip")
	if err := os.WriteFile(filepath.Join(dir, "note"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	volume := filepath.Join(dir, "single.pcv")
	enc := runCLIInputContractCommand(t, binary, dir, "encrypt", filepath.Join(dir, "note"), "-o", volume, "-p", "public workload", "-q")
	requireNativePCV3Published(t, enc, "")
	encoded, err := os.ReadFile(volume)
	if err != nil {
		t.Fatal(err)
	}
	splitBase := filepath.Join(dir, "chunk-only.pcv")
	middle := len(encoded) / 2
	mustWriteCLIContractFile(t, splitBase+".0", encoded[:middle])
	mustWriteCLIContractFile(t, splitBase+".1", encoded[middle:])
	overflowingChunk := filepath.Join(dir, "standalone.pcv.99999999999999999999")
	mustWriteCLIContractFile(t, overflowingChunk, encoded)
	for _, tc := range []struct {
		name, path, defaultOutput string
		recombine                 bool
	}{
		{name: "unrelated numeric parent", path: volume},
		{name: "explicit base without a full container", path: splitBase, recombine: true},
		{name: "numbered chunk", path: splitBase + ".0"},
		{name: "overflowing suffix on standalone volume", path: overflowingChunk, defaultOutput: overflowingChunk + ".decrypted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.defaultOutput
			args := []string{"decrypt", tc.path, "--pcv3-factors=password", "-p", "public workload", "-q"}
			if target == "" {
				target = filepath.Join(t.TempDir(), "restored")
				args = append(args, "-o", target)
			}
			if tc.recombine {
				args = append(args, "--recombine")
			}
			dec := runCLIInputContractCommand(t, binary, dir, args...)
			requireNativePCV3Published(t, dec, "")
			restored, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(restored, raw) {
				t.Fatalf("restored=%q err=%v", restored, err)
			}
		})
	}
}

func TestCommentFileIsBoundedUTF8AndPreservesLineBreaks(t *testing.T) {
	for _, tc := range []struct {
		name  string
		data  []byte
		valid bool
	}{
		{"multiline", []byte("строка 1\nline 2\n"), true},
		{"empty", nil, true},
		{"at byte limit", bytes.Repeat([]byte{'a'}, 99999), true},
		{"above byte limit", bytes.Repeat([]byte{'a'}, 100000), false},
		{"invalid encoding", []byte{0xff}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "comment")
			if err := os.WriteFile(file, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := readCommentFile(file)
			if tc.valid && (err != nil || got != string(tc.data)) || !tc.valid && (err == nil || got != "") {
				t.Fatalf("length=%d, error=%v, accepted=%t", len(got), err, tc.valid)
			}
		})
	}
}
