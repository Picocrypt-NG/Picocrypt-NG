package cli

import (
	"Picocrypt-NG/internal/pcv3operation"
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The hosted Mac runs all of these subprocesses against real resource policy.
// Prepare after CLI compilation and before starting each independent process.
func newCLIInputContractCommand(t *testing.T, binaryPath, dir string, args ...string) *exec.Cmd {
	t.Helper()
	purge, err := cliInputContractPurgeRequested(runtime.GOOS)
	if err != nil {
		t.Fatal(err)
	}
	if purge {
		if err := exec.Command("/usr/bin/sudo", "-n", "/usr/sbin/purge").Run(); err != nil {
			t.Fatalf("prepare hosted macOS file cache before CLI process: %v", err)
		}
	}
	cmd := exec.Command(binaryPath, args...)
	cmd.Dir = dir
	return cmd
}

func runCLIInputContractCommand(t *testing.T, binaryPath, dir string, args ...string) cliTestResult {
	t.Helper()
	return captureCLIContractCommand(newCLIInputContractCommand(t, binaryPath, dir, args...))
}

func captureCLIContractCommand(cmd *exec.Cmd) cliTestResult {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		exitCode = 1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	return cliTestResult{exitCode: exitCode, stdout: stdout.Bytes(), stderr: stderr.String()}
}

// Keep credentials, paths and plaintext out of diagnostic logs even if a future
// instrumentation change writes an unexpected record to the test descriptor.
var resourceTraceRecord = regexp.MustCompile(`^(zip-phase (native-manifest|native-prepare|recovery-prepare|extract-destination|extract-handoff|native-prepare-limit|recovery-prepare-limit|extract-metadata-limit)|zip-admission decision=(admitted|platform-low-memory|insufficient-headroom|unverified-observation|cancelled|preflight-refused) state=[0-9]+ available_bytes=[0-9]+ request_bytes=[0-9]+ threshold_bytes=[0-9]+ reserve_bytes=[0-9]+ required_bytes=[0-9]+ low_memory=(true|false))$`)

func cliInputContractPurgeRequested(goos string) (bool, error) {
	if os.Getenv("PICOCRYPT_TEST_CLI_MACOS_PURGE") != "1" {
		return false, nil
	}
	if goos != "darwin" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		return false, errors.New("cache preparation is restricted to GitHub-hosted macOS")
	}
	return true, nil
}

func TestCLIInputContractCachePreparationRequiresHostedMacOS(t *testing.T) {
	for _, tc := range []struct {
		name, goos, actions, runner, optIn string
		wantPurge, wantRefusal             bool
	}{
		{"ordinary local", "darwin", "", "", "", false, false},
		{"local opt-in", "darwin", "", "", "1", false, true},
		{"self hosted", "darwin", "true", "self-hosted", "1", false, true},
		{"hosted Linux", "linux", "true", "github-hosted", "1", false, true},
		{"hosted macOS", "darwin", "true", "github-hosted", "1", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PICOCRYPT_TEST_CLI_MACOS_PURGE", tc.optIn)
			t.Setenv("GITHUB_ACTIONS", tc.actions)
			t.Setenv("RUNNER_ENVIRONMENT", tc.runner)
			purge, err := cliInputContractPurgeRequested(tc.goos)
			if purge != tc.wantPurge || (err != nil) != tc.wantRefusal {
				t.Fatalf("cache preparation: purge=%t err=%v", purge, err)
			}
		})
	}
}

func runCLIContractArchiveExtraction(t *testing.T, binary, volume, destination, password string) cliTestResult {
	t.Helper()
	cmd := newCLIInputContractCommand(t, binary, "", "decrypt", volume, "--pcv3-factors=password",
		"-o", destination+".unused", "-p", password, "--pcv3-archive=extract", "--pcv3-extract-to", destination, "-q", "-y")
	if os.Getenv("PICOCRYPT_TEST_CLI_ZIP_TRACE") != "1" {
		return captureCLIContractCommand(cmd)
	}
	out, err := os.CreateTemp(t.TempDir(), "resource-observations-")
	if err != nil {
		t.Fatal(err)
	}
	cmd.ExtraFiles = []*os.File{out}
	cmd.Env = append(cmd.Environ(), "PICOCRYPT_TEST_ZIP_FD=3")
	result := captureCLIContractCommand(cmd)
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	records, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	phase := ""
	sawExtraction := false
	for _, line := range strings.Split(strings.TrimSpace(string(records)), "\n") {
		if line == "" {
			continue
		}
		if !resourceTraceRecord.MatchString(line) {
			t.Error("unrecognized resource diagnostic (redacted)")
			continue
		}
		t.Log(line)
		if strings.HasPrefix(line, "zip-phase ") {
			phase = strings.TrimPrefix(line, "zip-phase ")
		}
		if phase == "extract-handoff" && strings.HasPrefix(line, "zip-admission decision=admitted ") {
			sawExtraction = true
		}
	}
	if result.exitCode == 0 && !sawExtraction {
		t.Error("successful extraction lacks the admission snapshot from the CLI process")
	}
	return result
}

func runCLIInputContractCommandWithOpenStdin(t *testing.T, binaryPath, dir string, args ...string) cliTestResult {
	t.Helper()
	cmd := newCLIInputContractCommand(t, binaryPath, dir, args...)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}

	cmd.Stdin = reader
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		t.Fatal(err)
	}
	_ = reader.Close()

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var waitErr error
	select {
	case waitErr = <-done:
		_ = writer.Close()
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		_ = writer.Close()
		waitErr = <-done
		t.Fatalf("command did not exit before stdin EOF; killed after timeout: %v; stderr: %s", waitErr, stderr.String())
	}

	exitCode := 0
	if waitErr != nil {
		exitCode = 1
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
	}
	return cliTestResult{exitCode: exitCode, stdout: stdout.Bytes(), stderr: stderr.String()}
}

func mustWriteCLIContractFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func stampCLIContractArchiveInputs(t *testing.T, paths ...string) time.Time {
	t.Helper()
	// These cases require warning-free extraction on every native target.
	// Use a timestamp representable by the descriptor APIs on all of them.
	stamp := time.Unix(981173107, 0).UTC()
	for _, path := range paths {
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatalf("set archive input timestamp: %v", err)
		}
	}
	return stamp
}

func cliContractDirNames(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatalf("read directory %s: %v", path, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestCLIInputContract(t *testing.T) {
	binaryPath := buildCLITestBinary(t)
	const password = "input-contract-test"

	t.Run("decrypt leaf symlink preserves legacy compatibility without granting PCV3 authority", func(t *testing.T) {
		t.Run("legacy golden v2 decrypts successfully", func(t *testing.T) {
			golden, err := filepath.Abs(filepath.Join("..", "..", "testdata", "golden", "pico_test_v2.txt.pcv"))
			if err != nil {
				t.Fatalf("resolve golden v2 fixture: %v", err)
			}
			if _, err := os.Stat(golden); err != nil {
				t.Fatalf("golden v2 fixture unavailable: %v", err)
			}
			dir := t.TempDir()
			input := filepath.Join(dir, "legacy-link.pcv")
			if err := os.Symlink(golden, input); err != nil {
				t.Skipf("leaf symlink unavailable: %v", err)
			}
			output := filepath.Join(dir, "recovered.txt")

			result := runCLIInputContractCommand(
				t, binaryPath, "", "decrypt", input,
				"-o", output, "-p", "test", "-q", "-y",
			)
			if result.exitCode != 0 || len(result.stdout) != 0 || len(result.stderr) != 0 {
				t.Fatalf(
					"legacy symlink decrypt = exit %d stdout %q stderr %q; want clean success",
					result.exitCode, result.stdout, result.stderr,
				)
			}
			got, err := os.ReadFile(output)
			if err != nil || string(got) != "There is a test file for Picocrypt validation.\n" {
				t.Fatalf("legacy symlink plaintext = %q, err = %v; want frozen golden plaintext", got, err)
			}
		})

		fixture := loadPCV3CLIFixture(t)
		for _, test := range []struct {
			name           string
			args           func(string, string) []string
			wantDiagnostic string
		}{
			{
				name: "normal PCV3 without explicit intent is stopped by pinned preflight",
				args: func(input, output string) []string {
					return []string{"decrypt", input, "-o", output, "-p", "unused", "-q", "-y"}
				},
				wantDiagnostic: pcv3operation.ErrReaderUnavailable.Error(),
			},
			{
				name: "explicit D1 intent is refused before opening the target",
				args: func(input, output string) []string {
					return []string{
						"decrypt", input, "-o", output, "--pcv3-format=d1",
						"--pcv3-factors=password", "-p", "unused",
					}
				},
				wantDiagnostic: "input source must not be a symlink",
			},
		} {
			t.Run(test.name, func(t *testing.T) {
				dir := t.TempDir()
				target := writePCV3CLIFixture(t, dir, "real.pcv", fixture)
				input := filepath.Join(dir, "input-link.pcv")
				if err := os.Symlink(target, input); err != nil {
					t.Skipf("leaf symlink unavailable: %v", err)
				}
				output := filepath.Join(dir, "output")
				result, observation := runPCV3CLIHelper(t, dir, pcv3CLIHelperConfig{
					Args:        test.args(input, output),
					Observation: filepath.Join(dir, "observation.json"),
				}, nil)
				if result.exitCode != ExitGeneralError || len(result.stdout) != 0 ||
					observation.Called || !strings.Contains(result.stderr, test.wantDiagnostic) {
					t.Fatalf(
						"PCV3 symlink route = exit %d called %v stdout %q stderr %q; want refusal before operation containing %q",
						result.exitCode, observation.Called, result.stdout, result.stderr, test.wantDiagnostic,
					)
				}
				assertCLIContractAbsent(t, output, output+".incomplete")
			})
		}
	})

	t.Run("literal pattern-looking path wins over decoy", func(t *testing.T) {
		dir := t.TempDir()
		literal := filepath.Join(dir, "report[1].txt")
		decoy := filepath.Join(dir, "report1.txt")
		volumePath := filepath.Join(dir, "literal.pcv")
		recovered := filepath.Join(dir, "recovered.txt")
		mustWriteCLIContractFile(t, literal, []byte("literal brackets"))
		mustWriteCLIContractFile(t, decoy, []byte("decoy"))

		enc := runCLIInputContractCommand(t, binaryPath, "", "encrypt", literal,
			"-o", volumePath, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, enc, "")
		dec := runCLIInputContractCommand(t, binaryPath, "", "decrypt", volumePath, "--pcv3-factors=password",
			"-o", recovered, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, dec, "")
		got, err := os.ReadFile(recovered)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "literal brackets" {
			t.Fatalf("recovered = %q, want literal bracket file", got)
		}
	})

	t.Run("decrypt yes never authorizes replacing the encrypted input", func(t *testing.T) {
		dir := t.TempDir()
		plaintext := []byte("public CLI alias-safety round-trip")
		input := filepath.Join(dir, "input.txt")
		volumePath := filepath.Join(dir, "volume.pcv")
		mustWriteCLIContractFile(t, input, plaintext)

		enc := runCLIInputContractCommand(t, binaryPath, "", "encrypt", input,
			"-o", volumePath, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, enc, "")
		before, err := os.ReadFile(volumePath)
		if err != nil {
			t.Fatalf("read encrypted fixture: %v", err)
		}

		rejected := runCLIInputContractCommand(t, binaryPath, "", "decrypt", volumePath, "--pcv3-factors=password",
			"-o", volumePath, "-p", password, "-q", "-y")
		if rejected.exitCode == 0 {
			t.Fatalf("decrypt replaced its encrypted input despite -y; stderr: %s", rejected.stderr)
		}
		if !strings.Contains(rejected.stderr, "PCV3 output already exists") {
			t.Fatalf("decrypt alias rejection was not explicit: %q", rejected.stderr)
		}
		after, err := os.ReadFile(volumePath)
		if err != nil {
			t.Fatalf("read protected encrypted input: %v", err)
		}
		if !bytes.Equal(after, before) {
			t.Fatal("rejected CLI decrypt changed the encrypted input")
		}

		safeOutput := filepath.Join(dir, "safe-output.txt")
		dec := runCLIInputContractCommand(t, binaryPath, "", "decrypt", volumePath, "--pcv3-factors=password",
			"-o", safeOutput, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, dec, "")
		got, err := os.ReadFile(safeOutput)
		if err != nil {
			t.Fatalf("read safe decrypted output: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("safe decrypted output = %q, want %q", got, plaintext)
		}
	})

	t.Run("decrypt yes never authorizes an existing auto-unzip extraction root", func(t *testing.T) {
		dir := t.TempDir()
		volumePath := filepath.Join(dir, "archive.pcv")
		// Use a frozen legacy ZIP without retaining a fixture KDF's 1 GiB
		// workspace in the parent of subsequent native CLI processes.
		copyCLITestFile(t, filepath.Join("..", "..", "testdata", "golden", "pico_test_v2_compress.zip.pcv"), volumePath)

		for _, tc := range []struct {
			name       string
			outputZip  bool
			rootIsFile bool
		}{
			{name: "suffixless regular file", rootIsFile: true},
			{name: "suffixless nonempty directory"},
			{name: "zip output with occupied derived directory", outputZip: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				caseDir := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
				if err := os.Mkdir(caseDir, 0o700); err != nil {
					t.Fatalf("create case directory: %v", err)
				}
				existingRoot := filepath.Join(caseDir, "recovered")
				outputPath := existingRoot
				if tc.outputZip {
					outputPath += ".zip"
				}
				protectedBytes := []byte("existing extraction root must remain byte-for-byte unchanged")
				protectedPath := existingRoot
				if tc.rootIsFile {
					mustWriteCLIContractFile(t, existingRoot, protectedBytes)
				} else {
					if err := os.Mkdir(existingRoot, 0o700); err != nil {
						t.Fatalf("create occupied extraction directory: %v", err)
					}
					protectedPath = filepath.Join(existingRoot, "foreign.txt")
					mustWriteCLIContractFile(t, protectedPath, protectedBytes)
				}
				protectedInfo, err := os.Lstat(existingRoot)
				if err != nil {
					t.Fatalf("inspect protected extraction root: %v", err)
				}
				entriesBefore := cliContractDirNames(t, caseDir)

				rejected := runCLIInputContractCommandWithOpenStdin(
					t,
					binaryPath,
					"",
					"decrypt",
					volumePath,
					"-o",
					outputPath,
					"--auto-unzip",
					"-q",
					"-y",
				)
				if rejected.exitCode == 0 {
					t.Fatalf("decrypt replaced an existing auto-unzip extraction root; stderr: %s", rejected.stderr)
				}
				if !strings.Contains(rejected.stderr, "auto-unzip extraction root") {
					t.Fatalf("auto-unzip root rejection was not explicit: %q", rejected.stderr)
				}

				currentInfo, err := os.Lstat(existingRoot)
				if err != nil {
					t.Fatalf("inspect protected extraction root after rejection: %v", err)
				}
				if currentInfo.Mode().IsRegular() != tc.rootIsFile ||
					!os.SameFile(protectedInfo, currentInfo) {
					t.Fatal("protected auto-unzip extraction root changed type or identity")
				}
				got, err := os.ReadFile(protectedPath)
				if err != nil {
					t.Fatalf("read protected extraction-root data: %v", err)
				}
				if !bytes.Equal(got, protectedBytes) {
					t.Fatalf("protected extraction-root data = %q, want %q", got, protectedBytes)
				}
				entriesAfter := cliContractDirNames(t, caseDir)
				if !slices.Equal(entriesAfter, entriesBefore) {
					t.Fatalf("directory entries changed after rejected decrypt: before %v, after %v", entriesBefore, entriesAfter)
				}
			})
		}
	})

	t.Run("failed split preserves occupied chunk and recoverable volume", func(t *testing.T) {
		dir := t.TempDir()
		plaintext := []byte("recoverable output after safe split refusal")
		input := filepath.Join(dir, "input.txt")
		output := filepath.Join(dir, "output.pcv")
		occupiedChunk := output + ".0"
		occupiedBytes := []byte("foreign chunk must remain untouched")
		mustWriteCLIContractFile(t, input, plaintext)
		mustWriteCLIContractFile(t, occupiedChunk, occupiedBytes)

		enc := runCLIInputContractCommand(t, binaryPath, "", "encrypt", input,
			"-o", output,
			"-p", password,
			"--split",
			"--split-size", "2",
			"--split-unit", "Total",
			"-q",
			"-y",
		)
		wantExit := nativePCV3FileExit(t)
		if wantExit == 0 {
			wantExit = ExitGeneralError
		}
		if enc.exitCode != wantExit {
			t.Fatalf("failed split with retained ciphertext: exit %d, want %d", enc.exitCode, wantExit)
		}
		if !strings.Contains(enc.stderr, "Outcome: operation-failed") || !strings.Contains(enc.stderr, "Publication: "+nativePCV3Publication(t)) {
			t.Fatalf("split refusal was not explicit: %q", enc.stderr)
		}
		gotChunk, err := os.ReadFile(occupiedChunk)
		if err != nil {
			t.Fatalf("read occupied chunk: %v", err)
		}
		if !bytes.Equal(gotChunk, occupiedBytes) {
			t.Fatalf("occupied chunk = %q, want %q", gotChunk, occupiedBytes)
		}

		recovered := filepath.Join(dir, "recovered.txt")
		dec := runCLIInputContractCommand(t, binaryPath, "", "decrypt", output, "--pcv3-factors=password",
			"-o", recovered, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, dec, "")
		got, err := os.ReadFile(recovered)
		if err != nil {
			t.Fatalf("read recovered plaintext: %v", err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("recovered plaintext = %q, want %q", got, plaintext)
		}
	})

	t.Run("malformed literal remains a literal path", func(t *testing.T) {
		dir := t.TempDir()
		literal := filepath.Join(dir, "video[.avi")
		volumePath := filepath.Join(dir, "literal.pcv")
		recovered := filepath.Join(dir, "recovered.avi")
		mustWriteCLIContractFile(t, literal, []byte("literal malformed bracket"))

		enc := runCLIInputContractCommand(t, binaryPath, "", "encrypt", literal,
			"-o", volumePath, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, enc, "")
		dec := runCLIInputContractCommand(t, binaryPath, "", "decrypt", volumePath, "--pcv3-factors=password",
			"-o", recovered, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, dec, "")
		got, err := os.ReadFile(recovered)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != "literal malformed bracket" {
			t.Fatalf("recovered = %q, want malformed literal file", got)
		}
	})

	t.Run("explicit glob round trip preserves exactly matched entries", func(t *testing.T) {
		dir := t.TempDir()
		matchedA := filepath.Join(dir, "alpha.txt")
		matchedB := filepath.Join(dir, "bravo.txt")
		mustWriteCLIContractFile(t, matchedA, []byte("alpha"))
		mustWriteCLIContractFile(t, matchedB, []byte("bravo"))
		mustWriteCLIContractFile(t, filepath.Join(dir, "ignored.log"), []byte("ignored"))
		stampCLIContractArchiveInputs(t, matchedA, matchedB)
		volumePath := filepath.Join(dir, "glob.pcv")
		recovered := filepath.Join(dir, "glob.zip")

		enc := runCLIInputContractCommand(t, binaryPath, "", "encrypt", "--glob", filepath.Join(dir, "*.txt"), "-o", volumePath, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, enc, "")
		if err := os.Mkdir(recovered, 0o700); err != nil {
			t.Fatal(err)
		}
		dec := runCLIContractArchiveExtraction(t, binaryPath, volumePath, recovered, password)
		requireNativePCV3Published(t, dec, "")
		assertCLIContractTree(t, recovered, map[string][]byte{"alpha.txt": []byte("alpha"), "bravo.txt": []byte("bravo")})
	})

	t.Run("two-file directory uses directory default output and exact archive paths", func(t *testing.T) {
		root := t.TempDir()
		dir := filepath.Join(root, "documents")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		alpha := filepath.Join(dir, "alpha.txt")
		bravo := filepath.Join(dir, "bravo.bin")
		mustWriteCLIContractFile(t, alpha, []byte("alpha directory bytes"))
		mustWriteCLIContractFile(t, bravo, []byte{0x00, 0x01, 0xfe, 0xff})
		stamp := stampCLIContractArchiveInputs(t, alpha, bravo, dir)
		volumePath := dir + ".zip.pcv"
		recovered := filepath.Join(root, "recovered.zip")

		enc := runCLIInputContractCommand(t, binaryPath, root, "encrypt", dir+string(os.PathSeparator), "-p", password, "-q", "-y")
		requireNativePCV3Published(t, enc, "")
		if _, err := os.Stat(volumePath); err != nil {
			t.Fatalf("default directory output %q missing: %v", volumePath, err)
		}
		assertCLIContractAbsent(t, filepath.Join(root, "encrypted.zip.pcv"))

		if err := os.Mkdir(recovered, 0o700); err != nil {
			t.Fatal(err)
		}
		occupied := strings.TrimSuffix(volumePath, ".pcv")
		mustWriteCLIContractFile(t, occupied, []byte("existing ZIP must survive"))
		dec := runCLIInputContractCommand(t, binaryPath, root, "decrypt", volumePath, "--pcv3-factors=password",
			"--pcv3-archive=extract", "--pcv3-extract-to", recovered, "-p", password, "-q")
		if data, err := os.ReadFile(occupied); err != nil || string(data) != "existing ZIP must survive" {
			t.Fatalf("unused ZIP destination changed: %q, %v", data, err)
		}
		requireNativePCV3Published(t, dec, "")
		assertCLIContractTree(t, recovered, map[string][]byte{
			"documents/alpha.txt": []byte("alpha directory bytes"),
			"documents/bravo.bin": {0x00, 0x01, 0xfe, 0xff},
		})
		for _, name := range []string{"documents", "documents/alpha.txt", "documents/bravo.bin"} {
			info, err := os.Stat(filepath.Join(recovered, filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			if !info.ModTime().Equal(stamp) {
				t.Fatalf("restored timestamp for %s = %v, want %v", name, info.ModTime(), stamp)
			}
		}
	})

	t.Run("positional and overlapping glob have unique entries", func(t *testing.T) {
		dir := t.TempDir()
		alpha := filepath.Join(dir, "alpha.txt")
		bravo := filepath.Join(dir, "bravo.txt")
		mustWriteCLIContractFile(t, alpha, []byte("alpha"))
		mustWriteCLIContractFile(t, bravo, []byte("bravo"))
		stampCLIContractArchiveInputs(t, alpha, bravo)
		volumePath := filepath.Join(dir, "overlap.pcv")
		recovered := filepath.Join(dir, "overlap.zip")

		enc := runCLIInputContractCommand(t, binaryPath, "", "encrypt", alpha, "--glob", filepath.Join(dir, "*.txt"), "-o", volumePath, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, enc, "")
		if err := os.Mkdir(recovered, 0o700); err != nil {
			t.Fatal(err)
		}
		dec := runCLIContractArchiveExtraction(t, binaryPath, volumePath, recovered, password)
		requireNativePCV3Published(t, dec, "")
		assertCLIContractTree(t, recovered, map[string][]byte{"alpha.txt": []byte("alpha"), "bravo.txt": []byte("bravo")})
	})

	t.Run("literal glob-like operand gives migration hint", func(t *testing.T) {
		dir := t.TempDir()
		volumePath := filepath.Join(dir, "literal.pcv")
		result := runCLIInputContractCommand(t, binaryPath, "", "encrypt", filepath.Join(dir, "*.txt"), "-o", volumePath, "-p", password, "-q", "-y")
		if result.exitCode == 0 || !strings.Contains(result.stderr, "use --glob") {
			t.Fatalf("literal glob result = exit %d stderr %q, want migration error", result.exitCode, result.stderr)
		}
		assertCLIContractAbsent(t, volumePath, volumePath+".incomplete")
	})

	t.Run("malformed and empty globs have distinct errors", func(t *testing.T) {
		dir := t.TempDir()
		malformedOut := filepath.Join(dir, "malformed.pcv")
		malformed := runCLIInputContractCommand(t, binaryPath, "", "encrypt", "--glob", "[", "-o", malformedOut, "-p", password, "-q", "-y")
		if malformed.exitCode == 0 || !strings.Contains(malformed.stderr, "invalid glob pattern") {
			t.Fatalf("malformed glob result = exit %d stderr %q", malformed.exitCode, malformed.stderr)
		}
		assertCLIContractAbsent(t, malformedOut, malformedOut+".incomplete")

		noMatchOut := filepath.Join(dir, "empty.pcv")
		noMatch := runCLIInputContractCommand(t, binaryPath, "", "encrypt", "--glob", filepath.Join(dir, "*.none"), "-o", noMatchOut, "-p", password, "-q", "-y")
		if noMatch.exitCode == 0 || !strings.Contains(noMatch.stderr, "matched no paths") {
			t.Fatalf("empty glob result = exit %d stderr %q", noMatch.exitCode, noMatch.stderr)
		}
		assertCLIContractAbsent(t, noMatchOut, noMatchOut+".incomplete")
	})

	t.Run("stdin cannot combine with operand or glob before input read", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "file.txt")
		mustWriteCLIContractFile(t, file, []byte("file"))
		for _, tc := range []struct {
			name   string
			output string
			args   []string
		}{
			{name: "stdin first", output: filepath.Join(dir, "mixed.pcv"), args: []string{"encrypt", "-", file, "-o", filepath.Join(dir, "mixed.pcv"), "-p", password, "-q", "-y"}},
			{name: "stdin last", output: filepath.Join(dir, "reversed.pcv"), args: []string{"encrypt", file, "-", "-o", filepath.Join(dir, "reversed.pcv"), "-p", password, "-q", "-y"}},
			{name: "stdin and glob", output: filepath.Join(dir, "glob.pcv"), args: []string{"encrypt", "-", "--glob", filepath.Join(dir, "*.txt"), "-o", filepath.Join(dir, "glob.pcv"), "-p", password, "-q", "-y"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				result := runCLIInputContractCommandWithOpenStdin(t, binaryPath, "", tc.args...)
				if result.exitCode == 0 || !strings.Contains(result.stderr, "cannot be combined") {
					t.Fatalf("stdin exclusion result = exit %d stderr %q", result.exitCode, result.stderr)
				}
				assertCLIContractAbsent(t, tc.output, tc.output+".incomplete")
			})
		}
	})

	t.Run("invalid split size is rejected before password input or artifacts", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "input.txt")
		output := filepath.Join(dir, "out.pcv")
		mustWriteCLIContractFile(t, input, []byte("input stays unread by validation"))
		maxInt := int(^uint(0) >> 1)

		result := runCLIInputContractCommandWithOpenStdin(t, binaryPath, "", "encrypt", input,
			"-o", output, "--split", "--split-size", strconv.Itoa(maxInt), "--split-unit", "TiB", "-q", "-y")
		if result.exitCode == 0 || !strings.Contains(result.stderr, "chunk size too large") {
			t.Fatalf("invalid split result = exit %d stderr %q, want overflow diagnostic", result.exitCode, result.stderr)
		}
		assertCLIContractAbsent(t, output, output+".incomplete", output+".0", output+".0.incomplete")
	})

	t.Run("missing keyfile is rejected before stdin buffering", func(t *testing.T) {
		dir := t.TempDir()
		output := filepath.Join(dir, "out.pcv")
		missingKeyfile := filepath.Join(dir, "missing.key")

		result := runCLIInputContractCommandWithOpenStdin(t, binaryPath, "", "encrypt", "-",
			"-o", output, "-p", password, "-k", missingKeyfile, "-q", "-y")
		if result.exitCode == 0 || !strings.Contains(result.stderr, "keyfile not found") {
			t.Fatalf("keyfile policy result = exit %d stderr %q", result.exitCode, result.stderr)
		}
		assertCLIContractAbsent(t, output, output+".incomplete")
	})

	t.Run("stdin output collision preserves keyfile before input read", func(t *testing.T) {
		dir := t.TempDir()
		output := filepath.Join(dir, "final.pcv")
		keyfileBytes := []byte("stdin collision keyfile exact bytes")
		mustWriteCLIContractFile(t, output, keyfileBytes)

		result := runCLIInputContractCommandWithOpenStdin(t, binaryPath, "", "encrypt", "-",
			"-o", strings.TrimSuffix(output, ".pcv"), "-p", password, "-k", output, "-q", "-y")
		if result.exitCode == 0 || !strings.Contains(result.stderr, "PCV3 output already exists") {
			t.Fatalf("stdin keyfile policy result = exit %d stderr %q", result.exitCode, result.stderr)
		}
		got, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(got, keyfileBytes) {
			t.Fatalf("keyfile = %q, err = %v; want exact original bytes", got, err)
		}
	})

	t.Run("legacy staging-named keyfiles decrypt a frozen volume", func(t *testing.T) {
		testdata, err := filepath.Abs(filepath.Join("..", "..", "testdata", "golden"))
		if err != nil {
			t.Fatalf("resolve golden testdata: %v", err)
		}
		volume := filepath.Join(testdata, "pico_test_v2_keyfile_single.txt.pcv")
		keyfileSource := filepath.Join(testdata, "keyfile_alpha.bin")
		keyfileBytes, err := os.ReadFile(keyfileSource)
		if err != nil {
			t.Fatalf("read frozen keyfile: %v", err)
		}

		for _, tc := range []struct {
			name    string
			keyfile func(string) string
		}{
			{name: "incomplete suffix", keyfile: func(output string) string { return output + ".incomplete" }},
			{name: "tmp suffix", keyfile: func(output string) string { return strings.TrimSuffix(output, ".pcv") + ".tmp" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				output := filepath.Join(dir, "output.pcv")
				keyfile := tc.keyfile(output)
				mustWriteCLIContractFile(t, keyfile, keyfileBytes)

				recovered := filepath.Join(dir, "recovered")
				dec := runCLIInputContractCommand(t, binaryPath, "", "decrypt", volume,
					"-o", recovered, "-p", "test", "-k", keyfile, "-q", "-y")
				if dec.exitCode != 0 {
					t.Fatalf("decrypt exit = %d, want 0; stderr: %s", dec.exitCode, dec.stderr)
				}
				const expected = "There is a test file for Picocrypt validation.\n"
				got, err := os.ReadFile(recovered)
				if err != nil || string(got) != expected {
					t.Fatalf("recovered = %q, err = %v; want golden plaintext", got, err)
				}
				gotKeyfile, err := os.ReadFile(keyfile)
				if err != nil || !bytes.Equal(gotKeyfile, keyfileBytes) {
					t.Fatalf("keyfile = %q, err = %v; want exact original bytes", gotKeyfile, err)
				}
			})
		}
	})

	t.Run("dash-prefixed path after separator round trips", func(t *testing.T) {
		dir := t.TempDir()
		literal := "-report.txt"
		mustWriteCLIContractFile(t, filepath.Join(dir, literal), []byte("dash path"))
		volumePath := filepath.Join(dir, "dash.pcv")
		recovered := filepath.Join(dir, "recovered.txt")
		enc := runCLIInputContractCommand(t, binaryPath, dir, "encrypt", "-o", volumePath, "-p", password, "-q", "-y", "--", literal)
		requireNativePCV3Published(t, enc, "")
		dec := runCLIInputContractCommand(t, binaryPath, "", "decrypt", volumePath, "--pcv3-factors=password", "-o", recovered, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, dec, "")
		got, err := os.ReadFile(recovered)
		if err != nil || string(got) != "dash path" {
			t.Fatalf("recovered dash path = %q, err = %v", got, err)
		}
	})

	t.Run("legacy input flag is hidden tombstone", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "plain.txt")
		volumePath := filepath.Join(dir, "legacy.pcv")
		mustWriteCLIContractFile(t, file, []byte("plain"))
		legacy := runCLIInputContractCommand(t, binaryPath, "", "encrypt", "-i", file, "-o", volumePath, "-p", password, "-q", "-y")
		if legacy.exitCode == 0 || !strings.Contains(legacy.stderr, "--input/-i was removed") {
			t.Fatalf("legacy input result = exit %d stderr %q", legacy.exitCode, legacy.stderr)
		}
		assertCLIContractAbsent(t, volumePath, volumePath+".incomplete")
		help := runCLIInputContractCommand(t, binaryPath, "", "encrypt", "--help")
		if help.exitCode != 0 || strings.Contains(help.stdoutString(), "--input") {
			t.Fatalf("encrypt help exposed legacy input: exit %d stdout %q", help.exitCode, help.stdoutString())
		}
	})

	t.Run("decrypt requires exactly one operand before output", func(t *testing.T) {
		dir := t.TempDir()
		output := filepath.Join(dir, "recovered")
		result := runCLIInputContractCommand(t, binaryPath, "", "decrypt", "one.pcv", "two.pcv", "-o", output, "-p", password, "-q", "-y")
		if result.exitCode == 0 || !strings.Contains(result.stderr, "accepts 1 arg") {
			t.Fatalf("decrypt count result = exit %d stderr %q", result.exitCode, result.stderr)
		}
		assertCLIContractAbsent(t, output, output+".incomplete")
	})

	t.Run("tmp-named source round trips with compression", func(t *testing.T) {
		dir := t.TempDir()
		input := filepath.Join(dir, "archive.tmp")
		output := filepath.Join(dir, "archive.pcv")
		inputBytes := []byte("tmp-named source must survive and round trip")
		mustWriteCLIContractFile(t, input, inputBytes)
		stampCLIContractArchiveInputs(t, input)
		result := runCLIInputContractCommand(t, binaryPath, "", "encrypt", input, "--compress", "-o", output, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, result, "")
		got, err := os.ReadFile(input)
		if err != nil || !bytes.Equal(got, inputBytes) {
			t.Fatalf("encryption changed input = %q, err = %v", got, err)
		}
		recovered := filepath.Join(dir, "recovered.zip")
		if err := os.Mkdir(recovered, 0o700); err != nil {
			t.Fatal(err)
		}
		dec := runCLIContractArchiveExtraction(t, binaryPath, output, recovered, password)
		requireNativePCV3Published(t, dec, "")
		assertCLIContractTree(t, recovered, map[string][]byte{filepath.Base(input): inputBytes})
	})

	t.Run("tmp-named directory round trips", func(t *testing.T) {
		dir := t.TempDir()
		selection := filepath.Join(dir, "archive.tmp")
		if err := os.Mkdir(selection, 0o700); err != nil {
			t.Fatal(err)
		}
		leaf := filepath.Join(selection, "payload.txt")
		output := filepath.Join(dir, "archive.pcv")
		leafBytes := []byte("tmp-named directory must survive and round trip")
		mustWriteCLIContractFile(t, leaf, leafBytes)
		stampCLIContractArchiveInputs(t, leaf, selection)

		result := runCLIInputContractCommand(t, binaryPath, "", "encrypt", selection, "-o", output, "-p", password, "-q", "-y")
		requireNativePCV3Published(t, result, "")
		got, err := os.ReadFile(leaf)
		if err != nil || !bytes.Equal(got, leafBytes) {
			t.Fatalf("directory encryption changed leaf = %q, err = %v", got, err)
		}
		recovered := filepath.Join(dir, "directory-recovered.zip")
		if err := os.Mkdir(recovered, 0o700); err != nil {
			t.Fatal(err)
		}
		dec := runCLIContractArchiveExtraction(t, binaryPath, output, recovered, password)
		requireNativePCV3Published(t, dec, "")
		assertCLIContractTree(t, recovered, map[string][]byte{filepath.ToSlash(filepath.Join(filepath.Base(selection), filepath.Base(leaf))): leafBytes})
	})

	t.Run("numeric split artifact collisions protect inputs", func(t *testing.T) {
		const longIndex = "18446744073709551616"
		for _, tc := range []struct {
			name       string
			incomplete bool
		}{
			{name: "input final"},
			{name: "input incomplete", incomplete: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				output := filepath.Join(dir, "out.pcv")
				protected := output + "." + longIndex
				if tc.incomplete {
					protected += ".incomplete"
				}
				protectedBytes := []byte("protected exact bytes")
				mustWriteCLIContractFile(t, protected, protectedBytes)

				args := []string{"encrypt", protected, "-o", output, "-p", password, "--split", "--split-size", "2", "--split-unit", "Total", "-q", "-y"}

				result := runCLIInputContractCommand(t, binaryPath, "", args...)
				if result.exitCode == 0 || !strings.Contains(result.stderr, "conflicts with output artifact") {
					t.Errorf("numeric collision result = exit %d stderr %q", result.exitCode, result.stderr)
				}
				got, err := os.ReadFile(protected)
				if err != nil || !bytes.Equal(got, protectedBytes) {
					t.Errorf("protected file = %q, err = %v; want exact original bytes", got, err)
				}
				assertCLIContractAbsent(t, output, output+".incomplete", output+".0", output+".0.incomplete", output+".1", output+".1.incomplete")
			})
		}
	})

	t.Run("numeric split artifact aliases are refused", func(t *testing.T) {
		const longIndex = "18446744073709551616"
		for _, tc := range []struct {
			name string
			link func(string, string) error
		}{
			{name: "hardlink", link: os.Link},
			{name: "symlink", link: os.Symlink},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				source := filepath.Join(dir, "source.txt")
				output := filepath.Join(dir, "out.pcv")
				artifact := output + "." + longIndex + ".incomplete"
				content := []byte("aliased protected bytes")
				mustWriteCLIContractFile(t, source, content)
				if err := tc.link(source, artifact); err != nil {
					t.Skipf("%s creation is unavailable: %v", tc.name, err)
				}

				result := runCLIInputContractCommand(t, binaryPath, "", "encrypt", source, "-o", output, "-p", password,
					"--split", "--split-size", "2", "--split-unit", "Total", "-q", "-y")
				if result.exitCode == 0 || !strings.Contains(result.stderr, "conflicts with output artifact") {
					t.Errorf("alias collision result = exit %d stderr %q", result.exitCode, result.stderr)
				}
				for _, path := range []string{source, artifact} {
					got, err := os.ReadFile(path)
					if err != nil || !bytes.Equal(got, content) {
						t.Errorf("alias path %q = %q, err = %v; want exact original bytes", path, got, err)
					}
				}
				assertCLIContractAbsent(t, output, output+".incomplete", output+".0", output+".0.incomplete", output+".1", output+".1.incomplete")
			})
		}
	})

	t.Run("case variant numeric split artifacts follow filesystem semantics", func(t *testing.T) {
		const longIndex = "18446744073709551616"
		for _, tc := range []struct {
			name       string
			incomplete bool
			exactBase  bool
		}{
			{name: "input final"},
			{name: "input incomplete", incomplete: true},
			{name: "input uppercase incomplete suffix", incomplete: true, exactBase: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				caseInsensitive := cliContractFilesystemCaseInsensitive(t, dir)
				output := filepath.Join(dir, "out.pcv")
				protectedBase := "OUT.PCV"
				if tc.exactBase {
					protectedBase = "out.pcv"
				}
				protected := filepath.Join(dir, protectedBase+"."+longIndex)
				if tc.incomplete {
					protected += ".INCOMPLETE"
				}
				protectedBytes := []byte("case variant protected exact bytes")
				mustWriteCLIContractFile(t, protected, protectedBytes)

				args := []string{"encrypt", protected, "-o", output, "-p", password, "--split", "--split-size", "2", "--split-unit", "Total", "-q", "-y"}

				result := runCLIInputContractCommand(t, binaryPath, "", args...)
				if caseInsensitive {
					if result.exitCode == 0 || !strings.Contains(result.stderr, "conflicts with output artifact") {
						t.Errorf("case-insensitive collision result = exit %d stderr %q", result.exitCode, result.stderr)
					}
					assertCLIContractAbsent(t, output, output+".incomplete")
				} else {
					if result.exitCode != 0 {
						t.Errorf("case-sensitive distinct path result = exit %d stderr %q", result.exitCode, result.stderr)
					}
					if _, err := os.Stat(output + ".0"); err != nil {
						t.Errorf("case-sensitive split output missing: %v", err)
					}
				}
				got, err := os.ReadFile(protected)
				if err != nil || !bytes.Equal(got, protectedBytes) {
					t.Errorf("protected file = %q, err = %v; want exact original bytes", got, err)
				}
			})
		}
	})
}

func TestSplitArtifactSuffixUsesCanonicalIncompleteSpelling(t *testing.T) {
	const digits = "18446744073709551616"
	suffix, ok := splitArtifactSuffix("out.pcv." + digits + ".INCOMPLETE")
	want := "." + digits + ".incomplete"
	if !ok || suffix != want {
		t.Fatalf("splitArtifactSuffix() = %q, %v; want %q, true", suffix, ok, want)
	}
}

func (result cliTestResult) stdoutString() string {
	return string(result.stdout)
}

func assertCLIContractAbsent(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected artifact %q: %v", path, err)
		}
	}
}

func cliContractFilesystemCaseInsensitive(t *testing.T, dir string) bool {
	t.Helper()
	lower := filepath.Join(dir, "case-probe")
	upper := filepath.Join(dir, "CASE-PROBE")
	mustWriteCLIContractFile(t, lower, []byte("probe"))
	defer func() { _ = os.Remove(lower) }()
	if _, err := os.Stat(upper); err == nil {
		return true
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("probe filesystem case sensitivity: %v", err)
	}
	return false
}

// Exact recovered names and bytes ensure glob expansion, deduplication and ZIP
// preprocessing cannot encrypt an unintended file or the encrypted temporary ZIP.
func assertCLIContractTree(t *testing.T, root string, want map[string][]byte) {
	t.Helper()
	got := make(map[string][]byte)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			t.Fatalf("unexpected extracted entry type %v at %s", entry.Type(), path)
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		got[filepath.ToSlash(name)] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("extracted files = %v; want %v", got, want)
	}
	for name, data := range want {
		if actual, ok := got[name]; !ok || !bytes.Equal(actual, data) {
			t.Fatalf("extracted %s = %q; want %q", name, actual, data)
		}
	}
}
