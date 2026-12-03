//go:build linux || (darwin && cgo)

package volume

import (
	"Picocrypt-NG/internal/header"
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestLegacySplitDecryptFromSharedDirectoryKeepsOnlySourceChunks(t *testing.T) {
	for _, test := range []struct {
		name         string
		sharedOutput bool
		deniable     bool
		collision    bool
		wrongKey     bool
	}{
		{name: "owned output parent"},
		{name: "shared parent with deniability", sharedOutput: true, deniable: true},
		{name: "an existing unsplit file blocks recombination", collision: true},
		{name: "failed authentication cleans the private intermediate", wrongKey: true},
		{name: "failed deniable authentication cleans both intermediates", sharedOutput: true, deniable: true, wrongKey: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			private := t.TempDir()
			t.Setenv("TMPDIR", private)
			original := filepath.Join(private, "source")
			encrypted := filepath.Join(private, "volume.pcv")
			plaintext := []byte("legacy split plaintext")
			if err := os.WriteFile(original, plaintext, 0o600); err != nil {
				t.Fatal(err)
			}
			codecs := newRSCodecsT(t)
			if err := Encrypt(t.Context(), &EncryptRequest{
				InputFile: original, OutputFile: encrypted, Password: []byte("test"),
				RSCodecs: codecs, Deniability: test.deniable,
			}); err != nil {
				t.Fatal(err)
			}
			ciphertext, err := os.ReadFile(encrypted)
			if err != nil {
				t.Fatal(err)
			}
			base, expected := writeExpectedInputChunks(t, ciphertext)
			if err := os.Chmod(filepath.Dir(base), 0o770); err != nil {
				t.Fatal(err)
			}
			unsplit := []byte("pre-existing unsplit file")
			if test.collision {
				if err := os.WriteFile(base, unsplit, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			output := filepath.Join(private, "plaintext")
			if test.sharedOutput {
				output = filepath.Join(filepath.Dir(base), "plaintext")
			}
			password := []byte("test")
			if test.wrongKey {
				password = []byte("wrong")
			}
			err = Decrypt(t.Context(), &DecryptRequest{
				InputFile: base + ".0", OutputFile: output, Password: password,
				RSCodecs: codecs, Recombine: true, RecombineExpectedInputs: expected, Deniability: test.deniable,
			})
			switch {
			case test.collision:
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("decrypt with unsplit name collision = %v; want existing-file error", err)
				}
			case test.wrongKey:
				var authErr *header.AuthError
				if !errors.As(err, &authErr) || !authErr.PasswordIncorrect {
					t.Fatalf("decryption with wrong password = %v; want authentication failure", err)
				}
			case err != nil:
				t.Fatalf("decrypt shared split volume: %v", err)
			}
			if test.collision || test.wrongKey {
				if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed decrypt published an output: %v", err)
				}
			} else {
				got, err := os.ReadFile(output)
				if err != nil || !bytes.Equal(got, plaintext) {
					t.Fatalf("plaintext = %q, %v; want original bytes", got, err)
				}
			}
			if test.collision {
				got, err := os.ReadFile(base)
				if err != nil || !bytes.Equal(got, unsplit) {
					t.Fatalf("unsplit file = %q, %v; want original bytes", got, err)
				}
			} else if _, err := os.Lstat(base); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("public recombined file = %v; want absent", err)
			}
			var consumed []byte
			for _, suffix := range []string{".0", ".1"} {
				part, err := os.ReadFile(base + suffix)
				if err != nil {
					t.Fatal(err)
				}
				consumed = append(consumed, part...)
			}
			if !bytes.Equal(consumed, ciphertext) {
				t.Fatal("original ciphertext parts changed")
			}
			assertNoPicocryptStages(t, private)
			assertNoPicocryptStages(t, filepath.Dir(base))
		})
	}
}

func TestLegacyRecombineWorkspaceCapacityCountsColocatedOutput(t *testing.T) {
	workspace, err := os.Stat(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		output      os.FileInfo
		staging     int64
		outputBytes int64
		want        int64
		wantError   bool
	}{
		{name: "same volume", output: workspace, staging: 4, outputBytes: 2, want: 6},
		{name: "unknown output volume", staging: 4, outputBytes: 2, want: 6},
		{name: "stream output", output: workspace, staging: 4, want: 4},
		{name: "overflow", output: workspace, staging: math.MaxInt64, outputBytes: 2, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := legacyRecombineWorkspaceBytes(workspace, test.output, test.staging, test.outputBytes)
			if got != test.want || (err != nil) != test.wantError {
				t.Fatalf("required capacity = %d, %v; want %d, error %v", got, err, test.want, test.wantError)
			}
		})
	}
	t.Run("separate volume", func(t *testing.T) {
		other, err := os.Stat("/dev/shm")
		if err != nil || other.Sys().(*syscall.Stat_t).Dev == workspace.Sys().(*syscall.Stat_t).Dev {
			t.Skip("no separate /dev/shm volume available")
		}
		if got, err := legacyRecombineWorkspaceBytes(workspace, other, 4, 2); got != 4 || err != nil {
			t.Fatalf("required capacity = %d, %v; want only staging bytes", got, err)
		}
	})
}

func TestLegacyRecombineSpoolBudgetReservesExistingStdoutAllowance(t *testing.T) {
	const outputBytes = 1 << 20
	for _, test := range []struct {
		name      string
		available int64
		wantError bool
	}{
		{name: "reserve is unavailable", available: 10 << 20, wantError: true},
		{name: "one MiB beyond the reserve is insufficient", available: 11 << 20, wantError: true},
		{name: "output fits with record overhead", available: 12 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := checkLegacyRecombineSpoolBudget(test.available, outputBytes)
			if (err != nil) != test.wantError {
				t.Fatalf("spool admission = %v; want error %v", err, test.wantError)
			}
		})
	}
}

func TestRecombinedInputCleanupRefusesToClaimMissingNameWasRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "recombined")
	if err := os.WriteFile(path, []byte("owned ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	operation := &OperationContext{RecombinedFile: path, recombinedInfo: info}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := operation.cleanupRecombinedFile(); err == nil {
		t.Fatal("absence of an owned temporary input was reported as verified cleanup")
	}
}
