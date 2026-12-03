//go:build linux || (darwin && cgo)

package volume

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type legacyPlaintextStageReporter struct {
	inspect func()
	seen    bool
}

func TestLegacyDecryptKeepsPublishedOutputWhenWorkspaceRetirementFails(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(shared, "output.txt")
	plaintext := bytes.Repeat([]byte("ordinary legacy plaintext\n"), 100_000)
	input, _ := encryptSafetyFixture(t, dir, "retirement-warning", plaintext)
	encrypted, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	var retained string
	reporter := &legacyPlaintextStageReporter{inspect: func() {
		workspaces, err := filepath.Glob(filepath.Join(dir, ".picocrypt-plaintext-*"))
		if err != nil || len(workspaces) != 1 {
			t.Errorf("private workspace = %v, %v", workspaces, err)
			return
		}
		retained = filepath.Join(workspaces[0], "keep")
		if err := os.WriteFile(retained, []byte("preserve this entry"), 0o600); err != nil {
			t.Error(err)
		}
	}}

	var warning error
	err = Decrypt(t.Context(), &DecryptRequest{
		InputFile:            input,
		OutputFile:           output,
		Password:             []byte("output-safety-password"),
		Reporter:             reporter,
		RSCodecs:             newRSCodecsT(t),
		OutputCleanupWarning: &warning,
	})
	if err != nil || !errors.Is(warning, syscall.ENOTEMPTY) || !reporter.seen {
		t.Fatalf("decrypt = warning %v, error %v; want published output and retirement warning", warning, err)
	}
	assertNoPicocryptStages(t, shared)
	for path, want := range map[string][]byte{
		output:   plaintext,
		input:    encrypted,
		retained: []byte("preserve this entry"),
	} {
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("file %q size = %d, error = %v; want %d expected bytes", path, len(got), err, len(want))
		}
	}
}

func (*legacyPlaintextStageReporter) SetProgress(float32, string) {}
func (*legacyPlaintextStageReporter) SetCanCancel(bool)           {}
func (*legacyPlaintextStageReporter) IsCancelled() bool           { return false }
func (*legacyPlaintextStageReporter) Update()                     {}

func (r *legacyPlaintextStageReporter) SetStatus(status string) {
	if !r.seen && strings.HasPrefix(status, "Decrypting at ") {
		r.seen = true
		r.inspect()
	}
}

func TestLegacyDecryptStagesSharedOutputPrivately(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "publication"
		if cancel {
			name = "cancellation"
		}
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			outputDir := filepath.Join(parent, "shared")
			if err := os.Mkdir(outputDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(outputDir, 0o770); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(outputDir, "output.txt")
			previous := []byte("prior output")
			if err := os.WriteFile(output, previous, 0o600); err != nil {
				t.Fatal(err)
			}
			plaintext := bytes.Repeat([]byte("ordinary legacy plaintext\n"), 100_000)
			input, _ := encryptSafetyFixture(t, parent, "private-stage", plaintext)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			reporter := &legacyPlaintextStageReporter{inspect: func() {
				assertNoPicocryptStages(t, outputDir)
				if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, previous) {
					t.Errorf("published before completion: %q, %v", got, err)
				}
				if cancel {
					stop()
				}
			}}

			err := Decrypt(ctx, &DecryptRequest{
				InputFile:  input,
				OutputFile: output,
				Password:   []byte("output-safety-password"),
				Reporter:   reporter,
				RSCodecs:   newRSCodecsT(t),
			})
			if !reporter.seen {
				t.Fatalf("no payload progress observed: %v", err)
			}
			want := plaintext
			if cancel {
				want = previous
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("decryption error = %v; want cancellation", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("output size = %d, error = %v; want %d expected bytes", len(got), err, len(want))
			}
			assertNoPicocryptStages(t, outputDir)
			assertNoPicocryptStages(t, parent)
		})
	}
}
