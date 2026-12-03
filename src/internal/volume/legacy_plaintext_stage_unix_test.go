//go:build linux || (darwin && cgo)

package volume

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type legacyPlaintextStageReporter struct {
	inspect func()
	seen    bool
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
