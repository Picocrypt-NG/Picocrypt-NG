//go:build linux || (darwin && cgo)

package volume

import (
	"Picocrypt-NG/internal/dircustody/dircustodytest"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type legacyPlaintextStageReporter struct {
	inspect        func()
	beforeFinalize func()
	seen           bool
}

func TestLegacyDecryptKeepsPublishedOutputWhenWorkspaceRetirementFails(t *testing.T) {
	dir := dircustodytest.TempDir(t)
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

func TestLegacyAutoUnzipDistinguishesRetainedArchiveFromWorkspaceWarning(t *testing.T) {
	for _, name := range []string{"workspace retained", "archive retained"} {
		t.Run(name, func(t *testing.T) {
			shared := filepath.Join(dircustodytest.TempDir(t), "shared")
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o770); err != nil {
				t.Fatal(err)
			}
			var warning error
			req := &DecryptRequest{OutputFile: filepath.Join(shared, "extracted"), AutoUnzip: true, OutputCleanupWarning: &warning}
			ctx := NewDecryptContext(t.Context(), req)
			stage, err := fileops.CreatePlaintextSiblingTemp(req.OutputFile)
			if err != nil {
				t.Fatal(err)
			}
			ctx.stagedOutput = stage
			t.Cleanup(func() {
				if err := ctx.Close(); err != nil {
					t.Error(err)
				}
			})
			writer := zip.NewWriter(stage.File())
			entry, err := writer.Create("payload.txt")
			if err != nil {
				t.Fatal(err)
			}
			payload := []byte("verified archive contents")
			if _, err := entry.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			archivePath := stage.Path()
			workspace := filepath.Dir(archivePath)
			marker := filepath.Join(workspace, "keep")
			if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
				t.Fatal(err)
			}
			if name == "archive retained" {
				if err := os.Chmod(workspace, 0o750); err != nil {
					t.Fatal(err)
				}
			}

			err = finishLegacyDecrypt(ctx, req, autoUnzipUnpublishedOutput(ctx, req))
			assertFileBytes(t, filepath.Join(req.OutputFile, "payload.txt"), payload)
			assertFileBytes(t, marker, []byte("keep"))
			if name == "archive retained" {
				if !errors.Is(err, os.ErrPermission) || warning != nil {
					t.Fatalf("unproven archive removal = %v, warning %v; want a fatal custody error", err, warning)
				}
				if _, err := os.Stat(archivePath); err != nil {
					t.Fatalf("private archive was not retained: %v", err)
				}
			} else {
				if err != nil || !errors.Is(warning, syscall.ENOTEMPTY) {
					t.Fatalf("workspace retirement = %v, warning %v; want successful extraction with warning", err, warning)
				}
				if _, err := os.Lstat(archivePath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("private archive after cleanup: %v; want absent", err)
				}
			}
		})
	}
}

func TestLegacyAutoUnzipMalformedArchiveInSharedDestination(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	malformed := []byte("PK\x03\x04not-a-valid-zip-central-directory")
	input, ciphertext := encryptSafetyFixture(t, dir, "malformed-archive", malformed)
	for _, name := range []string{"recover", "truncated deflate member", "parent became private", "occupied", "cancelled", "wrong password", "metadata limit", "moved reservation"} {
		t.Run(name, func(t *testing.T) {
			shared := filepath.Join(dircustodytest.TempDir(t), "shared")
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o770); err != nil {
				t.Fatal(err)
			}
			output := filepath.Join(shared, "extracted")
			recovery := filepath.Join(output, "recovered.zip")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := &DecryptRequest{
				InputFile: input, OutputFile: output, AutoUnzip: true,
				Password: []byte("output-safety-password"), RSCodecs: newRSCodecsT(t),
			}
			sourceBytes := ciphertext
			archiveBytes := malformed
			if name == "metadata limit" {
				req.InputFile, sourceBytes = encryptSafetyFixture(t, dir, "limited-archive", legacyResourceArchive(t))
			} else if name == "truncated deflate member" {
				archiveBytes = truncatedDeflateArchive(t)
				req.InputFile, sourceBytes = encryptSafetyFixture(t, dir, "truncated-member", archiveBytes)
			} else if name == "wrong password" {
				req.Password = []byte("different password")
			}
			req.Reporter = &pcv3DispatchReporter{onStatus: func(status string) {
				if status != "Unzipping..." {
					return
				}
				if name == "cancelled" {
					cancel()
				} else if name == "parent became private" {
					if err := os.Chmod(shared, 0o700); err != nil {
						t.Fatal(err)
					}
				} else if name == "occupied" {
					if err := os.WriteFile(recovery, []byte("user file"), 0o600); err != nil {
						t.Fatal(err)
					}
				} else if name == "moved reservation" {
					if err := os.Rename(output, output+"-moved"); err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(output, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			}}
			err := Decrypt(ctx, req)
			if err == nil {
				t.Fatal("incomplete extraction reported success")
			}
			switch name {
			case "parent became private":
				if !errors.Is(err, zip.ErrFormat) {
					t.Fatalf("want ZIP format error, got %v", err)
				}
				assertFileBytes(t, output, malformed)
			case "recover", "truncated deflate member":
				if name == "truncated deflate member" && !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("want truncated ZIP payload error, got %v", err)
				}
				if !errors.Is(err, zip.ErrFormat) || !strings.Contains(err.Error(), recovery) {
					t.Fatalf("want ZIP format error and verified recovery path; got %v", err)
				}
				assertFileBytes(t, recovery, archiveBytes)
				stat, err := os.Stat(recovery)
				if err != nil || stat.Mode().Perm() != 0o600 {
					t.Fatalf("recovered private archive = %v, %v", stat, err)
				}
			case "occupied":
				assertFileBytes(t, recovery, []byte("user file"))
			default:
				if name == "metadata limit" && !errors.Is(err, fileops.ErrZIPMetadataLimit) {
					t.Fatalf("want metadata refusal; got %v", err)
				}
				if name == "moved reservation" {
					if _, err := os.Lstat(filepath.Join(output+"-moved", "recovered.zip")); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("unexpected archive in moved reservation: %v", err)
					}
				}
				if _, err := os.Lstat(recovery); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected recovery archive: %v", err)
				}
			}
			assertFileBytes(t, req.InputFile, sourceBytes)
			assertNoPicocryptStages(t, filepath.Dir(shared))
		})
	}
}

func truncatedDeflateArchive(t *testing.T) []byte {
	t.Helper()
	var archive bytes.Buffer
	writer := zip.NewWriter(&archive)
	entry, err := writer.CreateRaw(&zip.FileHeader{
		Name: "payload", Method: zip.Deflate, CompressedSize64: 1, UncompressedSize64: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Final uncompressed DEFLATE block with its length and body missing.
	if _, err := entry.Write([]byte{0x01}); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func TestSharedArchiveRecoveryRejectsUnexpectedEOFFromSpaceProbe(t *testing.T) {
	dir := dircustodytest.TempDir(t)
	archive := filepath.Join(dir, "valid.zip")
	createStoredZipEntryForVolumeTest(t, archive, "payload", []byte("complete"))
	err := fileops.Unpack(fileops.UnpackOptions{
		ZipPath: archive, ExtractDir: dir, SameLevel: true,
		AvailableSpace: func(string) (int64, error) { return 0, io.ErrUnexpectedEOF },
	})
	if !errors.Is(err, io.ErrUnexpectedEOF) || recoverableZIPError(err) {
		t.Fatalf("space probe failure = %v; want an I/O failure ineligible for archive recovery", err)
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
	if status == "Comparing values..." && r.beforeFinalize != nil {
		r.beforeFinalize()
	}
}

func TestLegacyDecryptStagesSharedOutputPrivately(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		name := "publication"
		if cancel {
			name = "cancellation"
		}
		t.Run(name, func(t *testing.T) {
			parent := dircustodytest.TempDir(t)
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

func TestLegacyDeniabilityFromSharedInputRetiresTemporaryVolume(t *testing.T) {
	private := dircustodytest.TempDir(t)
	t.Setenv("TMPDIR", private)
	shared := filepath.Join(private, "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o770); err != nil {
		t.Fatal(err)
	}
	plaintext := bytes.Repeat([]byte("legacy deniable volume contents\n"), 65_536)
	volume, _ := encryptSafetyFixture(t, private, "deniable", plaintext)
	password := []byte("output-safety-password")
	if err := AddDeniability(volume, password, nil); err != nil {
		t.Fatal(err)
	}
	ciphertext, err := os.ReadFile(volume)
	if err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(shared, "volume")
	if err := os.Rename(volume, input); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"file", "stdout", "wrong password", "payload cancellation", "finalization cancellation"} {
		t.Run(name, func(t *testing.T) {
			output := filepath.Join(private, "output-"+name)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reporter := &legacyPlaintextStageReporter{inspect: func() {
				assertNoPicocryptStages(t, shared)
				if name == "payload cancellation" {
					cancel()
				}
			}}
			if name == "finalization cancellation" {
				reporter.beforeFinalize = cancel
			}
			req := &DecryptRequest{
				InputFile: input, OutputFile: output, Password: password, Deniability: true,
				Reporter: reporter, RSCodecs: newRSCodecsT(t),
			}
			var spool *fileops.EncryptedSpool
			if name == "stdout" {
				req.EncryptedOutput = &spool
			} else if name == "wrong password" {
				req.Password = []byte("wrong")
			}
			err := Decrypt(ctx, req)
			switch name {
			case "wrong password":
				var authErr *header.AuthError
				if !errors.As(err, &authErr) || !authErr.PasswordIncorrect {
					t.Fatalf("decryption error = %v; want authentication failure", err)
				}
			case "payload cancellation", "finalization cancellation":
				if !errors.Is(err, context.Canceled) || !reporter.seen {
					t.Fatalf("decryption error = %v, progress %v; want %s", err, reporter.seen, name)
				}
			default:
				if err != nil || !reporter.seen {
					t.Fatalf("decrypt shared deniable volume: progress %v, error %v", reporter.seen, err)
				}
				if name == "file" {
					if got, err := os.ReadFile(output); err != nil || !bytes.Equal(got, plaintext) {
						t.Fatalf("file output size = %d, error = %v", len(got), err)
					}
				} else {
					if spool == nil {
						t.Fatal("successful decryption did not return the sealed output")
					}
					t.Cleanup(func() { _ = spool.Close() })
					reader, err := spool.OpenReader()
					if err != nil {
						t.Fatal(err)
					}
					got, readErr := io.ReadAll(reader)
					if err := errors.Join(readErr, reader.Close(), spool.Close()); err != nil || !bytes.Equal(got, plaintext) {
						t.Fatalf("stdout output size = %d, error = %v", len(got), err)
					}
				}
			}
			if name != "file" {
				if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("unexpected file output: %v", err)
				}
			}
			if got, err := os.ReadFile(input); err != nil || !bytes.Equal(got, ciphertext) {
				t.Fatalf("source volume changed: %v", err)
			}
			assertNoPicocryptStages(t, shared)
			assertNoPicocryptStages(t, private)
		})
	}
}
