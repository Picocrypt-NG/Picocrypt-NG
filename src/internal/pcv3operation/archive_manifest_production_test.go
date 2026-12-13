//go:build pcv3_production_kdf

package pcv3operation

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"Picocrypt-NG/internal/fileops"
)

func manifestFactors() *FactorRequest {
	return NewSelectedFactorRequest([]byte("public synthetic archive fixture"), false, false)
}

// Use the real outer writer even for intentionally inconsistent inner data.
// A correct outer MAC is necessary but cannot override a failed registry.
func writeManifestVector(t *testing.T, mode WriteMode, name string, kind PayloadKind) (string, []byte) {
	t.Helper()
	path := filepath.Join("..", "fileops", "testdata", "manifest", name+".bin")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "volume")
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	written := RunWriteWithOptions(t.Context(), &WriteRequest{
		Mode: mode, Suite: SuiteStandard, PayloadKind: kind, PlaintextLength: uint64(len(data)),
		Source: file, SourceFile: file, SourcePath: path, Target: target, Factors: manifestFactors(),
	}, ExecutionOptions{LinuxDesktopCleanup: true})
	if kind == 3 && written.SourceDeletionAllowed() {
		t.Fatal("unread archive granted source deletion")
	}
	if written.CompletionClass() != CompletionClean {
		t.Fatalf("manifest volume creation failed: %v", written)
	}
	return target, data
}

func openManifestVector(t *testing.T, volume, target string, mode Mode, opts ExecutionOptions) *Result {
	t.Helper()
	in, err := os.Open(volume)
	if err != nil {
		t.Fatal(err)
	}
	return RunWithOptions(t.Context(), &Request{Mode: mode, Source: in, Target: target, Factors: manifestFactors()}, opts)
}

func TestProductionKDFManifestMandatory(t *testing.T) {
	for _, v := range []struct {
		name  string
		write WriteMode
		read  Mode
	}{{"Normal", WriteModeNormal, ModeReadNormal}, {"D1", WriteModeD1, ModeReadD1}} {
		t.Run(v.name, func(t *testing.T) {
			volume, data := writeManifestVector(t, v.write, "platform-store", PayloadKind(3))
			// Exact exported bytes, including independent local/central headers.
			expected := data[56 : len(data)-309]
			for _, route := range []string{"save", "stream", "extract"} {
				t.Run(route, func(t *testing.T) {
					dir := t.TempDir()
					dest := filepath.Join(dir, "archive.zip")
					opts := ExecutionOptions{LinuxDesktopCleanup: true}
					if route == "stream" {
						opts.EncryptedStream = true
					}
					if route == "save" && v.write == WriteModeNormal {
						opts.ArchiveAction = ArchiveSave
					}
					if route == "extract" {
						opts.ArchiveAction = ArchiveExtract
						opts.VerifyRestored = true
					}
					result := openManifestVector(t, volume, dest, v.read, opts)
					if result.SourceDeletionAllowed() {
						t.Fatal("read granted deletion")
					}
					summary := result.ArchiveSummary()
					if summary.Files != 2 || summary.Directories != 2 || summary.UnpackedBytes != 3 || summary.EmptyDirectories != 1 {
						t.Fatal("missing verified archive summary", summary)
					}
					if route == "extract" && (!summary.Extracted || summary.PublishedFiles != 2 || summary.Readback != fileops.ReadbackMatch) {
						t.Fatal("tree readback report", summary)
					}
					if route == "stream" {
						if result.CompletionClass() != CompletionStreamPending {
							t.Fatalf("stream refused %v", result)
						}
						out, err := os.Create(dest)
						if err != nil {
							t.Fatal(err)
						}
						action := result.StreamFollowUp().StreamTo(t.Context(), out)
						if err = out.Close(); err != nil || action.Code() != OutputActionSaved {
							t.Fatal("stream failed", err, action.Code())
						}
					} else if result.CompletionClass() != CompletionClean {
						t.Fatalf("read failed %v", result)
					}
					if route == "extract" {
						root := filepath.Join(dir, "archive")
						restored, err := os.ReadFile(filepath.Join(root, "docs", "β.txt"))
						if err != nil || string(restored) != "abc" {
							t.Fatal("missing content", err)
						}
						empty, err := os.ReadDir(filepath.Join(root, "docs", "empty"))
						if err != nil || len(empty) != 0 {
							t.Fatal("missing empty directory", err)
						}
						info, e := os.Stat(filepath.Join(root, "docs", "β.txt"))
						if e != nil || runtime.GOOS == "linux" && !info.ModTime().Equal(time.Unix(981173107, 123456000)) {
							t.Fatal("manifest timestamp lost on real extraction", e)
						}
						return
					}
					saved, err := os.ReadFile(dest)
					if err != nil || !bytes.Equal(saved, expected) {
						t.Fatal("export included registry or changed ZIP bytes", err)
					}
				})
			}
			t.Run("wrong-body", func(t *testing.T) {
				malformed, _ := writeManifestVector(t, v.write, "different-body", PayloadKind(3))
				dir := t.TempDir()
				for _, opts := range []ExecutionOptions{{ArchiveAction: ArchiveExtract}, {EncryptedStream: true}, {}} {
					result := openManifestVector(t, malformed, filepath.Join(dir, "out.zip"), v.read, opts)
					if result.CompletionClass() == CompletionClean || result.Outcome() == OutcomeSuccess || result.ArchiveFollowUp() != nil || result.StreamFollowUp() != nil || result.SourceDeletionAllowed() {
						t.Fatal("bad registry authorized ordinary output", result)
					}
					entries, err := os.ReadDir(dir)
					if err != nil || len(entries) != 0 {
						t.Fatal("unexpected output before manifest validation", err, len(entries))
					}
				}
			})
		})
	}
}

func TestProductionKDFRawMagicNeverInfersArchive(t *testing.T) {
	volume, data := writeManifestVector(t, WriteModeNormal, "different-plan", PayloadKindRaw)
	dest := filepath.Join(t.TempDir(), "data")
	result := openManifestVector(t, volume, dest, ModeReadNormal, ExecutionOptions{})
	saved, err := os.ReadFile(dest)
	if result.CompletionClass() != CompletionClean || err != nil || !bytes.Equal(data, saved) {
		t.Fatal("magic changed raw data contract", err, result)
	}
}

func TestProductionKDFD1VerifyRejectsWrongManifestEvenAfterPayloadAuthentication(t *testing.T) {
	for _, name := range []string{"store", "different-body"} {
		t.Run(name, func(t *testing.T) {
			volume, _ := writeManifestVector(t, WriteModeD1, name, PayloadKind(3))
			f, err := os.Open(volume)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			report := VerifyD1(t.Context(), &D1VerifyRequest{Source: f, Factors: manifestFactors()})
			if report.Front() != D1CheckPassed || report.Tail() != D1CheckPassed || report.Pair() != D1CheckPassed || report.Payload() != D1CheckPassed {
				t.Fatal("valid outer report was lost", report.Outcome(), report.Stage())
			}
			if report.Verified() != (name == "store") {
				t.Fatalf("incorrect whole verification status: verified=%v", report.Verified())
			}
			if name == "store" && (report.Registry() != D1CheckPassed || report.ArchiveSummary().Files != 2) || name == "different-body" && report.Registry() != D1CheckFailed {
				t.Fatal("missing registry evidence")
			}
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 0 {
				t.Fatal("D1 verifier left a private stage", err)
			}
		})
	}
}

// A completed write on its own cannot justify deleting the only source.
// Even a valid external PCV3 can contain an inconsistent inner archive.
func TestArchiveWriteNeedsFullReadbackForRemoval(t *testing.T) {
	_, _ = writeManifestVector(t, WriteModeNormal, "store", PayloadKind(3))
}
