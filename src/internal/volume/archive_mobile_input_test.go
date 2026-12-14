package volume

import (
	"Picocrypt-NG/internal/fileops"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/zeebo/blake3"
)

func TestOneAcceptedProviderFileRetainsSubsetWithoutCompression(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "accepted")
	if err := os.WriteFile(file, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	evidence := &fileops.ArchiveEvidence{Subset: true, Files: map[string]fileops.ArchiveFingerprint{
		file: {Size: 3, Digest: blake3.Sum256([]byte("abc"))},
	}}
	req := EncryptInputRequest{PCV3: true, InputFile: file, InputFiles: []string{file}, OnlyFiles: []string{file}, OutputFile: filepath.Join(dir, "target"), ArchiveEvidence: evidence}
	prepared, err := PrepareEncryptInput(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	defer prepared.Close()
	data, err := io.ReadAll(prepared.Reader())
	if err != nil {
		t.Fatal(err)
	}
	verified, err := fileops.VerifyArchive(t.Context(), bytes.NewReader(data), int64(len(data)), fileops.NewZIPResourceBudget())
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Close()
	if data[10] != 0 || !verified.Summary().Subset || verified.Summary().Files != 1 {
		t.Fatal("confirmed exclusions lost or Store silently replaced by Deflate")
	}
	req.PCV3 = false
	req.Compress = true
	if legacy, err := PrepareEncryptInput(t.Context(), req); !errors.Is(err, fileops.ErrArchiveSelectionChanged) {
		if legacy != nil {
			_ = legacy.Close()
		}
		t.Fatalf("legacy input accepted PCV3 evidence: %v", err)
	}
}

func TestProviderSingleNameIsBoundToOneCompressedInput(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "input_file.dat")
	if err := os.WriteFile(file, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	evidence := &fileops.ArchiveEvidence{SingleName: "report.dat", Files: map[string]fileops.ArchiveFingerprint{
		file: {Size: 3, Digest: blake3.Sum256([]byte("abc"))},
	}}
	req := EncryptInputRequest{PCV3: true, Compress: true, InputFile: file, OutputFile: filepath.Join(dir, "target"), ArchiveEvidence: evidence}
	prepared, err := PrepareEncryptInput(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(prepared.Reader())
	if err = errors.Join(err, prepared.Close()); err != nil {
		t.Fatal(err)
	}
	verified, err := fileops.VerifyArchive(t.Context(), bytes.NewReader(data), int64(len(data)), fileops.NewZIPResourceBudget())
	if err != nil {
		t.Fatal(err)
	}
	defer verified.Close()
	if verified.Summary().Files != 1 || !bytes.Contains(data, []byte("report.dat")) || bytes.Contains(data, []byte("input_file.dat")) {
		t.Fatal("private copy name exposed instead of accepted provider name")
	}
	for _, tc := range []string{"../report.dat", "a/report.dat", "a\\report.dat", ".", "C:report.dat", "legacy", "extra", "folder", "mismatch", "raw"} {
		t.Run(tc, func(t *testing.T) {
			changed := req
			e := *evidence
			changed.ArchiveEvidence = &e
			switch tc {
			case "legacy":
				changed.PCV3 = false
			case "extra":
				changed.InputFiles = []string{file, file}
			case "folder":
				changed.OnlyFolders = []string{dir}
			case "mismatch":
				e.Files = map[string]fileops.ArchiveFingerprint{"wrong": e.Files[file]}
			case "raw":
				changed.Compress = false
			default:
				e.SingleName = tc
			}
			if input, err := PrepareEncryptInput(t.Context(), changed); !errors.Is(err, fileops.ErrArchiveSelectionChanged) {
				if input != nil {
					_ = input.Close()
				}
				t.Fatalf("unsafe provider mapping accepted: %v", err)
			}
		})
	}
}
