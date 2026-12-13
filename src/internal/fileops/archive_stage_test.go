package fileops

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifiedStageRetainsExactlyExportedZIP(t *testing.T) {
	for _, name := range []string{"store", "deflate", "different-body", "different-plan"} {
		t.Run(name, func(t *testing.T) {
			input := archiveVector(t, name)
			stage, err := os.CreateTemp(t.TempDir(), "stage")
			if err != nil {
				t.Fatal(err)
			}
			defer stage.Close()
			var prefix ManifestPrefix
			defer prefix.Close()
			for rest := input; len(rest) != 0; {
				n := min(17, len(rest))
				b := prefix.Body(rest[:n])
				if _, err = stage.Write(b); err != nil {
					t.Fatal(err)
				}
				rest = rest[n:]
			}
			budget := NewZIPResourceBudget()
			verified, err := prefix.Verify(t.Context(), stage, budget)
			if name != "store" && name != "deflate" {
				if err == nil || verified != nil || budget.CurrentBytes() != 0 {
					t.Fatal("invalid inner data accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(stage.Name())
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(data, input[56:len(input)-309]) {
				t.Fatal("export is not precisely the original ZIP")
			}
			if _, err = zip.NewReader(bytes.NewReader(data), int64(len(data))); err != nil {
				t.Fatal(err)
			}
			if err = verified.Close(); err != nil || budget.CurrentBytes() != 0 {
				t.Fatal("held manifest charge", err)
			}
			if v, e := prefix.Verify(t.Context(), stage, budget); e == nil || v != nil {
				t.Fatal("stage verification replayed")
			}
		})
	}
}

func TestEncryptedArchiveOutputRetainsOnlyVerifiedZIPRange(t *testing.T) {
	for _, name := range []string{"store", "different-body", "multi-block"} {
		t.Run(name, func(t *testing.T) {
			budget := NewZIPResourceBudget()
			spool, err := CreateEncryptedSpool(t.Context(), EncryptedSpoolOptions{NearPath: filepath.Join(t.TempDir(), "target"), MaxPhysicalBytes: 2 << 20})
			if err != nil {
				t.Fatal(err)
			}
			defer spool.Close()
			var input, want []byte
			if name == "multi-block" {
				file := filepath.Join(t.TempDir(), "a")
				if err = os.WriteFile(file, bytes.Repeat([]byte("abc"), 91007), 0o600); err != nil {
					t.Fatal(err)
				}
				plan, _ := singleArchivePlan(t, []string{file}, false)
				var raw bytes.Buffer
				if err = plan.WriteToContext(t.Context(), &raw); err != nil {
					t.Fatal(err)
				}
				input = raw.Bytes()
				want = input[56 : len(input)-56-57]
			} else {
				input = archiveVector(t, name)
				want = input[56 : len(input)-309]
			}
			if _, err = spool.Write(input); err != nil {
				t.Fatal(err)
			}
			if err = spool.Seal(); err != nil {
				t.Fatal(err)
			}
			summary, err := spool.VerifyArchive(t.Context(), budget)
			if name == "different-body" {
				if err == nil {
					t.Fatal("invalid stream accepted")
				}
				if reader, e := spool.OpenReader(); e == nil || reader != nil {
					t.Fatal("failed archive re-exposed as raw")
				}
				return
			}
			if err != nil || summary.Files == 0 || spool.Length() != uint64(len(want)) || budget.CurrentBytes() != 0 {
				t.Fatal("wrong archive range", err)
			}
			for range 2 {
				reader, e := spool.OpenReader()
				if e != nil {
					t.Fatal(e)
				}
				got, e := io.ReadAll(reader)
				if e = errors.Join(e, reader.Close()); e != nil || !bytes.Equal(got, want) {
					t.Fatal("wrong ZIP bytes", e)
				}
			}
			// Even the encrypted manifest tail outside the exported range must
			// still be authenticated on the transport preflight pass.
			if name == "multi-block" {
				f := spool.File()
				stat, e := f.Stat()
				if e != nil {
					t.Fatal(e)
				}
				var trailer [1]byte
				if _, e = f.ReadAt(trailer[:], stat.Size()-1); e != nil {
					t.Fatal(e)
				}
				trailer[0] ^= 1
				if _, e = f.WriteAt(trailer[:], stat.Size()-1); e != nil {
					t.Fatal(e)
				}
				reader, e := spool.OpenReader()
				if e == nil {
					_, e = io.Copy(io.Discard, reader)
					_ = reader.Close()
				}
				if e == nil {
					t.Fatal("ignored final spool authentication failure")
				}
			}
		})
	}
}
