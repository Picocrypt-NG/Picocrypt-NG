//go:build linux || (darwin && cgo)

package volume

import (
	"Picocrypt-NG/internal/dircustody/dircustodytest"
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyAutoUnzipInSharedOutputDirectory(t *testing.T) {
	base := dircustodytest.TempDir(t)
	archive := filepath.Join(base, "fixture.zip")
	payload := []byte("verified payload")
	createStoredZipEntryForVolumeTest(t, archive, "payload.txt", payload)
	zipBytes, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	input, ciphertext := encryptSafetyFixture(t, base, "source", zipBytes)
	malformedZIP := []byte("PK\x03\x04truncated archive")
	malformedInput, malformedCiphertext := encryptSafetyFixture(t, base, "malformed", malformedZIP)
	for _, test := range []struct {
		name, output                    string
		same, occupied, late, malformed bool
	}{
		{name: "distinct archive", output: "archive.zip"},
		{name: "same level", output: "archive.zip", same: true},
		{name: "same level without system temp", output: "archive.zip", same: true},
		{name: "existing distinct archive", output: "archive.zip", occupied: true},
		{name: "existing same level archive", output: "archive.zip", same: true, occupied: true},
		{name: "reserved archive name", output: "payload.txt", same: true},
		{name: "occupied during recovery", output: "payload.txt", same: true, late: true},
		{name: "recover malformed distinct archive", output: "archive.zip", malformed: true},
		{name: "recover malformed same level archive", output: "archive.zip", same: true, malformed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "same level without system temp" {
				t.Setenv("TMPDIR", filepath.Join(base, "missing-temp-directory"))
			}
			volume, encryptedBytes := input, ciphertext
			if test.malformed {
				volume, encryptedBytes = malformedInput, malformedCiphertext
			}
			shared := filepath.Join(base, test.name)
			if err := os.Mkdir(shared, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(shared, 0o770); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(shared, test.output)
			previous := []byte("previous file")
			if test.occupied {
				if err := os.WriteFile(target, previous, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			extracting := false
			reporter := &pcv3DispatchReporter{onStatus: func(status string) {
				if status != "Unzipping..." {
					return
				}
				extracting = true
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("archive at start of extraction = %v; want absent", err)
				}
				if test.late {
					if err := os.WriteFile(target, previous, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}}
			err := Decrypt(t.Context(), &DecryptRequest{
				InputFile: volume, OutputFile: target, Password: []byte("output-safety-password"),
				RSCodecs: newRSCodecsT(t), AutoUnzip: true, SameLevel: test.same, Reporter: reporter,
			})
			assertFileBytes(t, volume, encryptedBytes)
			if extracting == test.occupied {
				t.Fatalf("extraction started = %v, occupied = %v", extracting, test.occupied)
			}
			switch {
			case test.malformed:
				if !errors.Is(err, zip.ErrFormat) {
					t.Fatalf("malformed archive = %v; want ZIP format error", err)
				}
				assertFileBytes(t, target, malformedZIP)
			case test.occupied:
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("occupied archive = %v; want existing destination refusal", err)
				}
				assertFileBytes(t, target, previous)
				entries, err := os.ReadDir(shared)
				if err != nil || len(entries) != 1 {
					t.Fatalf("occupied archive left entries %v, error %v", entries, err)
				}
			case test.output == "payload.txt":
				if !errors.Is(err, os.ErrExist) {
					t.Fatalf("reserved archive entry = %v; want collision", err)
				}
				if test.late {
					assertFileBytes(t, target, previous)
				} else {
					assertFileBytes(t, target, zipBytes)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("archive after extraction = %v; want absent", err)
				}
				output := shared
				if !test.same {
					output = filepath.Join(shared, "archive")
				}
				assertFileBytes(t, filepath.Join(output, "payload.txt"), payload)
			}
		})
	}
}
