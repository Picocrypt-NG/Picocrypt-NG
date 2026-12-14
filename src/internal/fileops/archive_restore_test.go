package fileops

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Use the same private file from registry validation through extraction.
// Its owner must release metadata on every path including rejected extraction.
func verifiedExtractionInput(t *testing.T, vector string) (*os.File, *VerifiedArchive) {
	t.Helper()
	data := archiveVector(t, vector)
	f, err := os.CreateTemp(unpackTestTempDir(t), "source")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	var prefix ManifestPrefix
	if _, err = f.Write(prefix.Body(data)); err != nil {
		t.Fatal(err)
	}
	budget := NewZIPResourceBudget()
	v, err := prefix.Verify(t.Context(), f, budget)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := v.Close(); err != nil || budget.CurrentBytes() != 0 {
			t.Error("verified archive has a live reservation", err)
		}
	})
	return f, v
}

func TestVerifiedExtractionPreservesFractionalTimesAndChecksFinalDestination(t *testing.T) {
	for _, scenario := range []string{"normal", "platform-times", "copy", "unsupported-date", "changed-after-publication", "existing-directory", "readback-disabled"} {
		t.Run(scenario, func(t *testing.T) {
			vector := "store"
			stamp := time.Unix(981173107, 123456789)
			if scenario == "platform-times" {
				vector = "platform-store"
				stamp = time.Unix(981173107, archivePlatformFixtureNanos)
			}
			f, m := verifiedExtractionInput(t, vector)
			dir := unpackTestTempDir(t)
			canRestoreTime := nativeFileopsDescriptorTimesSupported(t, dir)
			out := filepath.Join(dir, "docs", "β.txt")
			if scenario == "copy" {
				original := unpackPublishFn
				t.Cleanup(func() { unpackPublishFn = original })
				unpackPublishFn = func(*os.File, *os.File, string, string, os.FileInfo) (bool, bool, error) {
					return false, false, errors.ErrUnsupported
				}
			}
			if scenario == "unsupported-date" {
				// Time is representable on the wire, beyond the range of
				// UnixNano used by several platform setters.
				m.entries[2].modified = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
			}
			if scenario == "existing-directory" {
				if err := os.Mkdir(filepath.Join(dir, "docs"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "changed-after-publication" {
				original := unpackDirectorySyncFn
				t.Cleanup(func() { unpackDirectorySyncFn = original })
				done := false
				unpackDirectorySyncFn = func(d *os.File) error {
					if !done {
						done = true
						if err := os.WriteFile(out, []byte("xyz"), 0o600); err != nil {
							t.Fatal(err)
						}
						if err := os.Chtimes(out, stamp, stamp); err != nil {
							t.Fatal(err)
						}
					}
					return original(d)
				}
			}
			opts := UnpackOptions{ZipFile: f, ExtractDir: dir, Manifest: m, VerifyRestored: scenario != "readback-disabled"}
			got := UnpackWithResult(opts)
			requireTimedUnpackPublished(t, dir, got)
			report := m.Summary()
			if report.PublishedFiles != 2 || !report.Extracted {
				t.Fatal("missing publication counts", report)
			}
			expected := ReadbackMatch
			if scenario == "changed-after-publication" {
				expected = ReadbackMismatch
			}
			if scenario == "readback-disabled" {
				expected = ReadbackNotRequested
			}
			if report.Readback != expected {
				t.Fatal("false readback", report)
			}
			body, err := os.ReadFile(out)
			if err != nil || !bytes.Equal(body, []byte(map[bool]string{true: "xyz", false: "abc"}[scenario == "changed-after-publication"])) {
				t.Fatal("lost published data", err)
			}
			if scenario == "unsupported-date" || scenario == "existing-directory" || !canRestoreTime {
				if report.MetadataDifferences < 1 {
					t.Fatal("silently lost metadata", report)
				}
			} else if runtime.GOOS == "linux" || scenario == "platform-times" {
				for _, item := range []string{"docs", "docs/empty", "docs/β.txt", "zero"} {
					info, err := os.Stat(filepath.Join(dir, item))
					if err != nil || !info.ModTime().Equal(stamp) {
						t.Fatal("timestamp differs", item, err)
					}
				}
				if report.MetadataDifferences != 0 {
					t.Fatal("spurious metadata warning", report)
				}
			}
			requireNoUnpackStages(t, dir)
		})
	}
}

func TestVerifiedArchiveChangedBeforeExtractionLeavesNoFiles(t *testing.T) {
	f, m := verifiedExtractionInput(t, "store")
	data := archiveVector(t, "different-body")
	if _, err := f.WriteAt(data[56:len(data)-309], 0); err != nil {
		t.Fatal(err)
	}
	dir := unpackTestTempDir(t)
	r := UnpackWithResult(UnpackOptions{ZipFile: f, ExtractDir: dir, Manifest: m})
	if r.State() != UnpackStateNotPublished {
		t.Fatal("published changed contents with correct CRC", r.State())
	}
	list, err := os.ReadDir(dir)
	if err != nil || len(list) != 0 {
		t.Fatal("private stage or visible member left behind", err)
	}
}

func TestVerifiedExtractionReportsOnlyTheCurrentAttempt(t *testing.T) {
	f, manifest := verifiedExtractionInput(t, "platform-store")
	first := unpackTestTempDir(t)
	result := UnpackWithResult(UnpackOptions{
		ZipFile: f, ExtractDir: first, Manifest: manifest,
		Cancel: func() bool { return manifest.Summary().PublishedFiles == 1 },
	})
	if !errors.Is(result, errZIPCancelled) || manifest.Summary().Extracted || manifest.Summary().PublishedFiles != 1 {
		t.Fatal("partial extraction did not report its one published file", result, manifest.Summary())
	}
	firstBody := filepath.Join(first, "docs", "β.txt")
	if got, err := os.ReadFile(firstBody); err != nil || string(got) != "abc" {
		t.Fatal("cancelled extraction lost its published file", err)
	}
	second := unpackTestTempDir(t)
	result = UnpackWithResult(UnpackOptions{ZipFile: f, ExtractDir: second, Manifest: manifest, VerifyRestored: true})
	requireTimedUnpackPublished(t, second, result)
	report := manifest.Summary()
	if !report.Extracted || report.PublishedFiles != 2 || report.Readback != ReadbackMatch {
		t.Fatal("retry included publication from a previous destination", report)
	}
}

func TestStrictReadbackNeedsVerifiedManifest(t *testing.T) {
	f, _ := verifiedExtractionInput(t, "store")
	dir := unpackTestTempDir(t)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	r := UnpackWithResult(UnpackOptions{ZipFile: f, ExtractDir: dir, VerifyRestored: true})
	if r.State() != UnpackStateNotPublished {
		t.Fatal("claimed mandatory readback of a legacy ZIP")
	}
}
