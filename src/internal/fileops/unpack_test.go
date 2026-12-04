package fileops

import (
	"Picocrypt-NG/internal/util"
	"archive/zip"
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnpackPathTraversalPrevention verifies that zip files with "../" in
// filenames are rejected to prevent path traversal attacks.
func TestUnpackPathTraversalPrevention(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a malicious zip file with path traversal attempt
	maliciousZipPath := filepath.Join(tmpDir, "malicious.zip")
	createMaliciousZip(t, maliciousZipPath)

	// Attempt to unpack - should fail
	err := Unpack(UnpackOptions{
		ZipPath:    maliciousZipPath,
		ExtractDir: filepath.Join(tmpDir, "extracted"),
	})

	if err == nil {
		t.Fatal("Expected error for path traversal attempt, got nil")
	}

	expectedErr := "potentially malicious zip item path"
	if err.Error() != expectedErr {
		t.Errorf("Expected error %q, got %q", expectedErr, err.Error())
	}

	t.Logf("Path traversal correctly blocked: %v", err)
}

func TestUnpackRejectsWindowsTrimTraversalVariants(t *testing.T) {
	maliciousPaths := []string{
		".. /evil.txt",
		".. ./evil.txt",
		"safe/.. /evil.txt",
		`safe\.. \evil.txt`,
	}

	for _, malPath := range maliciousPaths {
		t.Run(malPath, func(t *testing.T) {
			tmpDir := t.TempDir()
			zipPath := filepath.Join(tmpDir, "test.zip")

			f, err := os.Create(zipPath)
			if err != nil {
				t.Fatalf("Create zip file: %v", err)
			}

			w := zip.NewWriter(f)
			fw, err := w.Create(malPath)
			if err != nil {
				t.Fatalf("Create entry %q: %v", malPath, err)
			}
			if _, err := fw.Write([]byte("test")); err != nil {
				t.Fatalf("Write entry: %v", err)
			}
			_ = w.Close()
			_ = f.Close()

			err = Unpack(UnpackOptions{
				ZipPath:    zipPath,
				ExtractDir: filepath.Join(tmpDir, "out"),
			})

			if err == nil || err.Error() != "potentially malicious zip item path" {
				t.Fatalf("malicious path %q produced err %v", malPath, err)
			}
		})
	}
}

func TestHasUnsafeWindowsTrimTraversalComponent(t *testing.T) {
	testCases := []struct {
		name string
		path string
		want bool
	}{
		{name: "Normal file", path: "safe/file.txt", want: false},
		{name: "Double dots in filename allowed", path: "safe/file..txt", want: false},
		{name: "Parent with trailing space", path: ".. /evil.txt", want: true},
		{name: "Parent with trailing dot", path: "../evil.txt", want: true},
		{name: "Parent with trailing dot and space", path: ".. ./evil.txt", want: true},
		{name: "Nested parent with trailing space", path: "safe/.. /evil.txt", want: true},
		{name: "Backslash separator variant", path: `safe\.. \evil.txt`, want: true},
		{name: "Single dot with trailing space", path: ". /evil.txt", want: true},
		{name: "Triple dot segment", path: ".../evil.txt", want: true},
		{name: "Triple dot with trailing space", path: "... /evil.txt", want: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := hasUnsafeWindowsTrimTraversalComponent(tc.path)
			if got != tc.want {
				t.Fatalf("hasUnsafeWindowsTrimTraversalComponent(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestUnpackRejectsWindowsTrimDotLikeVariants(t *testing.T) {
	maliciousPaths := []string{
		". /evil.txt",
		".../evil.txt",
		"... /evil.txt",
	}

	for _, malPath := range maliciousPaths {
		t.Run(malPath, func(t *testing.T) {
			tmpDir := t.TempDir()
			zipPath := filepath.Join(tmpDir, "dotlike.zip")

			f, err := os.Create(zipPath)
			if err != nil {
				t.Fatalf("Create zip file: %v", err)
			}

			w := zip.NewWriter(f)
			fw, err := w.Create(malPath)
			if err != nil {
				t.Fatalf("Create entry %q: %v", malPath, err)
			}
			if _, err := fw.Write([]byte("test")); err != nil {
				t.Fatalf("Write entry: %v", err)
			}
			_ = w.Close()
			_ = f.Close()

			err = Unpack(UnpackOptions{
				ZipPath:    zipPath,
				ExtractDir: filepath.Join(tmpDir, "out"),
			})

			if err == nil || !strings.Contains(err.Error(), "potentially malicious zip item path") {
				t.Fatalf("malicious path %q produced err %v", malPath, err)
			}
		})
	}
}

func TestUnpackAllowsHighlyCompressedFileBelowFloor(t *testing.T) {
	tmpDir := t.TempDir()
	// 768 KiB expands by more than 1000:1 but remains below the 1 MiB floor.
	data := bytes.Repeat([]byte("A"), 3*util.MiB/4)
	zipPath := requireHighlyCompressedZIPFixture(t, "unpack_high_ratio_below_floor.zip", "small.txt", data)

	extractDir := filepath.Join(tmpDir, "out")
	if err := Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	}); err != nil {
		t.Fatalf("Unpack failed below floor: %v", err)
	}

	content, err := os.ReadFile(filepath.Join(extractDir, "small.txt"))
	if err != nil {
		t.Fatalf("Read unpacked file: %v", err)
	}
	if !bytes.Equal(content, data) {
		t.Fatal("unpacked content mismatch")
	}
}

func TestUnpackRejectsHighlyCompressedFileAboveFloor(t *testing.T) {
	tmpDir := t.TempDir()
	// 2 MiB exceeds both the 1 MiB floor and the 1000:1 expansion limit.
	data := bytes.Repeat([]byte("A"), 2*util.MiB)
	zipPath := requireHighlyCompressedZIPFixture(t, "unpack_high_ratio_above_floor.zip", "bomb.txt", data)

	extractDir := filepath.Join(tmpDir, "out")
	err := Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})
	if err == nil {
		t.Fatal("expected decompression limit error")
	}
	if !strings.Contains(err.Error(), "decompression limit exceeded") {
		t.Fatalf("unexpected error: %v", err)
	}
	// Rejection must leave neither a published destination nor staged plaintext.
	requireEmptyExtractionDir(t, extractDir)
}

// These valid ZIPs were frozen with Python zipfile and zlib 1.3.2 at level 9.
// The payloads compress to 780 and 2050 bytes, respectively. Do not regenerate
// them with the Go encoder: compression changes must not change the policy cases.
func requireHighlyCompressedZIPFixture(t *testing.T, fixture, name string, want []byte) string {
	t.Helper()
	zipPath := filepath.Join("testdata", fixture)
	r, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatalf("Open high-ratio ZIP fixture: %v", err)
	}
	defer r.Close()
	if len(r.File) != 1 || r.File[0].Name != name {
		t.Fatalf("ZIP fixture must contain only %q", name)
	}
	f := r.File[0]
	if f.Method != zip.Deflate || f.UncompressedSize64 != uint64(len(want)) ||
		f.CompressedSize64 == 0 || f.UncompressedSize64 <= 1000*f.CompressedSize64 {
		t.Fatalf("invalid high-ratio ZIP fixture: method=%d, uncompressed=%d, compressed=%d",
			f.Method, f.UncompressedSize64, f.CompressedSize64)
	}
	entry, err := f.Open()
	if err != nil {
		t.Fatalf("Open ZIP fixture entry: %v", err)
	}
	defer entry.Close()
	got, err := io.ReadAll(entry)
	if err != nil {
		t.Fatalf("Read ZIP fixture and verify CRC: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("ZIP fixture content mismatch")
	}
	return zipPath
}

func TestUnpackRejectsArchiveWhenDeclaredSizeExceedsAvailableSpace(t *testing.T) {
	tmpDir := t.TempDir()
	zipPath := filepath.Join(tmpDir, "space-check.zip")
	data := []byte("payload requiring space")
	createDeflatedZipWithContent(t, zipPath, "payload.txt", data)

	err := Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: filepath.Join(tmpDir, "out"),
		AvailableSpace: func(path string) (int64, error) {
			return int64(len(data) - 1), nil
		},
	})
	if err == nil {
		t.Fatal("expected insufficient disk space error")
	}
	if !strings.Contains(err.Error(), "insufficient disk space") {
		t.Fatalf("unexpected error: %v", err)
	}
	requireEmptyExtractionDir(t, filepath.Join(tmpDir, "out"))
}

func TestUnpackSpaceProbeControlsPayloadAdmission(t *testing.T) {
	for _, tc := range []struct {
		name        string
		typed       bool
		unavailable bool
	}{
		{name: "unavailable_legacy", unavailable: true},
		{name: "unavailable_typed", typed: true, unavailable: true},
		{name: "exact_available_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			zipPath := filepath.Join(tmpDir, "space-check.zip")
			data := []byte("private payload")
			createDeflatedZipWithContent(t, zipPath, "nested/deeper/payload.txt", data)
			originalZIP, err := os.ReadFile(zipPath)
			if err != nil {
				t.Fatal(err)
			}
			extractDir := filepath.Join(tmpDir, "out")
			if err := os.Mkdir(extractDir, 0o700); err != nil {
				t.Fatal(err)
			}
			probeDirInfo, err := os.Stat(extractDir)
			if err != nil {
				t.Fatal(err)
			}
			archive, err := os.Open(zipPath)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			budget := NewZIPResourceBudget()
			prepared, err := PrepareZIPUnpack(archive, extractDir, ZIPReadOptions{Budget: budget})
			if err != nil {
				t.Fatal(err)
			}
			defer prepared.Close()
			payloadsOpened := 0
			prepared.state.reader.RegisterDecompressor(zip.Deflate, func(reader io.Reader) io.ReadCloser {
				payloadsOpened++
				return flate.NewReader(reader)
			})
			probeErr := errors.New("statfs unavailable")
			opts := UnpackOptions{
				ZipFile:    archive,
				ExtractDir: extractDir,
				Prepared:   prepared,
				Budget:     budget,
				AvailableSpace: func(path string) (int64, error) {
					probeInfo, err := os.Stat(path)
					if err != nil {
						t.Fatalf("inspect space probe directory %q: %v", path, err)
					}
					if !probeInfo.IsDir() || !os.SameFile(probeDirInfo, probeInfo) {
						t.Fatalf("space probe path = %q, want selected directory %q", path, extractDir)
					}
					if tc.unavailable {
						return 0, probeErr
					}
					return int64(len(data)), nil
				},
			}
			if tc.typed {
				result := UnpackWithResult(opts)
				if result.State() != UnpackStateNotPublished {
					t.Errorf("space refusal state = %v, want not-published", result.State())
				}
				err = result
			} else {
				err = Unpack(opts)
			}
			if tc.unavailable {
				if !errors.Is(err, probeErr) {
					t.Errorf("Unpack error = %v, want wrapped space-probe error", err)
				}
				if payloadsOpened != 0 {
					t.Errorf("space refusal opened %d entry payloads", payloadsOpened)
				}
				requireEmptyExtractionDir(t, extractDir)
			} else {
				if err != nil {
					t.Fatalf("Unpack at available-space limit: %v", err)
				}
				content, readErr := os.ReadFile(filepath.Join(extractDir, "nested", "deeper", "payload.txt"))
				if readErr != nil || !bytes.Equal(content, data) || payloadsOpened != 1 {
					t.Fatalf("valid extraction = %q, err %v, payloads opened %d; want %q and one open",
						content, readErr, payloadsOpened, data)
				}
			}
			if budget.CurrentBytes() != 0 {
				t.Error("Unpack retained archive workspace")
			}
			preservedZIP, readErr := os.ReadFile(zipPath)
			if readErr != nil || !bytes.Equal(preservedZIP, originalZIP) {
				t.Fatalf("Unpack changed the source archive: %v", readErr)
			}
		})
	}
}

func TestUnpackRejectsExistingDestinationBeforeDiskSpaceProbe(t *testing.T) {
	tmpDir := t.TempDir()
	zipPath := filepath.Join(tmpDir, "space-overwrite.zip")
	data := []byte("replacement payload")
	createDeflatedZipWithContent(t, zipPath, "payload.txt", data)

	extractDir := filepath.Join(tmpDir, "out")
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		t.Fatalf("Create extract dir: %v", err)
	}
	existingPath := filepath.Join(extractDir, "payload.txt")
	if err := os.WriteFile(existingPath, bytes.Repeat([]byte("x"), len(data)+8), 0o600); err != nil {
		t.Fatalf("Create existing file: %v", err)
	}

	probeCalled := false
	err := Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
		AvailableSpace: func(path string) (int64, error) {
			probeCalled = true
			return 0, nil
		},
	})
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("Unpack collision error = %v, want os.ErrExist", err)
	}
	if probeCalled {
		t.Fatal("disk-space probe ran after an existing-destination collision was already known")
	}

	content, err := os.ReadFile(existingPath)
	if err != nil {
		t.Fatalf("Read preserved file: %v", err)
	}
	want := bytes.Repeat([]byte("x"), len(data)+8)
	if !bytes.Equal(content, want) {
		t.Fatalf("existing destination changed: got %q, want %q", content, want)
	}
}

// TestUnpackNormalPaths verifies that normal paths work correctly
func TestUnpackNormalPaths(t *testing.T) {
	normalPaths := []string{
		"file.txt",
		"dir/file.txt",
		"dir/subdir/file.txt",
		"a.b.c/d.e.f/file.txt",
		// Files with double dots in name (NOT path traversal)
		"test..txt",
		"file..backup",
		"dir/file..copy.txt",
		"Исследования..копия.docx",
	}

	tmpDir := t.TempDir()
	zipPath := filepath.Join(tmpDir, "normal.zip")

	// Create zip with normal paths
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	for _, path := range normalPaths {
		fw, err := w.Create(path)
		if err != nil {
			t.Fatalf("Create entry %q: %v", path, err)
		}
		_, _ = fw.Write([]byte("test content"))
	}
	_ = w.Close()
	_ = f.Close()

	// Unpack should succeed
	extractDir := filepath.Join(tmpDir, "extracted")
	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})
	if err != nil {
		t.Fatalf("Unpack failed for normal paths: %v", err)
	}

	// Verify files were created
	for _, path := range normalPaths {
		fullPath := filepath.Join(extractDir, path)
		if _, err := os.Stat(fullPath); os.IsNotExist(err) {
			t.Errorf("Expected file %q to exist", fullPath)
		}
	}

	t.Log("Normal paths unpacked successfully")
}

func createDeflatedZipWithContent(t *testing.T, zipPath, name string, data []byte) {
	t.Helper()

	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	fw, err := w.Create(name)
	if err != nil {
		t.Fatalf("Create entry %q: %v", name, err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("Write entry: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close zip writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close zip file: %v", err)
	}
}

func TestUnpackAllowsSystemTempDirSymlinkPrefix(t *testing.T) {
	tmpDir := t.TempDir()
	root, parts := pathWalkStart(tmpDir)
	if len(parts) == 0 {
		t.Fatalf("temp directory has no path components: %s", tmpDir)
	}
	leadingInfo, err := os.Lstat(filepath.Join(root, parts[0]))
	if err != nil {
		t.Fatalf("stat leading temp directory component: %v", err)
	}
	if leadingInfo.Mode()&os.ModeSymlink == 0 {
		t.Skip("temp directory has no leading system symlink")
	}

	zipPath := filepath.Join(tmpDir, "normal.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	fw, err := w.Create("file.txt")
	if err != nil {
		t.Fatalf("Create entry: %v", err)
	}
	if _, err := fw.Write([]byte("test content")); err != nil {
		t.Fatalf("Write entry: %v", err)
	}
	_ = w.Close()
	_ = f.Close()

	extractDir := filepath.Join(tmpDir, "extracted")
	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})
	if err != nil {
		t.Fatalf("Expected symlinked temp dir prefix to be allowed, got %v", err)
	}

	if _, err := os.Stat(filepath.Join(extractDir, "file.txt")); err != nil {
		t.Fatalf("Expected extracted file to exist: %v", err)
	}
}

// TestUnpackCancellation verifies that unpack can be cancelled
func TestUnpackCancellation(t *testing.T) {
	tmpDir := t.TempDir()
	zipPath := filepath.Join(tmpDir, "test.zip")

	// Create zip with multiple files
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	for i := range 10 {
		fw, err := w.CreateHeader(&zip.FileHeader{
			Name:   filepath.Join("dir", "file"+string(rune('0'+i))+".txt"),
			Method: zip.Store,
		})
		if err != nil {
			t.Fatalf("Create entry: %v", err)
		}
		_, _ = fw.Write([]byte("test content for file"))
	}
	_ = w.Close()
	_ = f.Close()

	// Cancel after first file
	cancelAfter := 1
	cancelled := false
	count := 0

	extractDir := filepath.Join(tmpDir, "extracted")
	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
		Cancel: func() bool {
			count++
			if count > cancelAfter && !cancelled {
				cancelled = true
				return true
			}
			return false
		},
	})

	if err == nil {
		t.Fatal("Expected cancellation error, got nil")
	}

	if err.Error() != "operation cancelled" {
		t.Errorf("Expected 'operation cancelled' error, got: %v", err)
	}

	t.Logf("Unpack correctly cancelled: %v", err)
}

func TestUnpackRejectsPreexistingSymlinkDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	outsideDir := filepath.Join(tmpDir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("Create outside dir: %v", err)
	}

	extractDir := filepath.Join(tmpDir, "extract")
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		t.Fatalf("Create extract dir: %v", err)
	}

	linkPath := filepath.Join(extractDir, "escape")
	if err := os.Symlink(outsideDir, linkPath); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}

	zipPath := filepath.Join(tmpDir, "payload.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	fw, err := w.Create("escape/payload.txt")
	if err != nil {
		t.Fatalf("Create entry: %v", err)
	}
	if _, err := fw.Write([]byte("payload")); err != nil {
		t.Fatalf("Write entry: %v", err)
	}
	_ = w.Close()
	_ = f.Close()

	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})

	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Expected symlink rejection, got %v", err)
	}

	if _, err := os.Stat(filepath.Join(outsideDir, "payload.txt")); !os.IsNotExist(err) {
		t.Fatalf("Payload escaped extraction root")
	}
}

func TestUnpackRejectsParentSymlinkSwapBetweenValidationAndWrite(t *testing.T) {
	tmpDir := t.TempDir()
	outsideDir := filepath.Join(tmpDir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("Create outside dir: %v", err)
	}

	extractDir := filepath.Join(tmpDir, "extract")
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		t.Fatalf("Create extract dir: %v", err)
	}

	probeLink := filepath.Join(tmpDir, "symlink-probe")
	if err := os.Symlink(outsideDir, probeLink); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}

	zipPath := filepath.Join(tmpDir, "payload.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}
	w := zip.NewWriter(f)
	fw, err := w.Create("dir/payload.txt")
	if err != nil {
		t.Fatalf("Create entry: %v", err)
	}
	if _, err := fw.Write([]byte("payload")); err != nil {
		t.Fatalf("Write entry: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close zip writer: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close zip file: %v", err)
	}

	swapped := false
	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
		AvailableSpace: func(string) (int64, error) {
			if !swapped {
				swapped = true
				parent := filepath.Join(extractDir, "dir")
				if err := os.RemoveAll(parent); err != nil {
					t.Fatalf("Remove validated parent: %v", err)
				}
				if err := os.Symlink(outsideDir, parent); err != nil {
					t.Fatalf("Swap parent for symlink: %v", err)
				}
			}
			return 1 << 30, nil
		},
	})

	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Expected symlink rejection after parent swap, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "payload.txt")); !os.IsNotExist(err) {
		t.Fatalf("Payload escaped extraction root after parent swap")
	}
}

func TestUnpackRejectsSymlinkLeaf(t *testing.T) {
	tmpDir := t.TempDir()
	outsideFile := filepath.Join(tmpDir, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("outside"), 0o600); err != nil {
		t.Fatalf("Create outside file: %v", err)
	}

	extractDir := filepath.Join(tmpDir, "extract")
	if err := os.MkdirAll(extractDir, 0o700); err != nil {
		t.Fatalf("Create extract dir: %v", err)
	}

	leafPath := filepath.Join(extractDir, "leaf.txt")
	if err := os.Symlink(outsideFile, leafPath); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}

	zipPath := filepath.Join(tmpDir, "leaf.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	fw, err := w.Create("leaf.txt")
	if err != nil {
		t.Fatalf("Create entry: %v", err)
	}
	if _, err := fw.Write([]byte("replacement")); err != nil {
		t.Fatalf("Write entry: %v", err)
	}
	_ = w.Close()
	_ = f.Close()

	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})

	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Expected symlink rejection, got %v", err)
	}

	got, err := os.ReadFile(outsideFile)
	if err != nil {
		t.Fatalf("Read outside file: %v", err)
	}
	if string(got) != "outside" {
		t.Fatalf("Outside file was modified: %q", got)
	}
}

// TestUnpackSymlinkEscape pins SEC-03: an archive whose entries declare a
// symlinked intermediate directory component (a/b -> outside, immediately
// followed by a/b/evil) cannot write outside the extraction root via a
// TOCTOU symlink escape. This is a characterization test for the EXISTING
// defense in unpack.go (prepareExtractionPath per-component os.Lstat +
// os.ModeSymlink reject, plus the fact that Go's archive/zip materializes a
// symlink entry as a REGULAR FILE whose body is the target string and never
// realizes it as an OS symlink); no production code change is expected.
//
// RED-meaningful: if unpack.go realized in-archive symlink entries as real
// OS symlinks (or skipped the per-component Lstat reject), the a/b/evil entry
// would follow a/b -> outsideDir and land at outsideDir/evil, escaping the
// root. The assertions below (no outsideDir/evil + a non-nil rejection error)
// fail-closed and would catch any such regression.
func TestUnpackSymlinkEscape(t *testing.T) {
	tmpDir := t.TempDir()

	// Symlink-support probe: bail out cleanly on platforms (e.g. Windows
	// without privilege) where symlinks are unavailable, matching the
	// established skip pattern in the sibling extraction tests.
	probeLink := filepath.Join(tmpDir, "symlink-probe")
	if err := os.Symlink(tmpDir, probeLink); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}
	_ = os.Remove(probeLink)

	outsideDir := filepath.Join(tmpDir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("Create outside dir: %v", err)
	}

	zipPath := filepath.Join(tmpDir, "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)

	// Entry 1: "a/b" authored as a symlink entry whose body is outsideDir.
	// Go's archive/zip has no symlink type-flag; Unpack ignores the mode bits
	// and writes the body as a regular file, never realizing the symlink.
	h := &zip.FileHeader{Name: "a/b"}
	h.SetMode(os.ModeSymlink | 0o777)
	sw, err := w.CreateHeader(h)
	if err != nil {
		t.Fatalf("Create symlink entry: %v", err)
	}
	if _, err := sw.Write([]byte(outsideDir)); err != nil {
		t.Fatalf("Write symlink entry body: %v", err)
	}

	// Entry 2: "a/b/evil" — would escape to outsideDir/evil ONLY if a/b were
	// realized as a real symlink to outsideDir.
	ew, err := w.CreateHeader(&zip.FileHeader{Name: "a/b/evil", Method: zip.Store})
	if err != nil {
		t.Fatalf("Create escape entry: %v", err)
	}
	if _, err := ew.Write([]byte("pwned")); err != nil {
		t.Fatalf("Write escape entry body: %v", err)
	}
	_ = w.Close()
	_ = f.Close()

	extractDir := filepath.Join(tmpDir, "extract")
	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})

	// Primary security invariant: nothing was written outside the extraction
	// root. This is the assertion that proves the escape was blocked.
	if _, statErr := os.Stat(filepath.Join(outsideDir, "evil")); !os.IsNotExist(statErr) {
		t.Fatalf("Payload escaped extraction root via symlinked intermediate dir")
	}

	// Secondary invariant: extraction reports a rejection error rather than
	// silently succeeding. The a/b/evil entry forces a/b to be created as a
	// directory during the first-pass component walk, so the second pass'
	// CreateSecureNoSymlink for the a/b leaf entry hits the dir-collision
	// reject ("path exists as directory", file.go). The exact branch observed
	// at HEAD is the path-collision one; accept the symlink reject too so the
	// test stays robust if the materialization order ever shifts.
	if err == nil {
		t.Fatalf("Expected extraction to reject the symlinked-intermediate archive, got nil")
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "path exists") && !strings.Contains(msg, "symlink") {
		t.Fatalf("Expected a path-collision/symlink rejection, got %v", err)
	}
}

func TestUnpackRejectsSymlinkedExtractionRootAncestor(t *testing.T) {
	tmpDir := t.TempDir()
	outsideRoot := filepath.Join(tmpDir, "outside-root")
	if err := os.MkdirAll(outsideRoot, 0o700); err != nil {
		t.Fatalf("Create outside root: %v", err)
	}

	linkPath := filepath.Join(tmpDir, "link")
	if err := os.Symlink(outsideRoot, linkPath); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}

	extractDir := filepath.Join(linkPath, "extract")
	zipPath := filepath.Join(tmpDir, "root-ancestor.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}

	w := zip.NewWriter(f)
	fw, err := w.Create("payload.txt")
	if err != nil {
		t.Fatalf("Create entry: %v", err)
	}
	if _, err := fw.Write([]byte("payload")); err != nil {
		t.Fatalf("Write entry: %v", err)
	}
	_ = w.Close()
	_ = f.Close()

	err = Unpack(UnpackOptions{
		ZipPath:    zipPath,
		ExtractDir: extractDir,
	})

	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Expected symlink rejection, got %v", err)
	}

	if _, err := os.Stat(filepath.Join(outsideRoot, "extract", "payload.txt")); !os.IsNotExist(err) {
		t.Fatalf("Payload escaped extraction root through symlinked ancestor")
	}
}

func TestWalkExtractionRootAllowsTrustedLeadingSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	realRoot := filepath.Join(tmpDir, "real-root")
	if err := os.MkdirAll(realRoot, 0o700); err != nil {
		t.Fatalf("Create real root: %v", err)
	}

	aliasRoot := filepath.Join(tmpDir, "alias-root")
	if err := os.Symlink(realRoot, aliasRoot); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}

	got, err := walkExtractionRoot(tmpDir, []string{"alias-root", "extract"}, true, true)
	if err != nil {
		t.Fatalf("Expected trusted leading symlink to be allowed, got %v", err)
	}

	want := filepath.Join(realRoot, "extract")
	resolvedWant, err := filepath.EvalSymlinks(want)
	if err != nil {
		t.Fatalf("Resolve expected extraction root: %v", err)
	}
	if got != resolvedWant {
		t.Fatalf("Expected resolved extraction root %q, got %q", resolvedWant, got)
	}

	info, err := os.Stat(want)
	if err != nil {
		t.Fatalf("Stat resolved extraction root: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("Resolved extraction root is not a directory: %s", want)
	}
}

func TestWalkExtractionRootRejectsNestedSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	parent := filepath.Join(tmpDir, "parent")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		t.Fatalf("Create parent dir: %v", err)
	}

	outsideRoot := filepath.Join(tmpDir, "outside-root")
	if err := os.MkdirAll(outsideRoot, 0o700); err != nil {
		t.Fatalf("Create outside root: %v", err)
	}

	linkPath := filepath.Join(parent, "escape")
	if err := os.Symlink(outsideRoot, linkPath); err != nil {
		t.Skipf("Symlinks unavailable on this platform: %v", err)
	}

	got, err := walkExtractionRoot(tmpDir, []string{"parent", "escape", "extract"}, true, true)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("Expected nested symlink rejection, got path %q err %v", got, err)
	}

	if _, statErr := os.Stat(filepath.Join(outsideRoot, "extract")); !os.IsNotExist(statErr) {
		t.Fatalf("Nested symlink unexpectedly allowed extraction outside trusted root")
	}
}

// createMaliciousZip creates a zip file with a path traversal attempt
func createMaliciousZip(t *testing.T, path string) {
	t.Helper()

	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("Create zip file: %v", err)
	}
	defer func() { _ = f.Close() }()

	w := zip.NewWriter(f)
	defer func() { _ = w.Close() }()

	// Create a file with path traversal in name
	fw, err := w.Create("../escape.txt")
	if err != nil {
		t.Fatalf("Create malicious entry: %v", err)
	}
	_, _ = fw.Write([]byte("malicious content"))
}
