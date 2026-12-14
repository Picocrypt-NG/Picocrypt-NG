package fileops

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func requireTimedUnpackPublished(t *testing.T, out string, result UnpackResult) {
	t.Helper()
	if !nativeFileopsDirectorySyncSupported(t, out) {
		requireUnpackState(t, result, UnpackStatePublishedDurabilityUncertain)
		if errors.Is(result, ErrUnpackCleanupIncomplete) {
			t.Fatal("extraction left unconfirmed cleanup")
		}
		return
	}
	requireUnpackState(t, result, UnpackStatePublishedDurable)
	if err := errors.Unwrap(result); err != nil {
		t.Fatal(err)
	}
}

func TestUnpackPCV3MissingAndInvalidZIPDates(t *testing.T) {
	var data bytes.Buffer
	writer := zip.NewWriter(&data)
	// DOS-only entries can have no timestamp or an impossible calendar date.
	for _, header := range []zip.FileHeader{
		{Name: "missing"},
		{Name: "invalid", ModifiedDate: (2001-1980)<<9 | 2<<5 | 29},
		{Name: "valid", ModifiedDate: (2001-1980)<<9 | 2<<5 | 3},
	} {
		if _, err := writer.CreateHeader(&header); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(unpackTestTempDir(t), "archive.zip")
	if err := os.WriteFile(archive, data.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out := unpackTestTempDir(t)
	before := time.Now().Add(-time.Minute)
	canRestoreTime := nativeFileopsDescriptorTimesSupported(t, out)
	result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
	requireTimedUnpackPublished(t, out, result)
	for _, name := range []string{"missing", "invalid", "valid"} {
		info, err := os.Stat(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "valid" && canRestoreTime {
			if !info.ModTime().Equal(time.Date(2001, 2, 3, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("valid DOS-only mtime = %v", info.ModTime())
			}
		} else if info.ModTime().Before(before) {
			t.Errorf("%s timestamp produced a synthetic mtime = %v", name, info.ModTime())
		}
	}
}

func TestUnpackFileModificationTime(t *testing.T) {
	base := unpackTestTempDir(t)
	source := filepath.Join(base, "payload.txt")
	payload := []byte("archived contents")
	if err := os.WriteFile(source, payload, 0o700); err != nil {
		t.Fatal(err)
	}
	// An odd second distinguishes the ZIP extended timestamp from DOS time.
	modified := time.Date(2001, 2, 3, 4, 5, 7, 0, time.UTC)
	if err := os.Chtimes(source, modified, modified); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(base, "archive.zip")
	if err := CreateZip(ZipOptions{
		Files: []string{source}, RootDir: base, OutputPath: archive, Compress: true,
		EntryNames: map[string]string{source: "nested/payload.txt"},
	}); err != nil {
		t.Fatal(err)
	}

	forceCopy := func(t *testing.T) {
		publish := unpackPublishFn
		t.Cleanup(func() { unpackPublishFn = publish })
		unpackPublishFn = func(*os.File, *os.File, string, string, os.FileInfo) (bool, bool, error) {
			return false, false, errors.ErrUnsupported
		}
	}
	checkTime := func(t *testing.T, path string, want time.Time) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 != 0 {
			t.Errorf("restored executable permissions: %v", info.Mode())
		}
		if !info.ModTime().Equal(want) {
			t.Errorf("%s mtime = %v, want %v", path, info.ModTime(), want)
		}
	}
	for _, row := range []struct {
		name              string
		legacy, forceCopy bool
	}{
		{name: "PCV3"},
		{name: "PCV3 exclusive copy", forceCopy: true},
		{name: "legacy keeps extraction time", legacy: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			if row.forceCopy {
				forceCopy(t)
			}
			out := unpackTestTempDir(t)
			before := time.Now().Add(-time.Minute)
			canRestoreTime := nativeFileopsDescriptorTimesSupported(t, out)
			opts := UnpackOptions{ZipPath: archive, ExtractDir: out}
			if row.legacy {
				if err := Unpack(opts); err != nil {
					t.Fatal(err)
				}
			} else {
				requireTimedUnpackPublished(t, out, UnpackWithResult(opts))
			}
			target := filepath.Join(out, "nested", "payload.txt")
			requireUnpackFileBytes(t, target, payload)
			requireNoUnpackStages(t, out)
			if row.legacy {
				info, err := os.Stat(target)
				if err != nil {
					t.Fatal(err)
				}
				if info.ModTime().Equal(modified) {
					t.Error("legacy extraction unexpectedly restored archived time")
				}
			} else if !canRestoreTime {
				info, err := os.Stat(target)
				if err != nil || info.ModTime().Before(before) {
					t.Fatal("extraction did not retain its time on an unsupported platform", err)
				}
			} else {
				checkTime(t, target, modified)
			}
		})
	}

	t.Run("exclusive copy cannot change another file at the same name", func(t *testing.T) {
		forceCopy(t)
		out := unpackTestTempDir(t)
		target := filepath.Join(out, "nested", "payload.txt")
		moved := filepath.Join(out, "moved.txt")
		foreignTime := modified.Add(24 * time.Hour)
		copyData := unpackCopyFn
		t.Cleanup(func() { unpackCopyFn = copyData })
		var renameErr error
		unpackCopyFn = func(dst io.Writer, src io.Reader) (int64, error) {
			n, err := copyData(dst, src)
			if err != nil {
				return n, err
			}
			renameErr = os.Rename(target, moved)
			if renameErr == nil {
				err = os.WriteFile(target, []byte("foreign"), 0o600)
				if err == nil {
					err = os.Chtimes(target, foreignTime, foreignTime)
				}
			}
			return n, err
		}
		result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
		if windowsPreventedOpenHandleRename(renameErr) {
			requireTimedUnpackPublished(t, out, result)
			moved = target
		} else {
			if renameErr != nil {
				t.Fatal(renameErr)
			}
			requireUnpackState(t, result, UnpackStatePublicationIndeterminate)
			if !errors.Is(result, ErrUnpackCleanupIncomplete) {
				t.Fatal("changed output name lost its cleanup warning")
			}
			requireUnpackFileBytes(t, target, []byte("foreign"))
			checkTime(t, target, foreignTime)
		}
		requireUnpackFileBytes(t, moved, payload)
		checkTime(t, moved, modified)
		requireNoUnpackStages(t, out)
	})
}
