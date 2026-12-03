package fileops

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUnpackExclusiveCopyChecksHeldDestinationSpace(t *testing.T) {
	payload := []byte("verified staged contents")
	probeFailure := errors.New("injected destination space probe failure")
	for _, row := range []struct {
		name        string
		probeErr    error
		wantMessage string
	}{
		{name: "insufficient space", wantMessage: "insufficient disk space for extraction output"},
		{name: "probe failure", probeErr: probeFailure, wantMessage: "check available disk space for extraction output"},
	} {
		t.Run(row.name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "archive.zip")
			createStoredZipForUnpackStagingTest(t, archive, "nested/payload.txt", payload)
			out := t.TempDir()
			destination := filepath.Join(out, "nested")
			if err := os.Mkdir(destination, 0o700); err != nil {
				t.Fatal(err)
			}
			expected, err := os.Stat(destination)
			if err != nil {
				t.Fatal(err)
			}

			publish, probe := unpackPublishFn, unpackProbeCopySpace
			t.Cleanup(func() { unpackPublishFn, unpackProbeCopySpace = publish, probe })
			unpackPublishFn = func(*os.File, *os.File, string, string, os.FileInfo) (bool, bool, error) {
				return false, false, errors.ErrUnsupported
			}
			probed := false
			unpackProbeCopySpace = func(directory *os.File) (int64, error) {
				probed = true
				info, err := directory.Stat()
				if err != nil || !os.SameFile(info, expected) {
					t.Fatalf("destination probe received the wrong directory handle: %v", err)
				}
				return int64(len(payload) - 1), row.probeErr
			}

			result := UnpackWithResult(UnpackOptions{
				ZipPath: archive, ExtractDir: out,
				AvailableSpace: func(string) (int64, error) { return int64(len(payload)), nil },
			})
			if !probed {
				t.Error("exclusive copy did not check the destination after staging")
			}
			requireUnpackState(t, result, UnpackStateNotPublished)
			if cause := errors.Unwrap(result); cause == nil || !strings.Contains(cause.Error(), row.wantMessage) {
				t.Fatalf("extract error = %v, want %q", cause, row.wantMessage)
			}
			if row.probeErr != nil && !errors.Is(result, row.probeErr) {
				t.Fatalf("extract lost the destination probe failure: %v", result)
			}
			requireEmptyExtractionDir(t, destination)
			requireNoUnpackStages(t, out)
		})
	}
}

func TestUnpackExclusiveCopyReportsUnconfirmedRemoval(t *testing.T) {
	payload := []byte("verified staged contents")
	copyFailure := errors.New("injected copy failure")
	for _, remove := range []bool{false, true} {
		name := "removal not confirmed"
		if remove {
			name = "removal confirmed"
		}
		t.Run(name, func(t *testing.T) {
			archive := filepath.Join(unpackTestTempDir(t), "archive.zip")
			createStoredZipForUnpackStagingTest(t, archive, "payload.txt", payload)
			out := unpackTestTempDir(t)
			destination := filepath.Join(out, "payload.txt")

			publish, copyData, removeTarget := unpackPublishFn, unpackCopyFn, unpackRemoveCopyTargetFn
			t.Cleanup(func() {
				unpackPublishFn, unpackCopyFn, unpackRemoveCopyTargetFn = publish, copyData, removeTarget
			})
			unpackPublishFn = func(*os.File, *os.File, string, string, os.FileInfo) (bool, bool, error) {
				return false, false, errors.ErrUnsupported
			}
			unpackCopyFn = func(dst io.Writer, src io.Reader) (int64, error) {
				n, err := io.CopyN(dst, src, 1)
				if err != nil {
					return n, err
				}
				return n, copyFailure
			}
			unpackRemoveCopyTargetFn = func(target *os.File) error {
				if !remove {
					return nil
				}
				if runtime.GOOS == "windows" {
					return removeTarget(target)
				}
				return os.Remove(destination)
			}

			result := UnpackWithResult(UnpackOptions{ZipPath: archive, ExtractDir: out})
			if !errors.Is(result, copyFailure) {
				t.Fatalf("extract lost the copy failure: %v", result)
			}
			remainsMessage := "incomplete extraction output may remain at " + destination
			hasRemainsWarning := strings.Contains(errors.Unwrap(result).Error(), remainsMessage)
			if remove {
				requireUnpackState(t, result, UnpackStateNotPublished)
				if hasRemainsWarning {
					t.Fatalf("extract reported residue after confirmed removal: %v", errors.Unwrap(result))
				}
				requireEmptyExtractionDir(t, out)
			} else {
				requireUnpackState(t, result, UnpackStatePublicationIndeterminate)
				if !hasRemainsWarning {
					t.Fatalf("unconfirmed removal missing path warning: %v", errors.Unwrap(result))
				}
				requireUnpackFileBytes(t, destination, payload[:1])
			}
		})
	}
}
