package volume

import (
	"Picocrypt-NG/internal/fileops"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

type archiveStreamTestSource struct {
	*bytes.Reader
	closeErr error
}

func (input archiveStreamTestSource) Close() error { return input.closeErr }

func TestArchiveStreamPreservesInputCloseFailureAfterConsumerStops(t *testing.T) {
	for _, closeErr := range []error{nil, errors.New("synthetic input close failure")} {
		data := bytes.Repeat([]byte("archive fixture"), 8192)
		path := filepath.Join(t.TempDir(), "member.txt")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		files := []string{path}
		identities, err := fileops.CaptureZIPInputs(files, nil)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := fileops.PlanArchive(t.Context(), fileops.ArchiveSelection{
			ZipOptions: fileops.ZipOptions{RootDir: filepath.Dir(path), Files: files, InputIdentities: identities, Budget: fileops.NewZIPResourceBudget()},
			Direct:     files,
			Source: &fileops.ZIPSequentialSource{Info: info, Open: func() (io.ReadCloser, error) {
				return archiveStreamTestSource{bytes.NewReader(data), closeErr}, nil
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = plan.Close() })
		stream := newArchiveStream(t.Context(), plan)
		t.Cleanup(func() { _ = stream.Close() })
		// Consume the framing and beginning of the member, then stop before
		// the producer can reach EOF and hand its result to a normal read.
		if _, err := io.ReadFull(stream, make([]byte, 128)); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(); !errors.Is(err, closeErr) {
			t.Fatalf("early close reported %v, want %v", err, closeErr)
		}
	}
}
