package fileops

import (
	"archive/zip"
	"bytes"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// Use the actual Go ZIP writer at the count boundary. There is no need to
// create 65,535 directories on disk to exercise the directory end records.
func TestManifestZIP64MemberCount(t *testing.T) {
	var raw bytes.Buffer
	w := zip.NewWriter(&raw)
	var layout archiveLayout
	for i := range math.MaxUint16 {
		name := strconv.Itoa(i) + "/"
		if _, err := w.CreateHeader(&zip.FileHeader{Name: name}); err != nil {
			t.Fatal(err)
		}
		if err := layout.add(len(name), 0, 0, 0, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := layout.checkEnd(bytes.NewReader(raw.Bytes()), int64(raw.Len())); err != nil {
		t.Fatal("central directory count", err)
	}
	if !layout.wide {
		t.Fatal("ZIP64 missing")
	}
}

func TestManifestHighlyCompressibleInputRemainsReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zeros")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(16 << 20); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	plan, budget := singleArchivePlan(t, []string{path}, true)
	var out bytes.Buffer
	if err = plan.WriteToContext(t.Context(), &out); err != nil {
		t.Fatal(err)
	}
	if err = plan.Close(); err != nil {
		t.Fatal(err)
	}
	v, err := VerifyArchive(t.Context(), bytes.NewReader(out.Bytes()), int64(out.Len()), budget)
	if err != nil {
		t.Fatal(err)
	}
	if v.Summary().UnpackedBytes != 16<<20 || out.Len() >= 1<<20 {
		t.Fatal("wrong size or compression disabled")
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
}

func singleArchivePlan(t *testing.T, files []string, deflate bool) (*ArchivePlan, *ZIPResourceBudget) {
	t.Helper()
	budget := NewZIPResourceBudget()
	ids, err := CaptureZIPInputs(files, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanArchive(t.Context(), ArchiveSelection{ZipOptions: ZipOptions{
		RootDir: filepath.Dir(files[0]), Files: files, InputIdentities: ids, Compress: deflate, Budget: budget,
	}, Direct: files})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := plan.Close(); err != nil {
			t.Error(err)
		}
	})
	return plan, budget
}

type archiveFinalFault struct{ once bool }

func (r *archiveFinalFault) Read(b []byte) (int, error) {
	if r.once {
		return 0, io.EOF
	}
	r.once = true
	return copy(b, "abc"), io.ErrClosedPipe
}

func TestArchivePlanRejectsTrailingProviderError(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := CaptureZIPInput(source, false)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanArchive(t.Context(), ArchiveSelection{ZipOptions: ZipOptions{
		RootDir: filepath.Dir(source), Files: []string{source}, InputIdentities: []ZIPInputIdentity{id}, Compress: true, Budget: NewZIPResourceBudget(),
	}, Source: &ZIPSequentialSource{Info: id.info, Open: func() (io.ReadCloser, error) { return io.NopCloser(&archiveFinalFault{}), nil }}})
	if err != nil {
		t.Fatal(err)
	}
	defer plan.Close()
	if err = plan.WriteToContext(t.Context(), io.Discard); err == nil {
		t.Fatal("last-byte provider error lost")
	}
}
