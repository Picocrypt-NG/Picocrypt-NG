package mobile

import (
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/volume"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestAndroidLegacyTransferPreservesNumericFieldsAndCompatibilityText(t *testing.T) {
	id := StartOperation()
	t.Cleanup(func() { cleanupOperation(id) })
	reporter := &androidProgressReporter{opID: id}
	var sink legacyprogress.Reporter = reporter
	sink.ReportStatus(legacyprogress.Rate(legacyprogress.Decrypting, 12.34, 360000+59*60+59))
	sink.ReportProgress(0.75, legacyprogress.Items(3, 10))
	got, err := GetProgress(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != "DECRYPTING_RATE" || got.StatusSpeedMiBPerSecond != 12.34 || got.StatusETA != "100:59:59" || got.Status != "Decrypting at 12.34 MiB/s (ETA: 100:59:59)" ||
		got.Progress != 0.75 || got.InfoCode != "ITEM_COUNT" || got.InfoCurrent != 3 || got.InfoTotal != 10 || got.Info != "3/10" {
		t.Fatalf("mobile transfer fields = %+v", got)
	}
	ctx := volume.NewDecryptContext(context.Background(), &volume.DecryptRequest{Reporter: reporter})
	ctx.SetStatus("arbitrary diagnostic")
	ctx.UpdateProgress(0.5, "arbitrary detail")
	got, err = GetProgress(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != "UNKNOWN" || got.Status != "arbitrary diagnostic" || got.InfoCode != "UNKNOWN" || got.Info != "arbitrary detail" || got.StatusETA != "" || got.InfoCurrent != 0 {
		t.Fatalf("unstructured text inherited stale typed fields: %+v", got)
	}
}

func TestPreparedArchiveReportsActualItemCountsToAndroid(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "plain")
	if err := os.WriteFile(input, []byte("archive input"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := StartOperation()
	t.Cleanup(func() { cleanupOperation(id) })
	archive, err := volume.PrepareEncryptInput(context.Background(), volume.EncryptInputRequest{
		InputFile: input, InputFiles: []string{input}, OutputFile: filepath.Join(dir, "archive.pcv"), Compress: true,
		Reporter: &androidProgressReporter{opID: id},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := GetProgress(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.StatusCode != "COMPRESSING_RATE" || got.StatusETA == "" || got.StatusSpeedMiBPerSecond < 0 ||
		got.InfoCode != "ITEM_COUNT" || got.InfoCurrent != 1 || got.InfoTotal != 1 || got.Info != "1/1" || got.Progress != 1 {
		t.Fatalf("archive progress did not reach gomobile getters: %+v", got)
	}
}
