package volume

import (
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/legacyprogress"
	"context"
	"path/filepath"
	"slices"
	"testing"
)

type typedLegacyReporter struct {
	recordingReporter
	codes           []string
	verifyComplete  bool
	decryptComplete bool
}

func (r *typedLegacyReporter) ReportStatus(status legacyprogress.Status) {
	r.codes = append(r.codes, status.Code)
}

func (r *typedLegacyReporter) ReportProgress(fraction float32, detail legacyprogress.Detail) {
	if detail.Code != "PERCENT" {
		return
	}
	if fraction == 0.5 && detail.Text == "50.00% (verifying)" {
		r.verifyComplete = true
	}
	if fraction == 1 && detail.Text == "100.00%" {
		r.decryptComplete = true
	}
}

func TestLegacyVerifyFirstEmitsStructuredVerificationAndDecryption(t *testing.T) {
	const password = "progress-test"
	input := encryptRSVolume(t, []byte("two-pass progress fixture"), password)
	codecs, err := encoding.NewRSCodecs()
	if err != nil {
		t.Fatal(err)
	}
	reporter := &typedLegacyReporter{}
	err = Decrypt(context.Background(), &DecryptRequest{
		InputFile: input, OutputFile: filepath.Join(t.TempDir(), "output"),
		Password: []byte(password), VerifyFirst: true, Reporter: reporter, RSCodecs: codecs,
	})
	if err != nil {
		t.Fatal(err)
	}
	verify := slices.Index(reporter.codes, "VERIFYING_RATE")
	decrypt := slices.Index(reporter.codes, "DECRYPTING_RATE")
	if verify < 0 || decrypt <= verify || !reporter.verifyComplete || !reporter.decryptComplete {
		t.Fatalf("two-pass reporter lost a phase or completion: codes=%v verify=%t decrypt=%t", reporter.codes, reporter.verifyComplete, reporter.decryptComplete)
	}
}
