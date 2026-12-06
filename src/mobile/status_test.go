package mobile

import (
	"Picocrypt-NG/internal/legacyprogress"
	"math"
	"testing"
)

// Android resource lookup keys are stable across desktop copy changes.
func TestLegacyReporterPreservesAndroidStatusCodes(t *testing.T) {
	id := StartOperation()
	t.Cleanup(func() { cleanupOperation(id) })
	reporter := &androidProgressReporter{opID: id}
	tests := []struct {
		status legacyprogress.Status
		code   string
	}{
		{legacyprogress.Starting.Status(), "STARTING"},
		{legacyprogress.Completed.Status(), "COMPLETED"},
		{legacyprogress.CompletedUnverified.Status(), "COMPLETED_UNVERIFIED"},
		{legacyprogress.Cancelled.Status(), "CANCELLED"},
		{legacyprogress.Error.Status(), "ERROR"},
		{legacyprogress.CompressingFiles.Status(), "COMPRESSING_FILES"},
		{legacyprogress.GeneratingValues.Status(), "GENERATING_VALUES"},
		{legacyprogress.DerivingKey.Status(), "DERIVING_KEY"},
		{legacyprogress.ReadingKeyfiles.Status(), "READING_KEYFILES"},
		{legacyprogress.CalculatingValues.Status(), "CALCULATING_VALUES"},
		{legacyprogress.WritingValues.Status(), "WRITING_VALUES"},
		{legacyprogress.Splitting.Status(), "SPLITTING"},
		{legacyprogress.RecombiningChunks.Status(), "RECOMBINING_CHUNKS"},
		{legacyprogress.ReadingValues.Status(), "READING_VALUES"},
		{legacyprogress.DuplicateKeyfilesWarning.Status(), "DUPLICATE_KEYFILES_WARNING"},
		{legacyprogress.VerifyingIntegrity.Status(), "VERIFYING_INTEGRITY"},
		{legacyprogress.MACVerificationFailedContinuing.Status(), "MAC_VERIFICATION_FAILED_CONTINUING"},
		{legacyprogress.RepairingVerifying.Status(), "REPAIRING_VERIFYING"},
		{legacyprogress.IntegrityVerifiedDecrypting.Status(), "INTEGRITY_VERIFIED_DECRYPTING"},
		{legacyprogress.ComparingValues.Status(), "COMPARING_VALUES"},
		{legacyprogress.Unzipping.Status(), "UNZIPPING"},
		{legacyprogress.AddingPlausibleDeniability.Status(), "ADDING_PLAUSIBLE_DENIABILITY"},
		{legacyprogress.RemovingDeniabilityProtection.Status(), "REMOVING_DENIABILITY_PROTECTION"},
		{legacyprogress.Rate(legacyprogress.Compressing, 12.34, 3723), "COMPRESSING_RATE"},
		{legacyprogress.Rate(legacyprogress.Encrypting, 12.34, 3723), "ENCRYPTING_RATE"},
		{legacyprogress.Rate(legacyprogress.SplittingRate, 12.34, 3723), "SPLITTING_RATE"},
		{legacyprogress.Rate(legacyprogress.Recombining, 12.34, 3723), "RECOMBINING_RATE"},
		{legacyprogress.Rate(legacyprogress.Verifying, 12.34, 3723), "VERIFYING_RATE"},
		{legacyprogress.Rate(legacyprogress.Decrypting, 12.34, 3723), "DECRYPTING_RATE"},
		{legacyprogress.Rate(legacyprogress.Repairing, 12.34, 3723), "REPAIRING_RATE"},
		{legacyprogress.Rate(legacyprogress.Unpacking, 12.34, 3723), "UNPACKING_RATE"},
		{legacyprogress.Rate(legacyprogress.AddingDeniability, 12.34, 3723), "ADDING_DENIABILITY_RATE"},
		{legacyprogress.Rate(legacyprogress.RemovingDeniability, 12.34, 3723), "REMOVING_DENIABILITY_RATE"},
	}
	for _, tc := range tests {
		reporter.ReportStatus(tc.status)
		result, err := GetProgress(id)
		if err != nil {
			t.Fatal(err)
		}
		if result.StatusCode != tc.code {
			t.Errorf("status %q reported code %q, want %q", result.Status, result.StatusCode, tc.code)
		}
	}
	for _, speed := range []float64{-1, math.NaN(), math.Inf(1)} {
		reporter.ReportStatus(legacyprogress.Rate(legacyprogress.Verifying, speed, 20))
		result, err := GetProgress(id)
		if err != nil {
			t.Fatal(err)
		}
		if result.StatusCode != "UNKNOWN" || result.StatusETA != "" || result.StatusSpeedMiBPerSecond != 0 {
			t.Fatal("invalid speed reached the localized progress renderer")
		}
	}
}
