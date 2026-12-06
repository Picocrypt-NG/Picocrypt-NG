package legacyprogress

import "testing"

func TestRateKeepsDisplayedPrecisionAndClampsElapsedETA(t *testing.T) {
	for _, tc := range []struct {
		speed, displayed float64
		text             string
	}{
		{0.015, 0.01, "Decrypting at 0.01 MiB/s (ETA: 00:00:00)"},
		{0.125, 0.12, "Decrypting at 0.12 MiB/s (ETA: 00:00:00)"},
		{0.375, 0.38, "Decrypting at 0.38 MiB/s (ETA: 00:00:00)"},
		{2.675, 2.67, "Decrypting at 2.67 MiB/s (ETA: 00:00:00)"},
	} {
		got := Rate(Decrypting, tc.speed, -1)
		if got.Code != "DECRYPTING_RATE" || got.SpeedMiBPerSecond != tc.displayed || got.ETA != "00:00:00" || got.Text != tc.text {
			t.Errorf("speed %g -> %+v, want %g and %q", tc.speed, got, tc.displayed, tc.text)
		}
	}
}
