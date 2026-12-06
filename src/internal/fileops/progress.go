package fileops

import (
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/util"
	"time"
)

// TransferFunc receives counts and timing in one callback. When set it replaces
// the optional text Progress and Status callbacks for the same transfer.
type TransferFunc func(float32, legacyprogress.Detail, legacyprogress.Status)

func reportTransfer(transfer TransferFunc, progress ProgressFunc, status StatusFunc, phase legacyprogress.Phase,
	current, count int, done, total int64, start time.Time,
) {
	if transfer == nil && progress == nil {
		return
	}
	fraction, speed, eta := util.TransferStats(done, total, start)
	detail := legacyprogress.Items(current, count)
	if transfer != nil {
		transfer(fraction, detail, legacyprogress.Rate(phase, speed, eta))
		return
	}
	progress(fraction, detail.Text)
	if status != nil {
		status(legacyprogress.Rate(phase, speed, eta).Text)
	}
}
