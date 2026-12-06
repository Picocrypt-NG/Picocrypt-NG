//go:build pcv3_ci_zip_trace

package pcv3resource

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
)

const traceZIPAdmission = true

// The two CLI extraction fixtures supply a separate inherited descriptor.
// Never write diagnostics to the public CLI streams or accept an output path.
var zipTraceOutput = sync.OnceValue(func() *os.File {
	if os.Getenv("PICOCRYPT_TEST_ZIP_FD") != "3" {
		return nil
	}
	return os.NewFile(3, "zip-admission-test")
})

func logZIPAdmission(s Snapshot, request, required uint64, err error) {
	out := zipTraceOutput()
	if out == nil {
		return
	}
	reason := "admitted"
	switch {
	case errors.Is(err, errWorkingMemoryInsufficient) && s.platformLowMemory:
		reason = "platform-low-memory"
	case errors.Is(err, errWorkingMemoryInsufficient):
		reason = "insufficient-headroom"
	case errors.Is(err, errWorkingMemoryUnknown):
		reason = "unverified-observation"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		reason = "cancelled"
	case err != nil:
		reason = "preflight-refused"
	}
	_, _ = fmt.Fprintf(out, "zip-admission decision=%s state=%d available_bytes=%d request_bytes=%d threshold_bytes=%d reserve_bytes=%d required_bytes=%d low_memory=%t\n",
		reason, s.state, s.effectiveAvailable, request, s.platformThreshold, s.codeOwnedReserve, required, s.platformLowMemory)
}

// TraceZIPPhase records a fixed phase label, without capturing stack frames or paths.
func TraceZIPPhase(phase string) {
	if out := zipTraceOutput(); out != nil {
		_, _ = fmt.Fprintf(out, "zip-phase %s\n", phase)
	}
}
