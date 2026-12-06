//go:build !pcv3_ci_zip_trace

package pcv3resource

const traceZIPAdmission = false

func logZIPAdmission(Snapshot, uint64, uint64, error) {}

// TraceZIPPhase is compiled out of ordinary builds.
func TraceZIPPhase(string) {}
