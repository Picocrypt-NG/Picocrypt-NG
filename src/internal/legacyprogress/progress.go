// Package legacyprogress carries operation progress across native frontends.
package legacyprogress

import (
	"Picocrypt-NG/internal/util"
	"fmt"
	"math"
	"strconv"
)

// Reporter receives structured values alongside the compatibility strings.
type Reporter interface {
	ReportStatus(Status)
	ReportProgress(float32, Detail)
}

type Phase uint8

const (
	Starting Phase = iota + 1
	Completed
	CompletedUnverified
	Cancelled
	Error
	CompressingFiles
	GeneratingValues
	DerivingKey
	ReadingKeyfiles
	CalculatingValues
	WritingValues
	Splitting
	RecombiningChunks
	ReadingValues
	DuplicateKeyfilesWarning
	VerifyingIntegrity
	MACVerificationFailedContinuing
	RepairingVerifying
	IntegrityVerifiedDecrypting
	ComparingValues
	Unzipping
	AddingPlausibleDeniability
	RemovingDeniabilityProtection
	Compressing
	Encrypting
	SplittingRate
	Recombining
	Verifying
	Decrypting
	Repairing
	Unpacking
	AddingDeniability
	RemovingDeniability
)

// Codes are the stable Android bridge contract. Labels preserve the text reporter API.
var phases = [...]struct{ code, label string }{
	Starting:                        {"STARTING", "Starting..."},
	Completed:                       {"COMPLETED", "Completed"},
	CompletedUnverified:             {"COMPLETED_UNVERIFIED", "Completed (unverified)"},
	Cancelled:                       {"CANCELLED", "Cancelled"},
	Error:                           {"ERROR", "Error"},
	CompressingFiles:                {"COMPRESSING_FILES", "Compressing files..."},
	GeneratingValues:                {"GENERATING_VALUES", "Generating values..."},
	DerivingKey:                     {"DERIVING_KEY", "Deriving key..."},
	ReadingKeyfiles:                 {"READING_KEYFILES", "Reading keyfiles..."},
	CalculatingValues:               {"CALCULATING_VALUES", "Calculating values..."},
	WritingValues:                   {"WRITING_VALUES", "Writing values..."},
	Splitting:                       {"SPLITTING", "Splitting..."},
	RecombiningChunks:               {"RECOMBINING_CHUNKS", "Recombining chunks..."},
	ReadingValues:                   {"READING_VALUES", "Reading values..."},
	DuplicateKeyfilesWarning:        {"DUPLICATE_KEYFILES_WARNING", "Warning: duplicate keyfiles detected (keys cancel out)..."},
	VerifyingIntegrity:              {"VERIFYING_INTEGRITY", "Verifying integrity (pass 1 of 2)..."},
	MACVerificationFailedContinuing: {"MAC_VERIFICATION_FAILED_CONTINUING", "MAC verification failed, continuing anyway..."},
	RepairingVerifying:              {"REPAIRING_VERIFYING", "Repairing (verifying)..."},
	IntegrityVerifiedDecrypting:     {"INTEGRITY_VERIFIED_DECRYPTING", "Integrity verified, decrypting..."},
	ComparingValues:                 {"COMPARING_VALUES", "Comparing values..."},
	Unzipping:                       {"UNZIPPING", "Unzipping..."},
	AddingPlausibleDeniability:      {"ADDING_PLAUSIBLE_DENIABILITY", "Adding plausible deniability..."},
	RemovingDeniabilityProtection:   {"REMOVING_DENIABILITY_PROTECTION", "Removing deniability protection..."},
	Compressing:                     {"COMPRESSING_RATE", "Compressing at"},
	Encrypting:                      {"ENCRYPTING_RATE", "Encrypting at"},
	SplittingRate:                   {"SPLITTING_RATE", "Splitting at"},
	Recombining:                     {"RECOMBINING_RATE", "Recombining at"},
	Verifying:                       {"VERIFYING_RATE", "Verifying at"},
	Decrypting:                      {"DECRYPTING_RATE", "Decrypting at"},
	Repairing:                       {"REPAIRING_RATE", "Repairing at"},
	Unpacking:                       {"UNPACKING_RATE", "Unpacking at"},
	AddingDeniability:               {"ADDING_DENIABILITY_RATE", "Adding deniability at"},
	RemovingDeniability:             {"REMOVING_DENIABILITY_RATE", "Removing deniability at"},
}

type Status struct {
	Code, Text        string
	SpeedMiBPerSecond float64
	ETA               string
}

func (phase Phase) Status() Status {
	if phase == 0 || int(phase) >= len(phases) {
		return Status{Code: "UNKNOWN"}
	}
	value := phases[phase]
	return Status{Code: value.code, Text: value.label}
}

func Rate(phase Phase, speed float64, seconds int) Status {
	status := phase.Status()
	eta := util.Timeify(seconds)
	// The bridge exposes the same two decimals as the compatibility text.
	number := strconv.FormatFloat(speed, 'f', 2, 64)
	status.Text = fmt.Sprintf("%s %s MiB/s (ETA: %s)", status.Text, number, eta)
	displayed, err := strconv.ParseFloat(number, 64)
	if phase < Compressing || int(phase) >= len(phases) || err != nil || math.IsNaN(displayed) || math.IsInf(displayed, 0) || displayed < 0 {
		return Status{Code: "UNKNOWN", Text: status.Text}
	}
	status.SpeedMiBPerSecond = displayed
	status.ETA = eta
	return status
}

type Detail struct {
	Code, Text     string
	Current, Total int64
}

func Percent(fraction float32, verifying bool) Detail {
	text := fmt.Sprintf("%.2f%%", fraction*100)
	if verifying {
		text += " (verifying)"
	}
	if math.IsNaN(float64(fraction)) || math.IsInf(float64(fraction), 0) || fraction < 0 {
		return Detail{Code: "UNKNOWN", Text: text}
	}
	return Detail{Code: "PERCENT", Text: text}
}

func Items(current, total int) Detail {
	text := fmt.Sprintf("%d/%d", current, total)
	if current < 0 || total < 0 {
		return Detail{Code: "UNKNOWN", Text: text}
	}
	return Detail{Code: "ITEM_COUNT", Text: text, Current: int64(current), Total: int64(total)}
}
