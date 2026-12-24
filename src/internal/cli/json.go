package cli

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/volume"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	perrors "Picocrypt-NG/internal/errors"

	"github.com/spf13/cobra"
)

// Like the Cobra flags, this state belongs to a single command invocation.
// Only fixed codes cross the JSON boundary, never raw errors or operation data.
var (
	jsonMode   bool
	jsonResult cliJSONResult
)

type cliJSONResult struct {
	Command     string            `json:"command"`
	ExitCode    int               `json:"exit_code"`
	Outcome     string            `json:"outcome"`
	Publication string            `json:"publication"`
	Warnings    []string          `json:"warnings"`
	Error       string            `json:"error,omitempty"`
	Checks      map[string]string `json:"checks,omitempty"`
	Archive     *archiveJSON      `json:"archive,omitempty"`
}

// Archive counts never include local exclusions, provider identifiers, names,
// paths, comments, hashes or diagnostics supplied by an input.
type archiveJSON struct {
	Registry            string `json:"registry"`
	Coverage            string `json:"coverage"`
	Files               int    `json:"files"`
	Directories         int    `json:"directories"`
	EmptyDirectories    int    `json:"empty_directories"`
	LogicalBytes        int64  `json:"logical_bytes"`
	PublishedFiles      *int   `json:"published_files,omitempty"`
	Readback            string `json:"readback"`
	MetadataDifferences int    `json:"metadata_differences"`
}

func archiveSummaryJSON(s fileops.ArchiveSummary) *archiveJSON {
	if s.Files == 0 && s.Directories == 0 {
		return nil
	}
	report := &archiveJSON{
		Registry: "verified", Coverage: "no-declared-omissions", Files: s.Files, Directories: s.Directories,
		EmptyDirectories: s.EmptyDirectories, LogicalBytes: s.UnpackedBytes, MetadataDifferences: s.MetadataDifferences, Readback: "not-requested",
	}
	if s.Subset {
		report.Coverage = "confirmed-subset"
	}
	if s.Extracted || s.PublishedFiles > 0 {
		report.PublishedFiles = &s.PublishedFiles
	}
	switch s.Readback {
	case fileops.ReadbackMatch:
		report.Readback = "match"
	case fileops.ReadbackMismatch:
		report.Readback = "mismatch"
	case fileops.ReadbackUnavailable:
		report.Readback = "unavailable"
	case fileops.ReadbackCancelled:
		report.Readback = "cancelled"
	}
	return report
}

func (r *cliJSONResult) refuse(category string) error {
	r.Error = category
	return errors.New(category)
}

// Keep file errors that have a custom CLI message distinct from syntax errors.
func cliFileError(format string, args ...any) error {
	if jsonMode {
		return jsonResult.refuse("io")
	}
	return fmt.Errorf(format, args...)
}

func (r *cliJSONResult) write(w io.Writer, cmd *cobra.Command, err error) int {
	r.Command = "unknown"
	switch cmd.Name() {
	case "encrypt", "decrypt", "verify":
		r.Command = cmd.Name()
	}
	r.ExitCode = exitCodeForError(err)
	if r.Outcome == "" {
		r.Outcome = "operation-failed"
	}
	if r.Publication == "" {
		r.Publication = "not-attempted"
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	if streamCleanupFailed(err) && !slices.Contains(r.Warnings, "cleanup-incomplete") {
		r.Warnings = append(r.Warnings, "cleanup-incomplete")
	}
	if r.ExitCode != ExitGeneralError {
		r.Error = ""
	} else {
		r.classify(err)
		if r.Error == "" {
			r.Error = "invalid-arguments"
		}
	}
	if err := json.NewEncoder(w).Encode(r); err != nil && r.ExitCode == 0 {
		return ExitGeneralError
	}
	return r.ExitCode
}

func (r *cliJSONResult) operation(outcome pcv3operation.Outcome, stage pcv3operation.Stage, diagnostic pcv3operation.Diagnostic) {
	r.Outcome = outcome.String()
	switch {
	case diagnostic == pcv3operation.DiagnosticResourceBusy || diagnostic == pcv3operation.DiagnosticResourceInsufficient ||
		diagnostic == pcv3operation.DiagnosticResourceUnknown || diagnostic == pcv3operation.DiagnosticResourceLimit || stage == pcv3operation.StageResourceBudget:
		r.Error = "resource"
	case diagnostic == pcv3operation.DiagnosticCancellation || stage == pcv3operation.StageCancellation:
		r.Error = "cancelled"
	case outcome == pcv3operation.OutcomeCredentialsOrDamage || outcome == pcv3operation.OutcomeAuthenticationFailed:
		r.Error = "authentication"
	case stage == pcv3operation.StageInputIO || stage == pcv3operation.StageOutputWrite || stage == pcv3operation.StageOutputPublication:
		r.Error = "io"
	default:
		r.Error = "operation"
	}
}

func streamCleanupFailed(err error) bool {
	return errors.Is(err, errStreamCleanup) || errors.Is(err, fileops.ErrEncryptedSpoolCleanupIncomplete) ||
		errors.Is(err, fileops.ErrTempZipCleanupIncomplete) || errors.Is(err, volume.ErrEncryptInputCleanupIncomplete)
}

func (r *cliJSONResult) classify(err error) {
	_, pathError := errors.AsType[*os.PathError](err)
	_, fileError := errors.AsType[*perrors.FileError](err)
	_, authError := errors.AsType[*header.AuthError](err)
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), errors.Is(err, perrors.ErrCancelled):
		r.Error = "cancelled"
	case errors.Is(err, errStdinTempBudget), errors.Is(err, fileops.ErrTempStreamBudget),
		errors.Is(err, errTempSpace), errors.Is(err, volume.ErrTemporaryZIPDiskAdmission), errors.Is(err, fileops.ErrZIPMetadataLimit),
		errors.Is(err, fileops.ErrChunkMetadataLimit), errors.Is(err, pcv3operation.ErrLegacyKDFResource):
		r.Error = "resource"
	case authError, errors.Is(err, perrors.ErrAuthFailed):
		r.Error = "authentication"
	case pathError, fileError, errors.Is(err, os.ErrExist), errors.Is(err, perrors.ErrFileNotFound):
		r.Error = "io"
	case r.Error == "" && streamCleanupFailed(err):
		r.Error = "io"
	}
}

func jsonWarning(warning pcv3operation.Warning) string {
	switch warning {
	case pcv3operation.WarningAuthenticatedDegraded:
		return "authenticated-degraded"
	case pcv3operation.WarningForcePartial:
		return "force-partial"
	case pcv3operation.WarningForceUnverified:
		return "force-unverified"
	case pcv3operation.WarningDurabilityUncertain:
		return "durability-uncertain"
	case pcv3operation.WarningPublicationIndeterminate:
		return "publication-indeterminate"
	case pcv3operation.WarningCleanupIncomplete:
		return "cleanup-incomplete"
	case pcv3operation.WarningCleanupDurabilityUncertain:
		return "cleanup-durability-uncertain"
	case pcv3operation.WarningCallbackFailure:
		return "callback-failure"
	case pcv3operation.WarningArchiveSubset:
		return "confirmed-subset"
	case pcv3operation.WarningArchiveMetadata:
		return "archive-metadata"
	case pcv3operation.WarningArchiveReadback:
		return "archive-readback"
	default:
		return "unknown-warning"
	}
}
