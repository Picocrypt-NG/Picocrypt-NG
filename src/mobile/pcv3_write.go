package mobile

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/volume"
	"context"
	"errors"
	"math"
	"os"
)

var runPCV3WriteWithOptions = pcv3operation.RunWriteWithOptions

// pcv3WriteRequest owns the inputs transferred by StartPCV3. The shared writer
// borrows source and consumes factors and comment.
type pcv3WriteRequest struct {
	selection     *providerSelection
	prepared      *volume.PreparedEncryptInput
	input         volume.EncryptInputRequest
	d1            bool
	suite         pcv3operation.Suite
	payloadRS     bool
	comment       []byte
	sourcePath    string
	source        *os.File
	factors       *pcv3operation.FactorRequest
	target        string
	protected     []string
	inputMetadata *fileops.ZIPInputMetadataReservation
	inputCharge   uint64
}

func executePCV3WriteOperation(operation *PCV3Operation, request *pcv3WriteRequest) {
	ctx, ok := getContext(operation.id)
	var result *pcv3operation.Result
	var inputFailure error
	defer func() {
		recovered := recover()
		cleanupIncomplete := releasePCV3WriteRequest(request)
		if recovered == nil && inputFailure != nil {
			var warnings []pcv3operation.Warning
			if cleanupIncomplete || errors.Is(inputFailure, volume.ErrEncryptInputCleanupIncomplete) {
				warnings = append(warnings, pcv3operation.WarningCleanupIncomplete)
			}
			stage, diagnostic := pcv3operation.StageInputIO, pcv3operation.DiagnosticCoreFailure
			if ctx.Err() != nil || errors.Is(inputFailure, context.Canceled) {
				stage, diagnostic = pcv3operation.StageCancellation, pcv3operation.DiagnosticCancellation
			}
			presentation, err := pcv3operation.NewPresentation(pcv3operation.PresentationSpec{
				Outcome: pcv3operation.OutcomeOperationFailed, Stage: stage,
				Code: pcv3operation.CodeOperationFailed, Diagnostic: diagnostic, Warnings: warnings,
			})
			if err != nil {
				presentation = fallbackPCV3Presentation(diagnostic, warnings...)
			}
			completePCV3PresentationForOperation(operation, presentation)
			return
		}
		if cleanupIncomplete && result != nil {
			result.WithCleanupWarning()
		}
		if recovered != nil && result != nil {
			for _, warning := range result.Warnings() {
				cleanupIncomplete = cleanupIncomplete || warning == pcv3operation.WarningCleanupIncomplete
			}
			if output := result.OutputFollowUp(); output != nil {
				discard := output.Discard()
				cleanupIncomplete = cleanupIncomplete || discard.CleanupIncomplete()
			}
		}
		finishPCV3Worker(operation, result, recovered, cleanupIncomplete)
	}()
	if !ok {
		return
	}
	var err error
	request.input.Reporter = &pcv3InputReporter{ctx: ctx, report: pcv3Reporter(operation)}
	request.prepared, err = volume.PrepareEncryptInput(ctx, request.input)
	if err != nil {
		if request.selection != nil {
			inputFailure = err
			return
		}
		result = runPCV3WriteWithOptions(ctx, &pcv3operation.WriteRequest{Factors: request.factors, Comment: request.comment}, pcv3operation.ExecutionOptions{})
		if errors.Is(err, volume.ErrEncryptInputCleanupIncomplete) {
			result.WithCleanupWarning()
		}
		return
	}
	result = runPCV3Write(ctx, request, pcv3Reporter(operation))
}

func releasePCV3WriteRequest(request *pcv3WriteRequest) (cleanupIncomplete bool) {
	if request == nil {
		return false
	}
	if request.factors != nil {
		cleanupIncomplete = request.factors.Close() != nil
	}
	if request.prepared != nil && request.prepared.Close() != nil {
		cleanupIncomplete = true
	}
	if request.source != nil && request.source.Close() != nil {
		cleanupIncomplete = true
	}
	if request.inputMetadata != nil {
		request.inputMetadata.Release()
	}
	if request.input.ZIPBudget != nil {
		request.input.ZIPBudget.Release(request.inputCharge)
	}
	request.selection.close()
	clear(request.comment)
	clear(request.protected)
	*request = pcv3WriteRequest{}
	return cleanupIncomplete
}

func runPCV3Write(ctx context.Context, request *pcv3WriteRequest, reporter pcv3operation.Reporter) *pcv3operation.Result {
	mode := pcv3operation.WriteModeNormal
	if request.d1 {
		mode = pcv3operation.WriteModeD1
	}
	core := &pcv3operation.WriteRequest{
		Mode: mode, Suite: request.suite, PayloadKind: request.prepared.PayloadKind(),
		ArchiveSummary: request.prepared.ArchiveSummary(),
		PayloadBodyRS:  request.payloadRS, PlaintextLength: request.prepared.Length(),
		Comment: request.comment, Factors: request.factors, Source: request.prepared.Reader(),
		SourceFile: request.prepared.File(), SourcePath: request.prepared.Path(), Target: request.target,
		Protected: request.protected, Reporter: reporter,
	}
	return runPCV3WriteWithOptions(ctx, core, pcv3operation.ExecutionOptions{RetainDurableOutput: true, JournalPrivateStage: true})
}

// Input preparation reports numeric presentation only; it cannot mint a result.
type pcv3InputReporter struct {
	ctx    context.Context
	report pcv3operation.Reporter
}

func (r *pcv3InputReporter) SetStatus(string) {
	_ = r.report(pcv3operation.InputPreparationStatus(0, 0))
}

func (r *pcv3InputReporter) SetProgress(fraction float32, _ string) {
	if math.IsNaN(float64(fraction)) || math.IsInf(float64(fraction), 0) {
		return
	}
	fraction = max(float32(0), min(float32(1), fraction))
	_ = r.report(pcv3operation.InputPreparationStatus(uint64(fraction*10000), 10000))
}
func (*pcv3InputReporter) SetCanCancel(bool)   {}
func (*pcv3InputReporter) Update()             {}
func (r *pcv3InputReporter) IsCancelled() bool { return r.ctx.Err() != nil }
