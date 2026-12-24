package volume

import (
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/pcv3operation"
	"context"
	"errors"
	"io"
	"os"
	"time"
)

// ErrEncryptInputCleanupIncomplete marks failed cleanup of an owned preparation artifact.
var ErrEncryptInputCleanupIncomplete = errors.New("encryption input cleanup incomplete")

// EncryptInputRequest contains input preparation only, without credentials or
// output publication authority. BorrowedSource, when supplied for a bare file,
// remains owned by the caller.
type EncryptInputRequest struct {
	// ReleaseStagedCopies is an optional one-shot handoff for a PCV3 archive.
	// The host owns the disposable copies, never the originals. The handoff
	// runs only after the encrypted ZIP is sealed and its reader is ready.
	ReleaseStagedCopies                func() bool
	ArchiveEvidence                    *fileops.ArchiveEvidence
	ProviderArchive                    *fileops.ProviderArchiveSource // Android direct Normal Store only.
	ZIPBudget                          *fileops.ZIPResourceBudget
	InputFile                          string
	InputFiles, OnlyFiles, OnlyFolders []string
	InputIdentities                    []fileops.ZIPInputIdentity
	OutputFile                         string
	Compress                           bool
	// Final-output geometry used only for temporary-disk admission.
	PCV3, Paranoid, Deniability, ReedSolomon, Split bool
	Comments                                        string
	BorrowedSource                                  *os.File
	BorrowedSpool                                   *fileops.EncryptedSpool // PCV3-only; remains owned by the caller.
	Reporter                                        ProgressReporter
}

// PreparedEncryptInput owns either a direct Store producer, a file, or an
// encrypted temporary archive. Direct producers have no synthetic File pin.
// All accessors are borrowed and become invalid after Close.
type PreparedEncryptInput struct {
	operation   *OperationContext
	file        *os.File
	reader      io.Reader
	length      uint64
	closeFile   bool
	closeReader io.Closer
}

func PrepareEncryptInput(ctx context.Context, input EncryptInputRequest) (*PreparedEncryptInput, error) {
	req := &EncryptRequest{
		releaseStagedCopies: input.ReleaseStagedCopies,
		archiveEvidence:     input.ArchiveEvidence,
		ZIPBudget:           input.ZIPBudget, BorrowedSpool: input.BorrowedSpool,
		InputFile: input.InputFile, InputFiles: input.InputFiles,
		InputIdentities: input.InputIdentities,
		OnlyFiles:       input.OnlyFiles, OnlyFolders: input.OnlyFolders, OutputFile: input.OutputFile,
		Compress: input.Compress, Reporter: input.Reporter,
		PCV3: input.PCV3, Paranoid: input.Paranoid, Deniability: input.Deniability, ReedSolomon: input.ReedSolomon, Split: input.Split, Comments: input.Comments,
	}
	if input.Split {
		// Preparation knows only that a split is planned. Budget the largest
		// possible staged part without choosing the eventual output layout.
		req.ChunkSize, req.ChunkUnit = 1, fileops.SplitUnitTotal
	}
	if err := req.validateBorrowedSpoolMode(); err != nil {
		return nil, err
	}
	return prepareEncryptInput(NewEncryptContext(ctx, req), req, input.BorrowedSource, input.ProviderArchive)
}

func prepareEncryptInput(ctx *OperationContext, req *EncryptRequest, borrowed *os.File, provider *fileops.ProviderArchiveSource) (prepared *PreparedEncryptInput, err error) {
	prepared = &PreparedEncryptInput{operation: ctx}
	transferred := false
	defer func() {
		if transferred {
			return
		}
		panicValue := recover()
		cleanupErr := prepared.Close()
		prepared = nil
		if panicValue != nil {
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
		if cleanupErr != nil {
			err = errors.Join(err, ErrEncryptInputCleanupIncomplete, cleanupErr)
		}
	}()

	if provider != nil {
		if borrowed != nil {
			return prepared, os.ErrInvalid
		}
		err = preparePCV3ProviderArchive(ctx, req, provider)
	} else {
		err = encryptPreprocessWithBorrowed(ctx, req, borrowed)
	}
	if err != nil {
		return prepared, err
	}
	if ctx.archivePlan != nil {
		size, known, e := ctx.archivePlan.ExactLength()
		if e != nil || !known {
			return prepared, errors.Join(os.ErrInvalid, e)
		}
		r := newArchiveStream(ctx.Ctx, ctx.archivePlan)
		prepared.length, prepared.reader, prepared.closeReader = size, r, r
		transferred = true
		return prepared, nil
	}
	if ctx.tempZip != nil || ctx.selectedEncryptFile != nil || (ctx.tempInput != nil && ctx.InputFile == ctx.tempInput.Path()) {
		prepared.file, _, err = ctx.openInput()
	} else if borrowed != nil {
		prepared.file = borrowed
	} else {
		prepared.file, err = fileops.OpenExistingNoSymlink(ctx.InputFile, os.O_RDONLY)
		prepared.closeFile = err == nil
	}
	if err != nil {
		return prepared, err
	}
	info, err := prepared.file.Stat()
	if err != nil {
		return prepared, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 {
		return prepared, errors.New("encryption input must be regular")
	}
	prepared.length = uint64(info.Size()) //nolint:gosec // Nonnegative size checked above.
	if req.BorrowedSpool != nil && ctx.tempZip == nil {
		prepared.length = req.BorrowedSpool.Length()
		var reader io.ReadCloser
		reader, err = req.BorrowedSpool.OpenReader()
		prepared.reader = reader
		prepared.closeReader = reader
	} else {
		if ctx.tempZip != nil {
			prepared.length = ctx.tempZip.Length()
		}
		prepared.reader, err = ctx.TempZipReader(prepared.file)
	}
	if err != nil {
		return prepared, err
	}

	if evidence := req.archiveEvidence; evidence != nil && ctx.tempZip == nil {
		want, ok := evidence.Files[ctx.InputFile]
		if !ok || len(evidence.Files) != 1 || len(evidence.Directories) != 0 || want.Size != info.Size() || prepared.closeReader != nil {
			return prepared, fileops.ErrArchiveSelectionChanged
		}
		checked := &checkedProviderInput{src: prepared.reader, hash: fileops.NewArchiveFingerprintWriter(want.Size), want: want}
		prepared.reader, prepared.closeReader = checked, checked
	}
	if ctx.tempZip != nil && req.releaseStagedCopies != nil {
		if err = ctx.Ctx.Err(); err != nil {
			return prepared, err
		}
		if !req.releaseStagedCopies() {
			return prepared, ErrEncryptInputCleanupIncomplete
		}
		if err = admitStagedArchiveOutput(req, prepared); err != nil {
			return prepared, err
		}
	}

	transferred = true
	return prepared, nil
}

// checkedProviderInput authenticates the binding to the first read without
// changing the raw-file format. The serializer must observe a clean EOF.
type checkedProviderInput struct {
	src      io.Reader
	hash     *fileops.ArchiveFingerprintWriter
	want     fileops.ArchiveFingerprint
	read     int64
	terminal error
}

func (r *checkedProviderInput) Read(b []byte) (int, error) {
	if r.terminal != nil {
		return 0, r.terminal
	}
	n, err := r.src.Read(b)
	if n < 0 || n > len(b) || n > 0 && !r.hash.Append(b[:n]) {
		r.terminal = fileops.ErrArchiveSelectionChanged
		return 0, r.terminal
	}
	r.read += int64(n)
	if err != nil {
		r.terminal = err
		if err == io.EOF { //nolint:errorlint // Wrapped provider errors must not certify input.
			actual, ok := r.hash.Finish(r.read, time.Time{})
			if !ok || actual.Digest != r.want.Digest {
				r.terminal = fileops.ErrArchiveSelectionChanged
			}
		}
		if r.terminal != io.EOF { //nolint:errorlint // Only exact EOF is completion.
			return 0, r.terminal
		}
	}
	return n, err
}

func (r *checkedProviderInput) Close() error {
	r.hash.Close()
	clear(r.want.Digest[:])
	r.src = nil
	r.terminal = os.ErrClosed
	return nil
}

func (input *PreparedEncryptInput) Reader() io.Reader { return input.reader }
func (input *PreparedEncryptInput) File() *os.File    { return input.file }
func (input *PreparedEncryptInput) Path() string      { return input.operation.InputFile }
func (input *PreparedEncryptInput) Length() uint64    { return input.length }
func (input *PreparedEncryptInput) PayloadKind() pcv3operation.PayloadKind {
	if input.operation.archiveSummary.Files+input.operation.archiveSummary.Directories > 0 {
		return pcv3operation.PayloadKindManifest
	}
	if input.operation.tempZip != nil {
		return pcv3operation.PayloadKindArchive
	}
	return pcv3operation.PayloadKindRaw
}

func (input *PreparedEncryptInput) ArchiveSummary() fileops.ArchiveSummary {
	return input.operation.archiveSummary
}

func (input *PreparedEncryptInput) Close() error {
	if input == nil {
		return nil
	}
	var err error
	if input.closeReader != nil {
		err = input.closeReader.Close()
		input.closeReader = nil
	}
	if input.closeFile && input.file != nil {
		err = errors.Join(err, input.file.Close())
	}
	input.file = nil
	input.reader = nil
	input.length = 0
	if input.operation != nil {
		err = errors.Join(err, input.operation.Close())
		input.operation = nil
	}
	return err
}
