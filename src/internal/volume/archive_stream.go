package volume

import (
	"Picocrypt-NG/internal/diskspace"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/pcv3operation"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// Only exact-length Normal Store goes directly to the volume writer. A
// staged-copy handoff must finish sealing and validating all members before
// the host can reclaim space. D1 requires the original held stage identity.
func preparePCV3Archive(ctx *OperationContext, req *EncryptRequest, borrowed *os.File, selection fileops.ArchiveSelection) (retErr error) {
	if err := checkArchiveOutputDirectory(req.OutputFile, selection.Folders); err != nil {
		return err
	}
	direct := !req.Compress && !req.Deniability && req.releaseStagedCopies == nil && borrowed == nil
	if !direct {
		selection.Transfer = ctx.reportTransfer
	}
	plan, err := fileops.PlanArchive(ctx.Ctx, selection)
	if err != nil {
		return err
	}
	defer func() {
		if ctx.archivePlan != plan {
			retErr = errors.Join(retErr, plan.Close())
		}
	}()
	ctx.archiveSummary = plan.Summary()
	if direct {
		size, known, e := plan.ExactLength()
		if e != nil || !known {
			return errors.Join(os.ErrInvalid, e)
		}
		if e = admitDirectArchiveOutput(req, size); e != nil {
			return e
		}
		ctx.InputFile = selection.Files[0]
		ctx.archivePlan = plan
		return nil
	}
	limit, err := admitTemporaryZIP(req)
	if err != nil {
		return err
	}
	tempZip, err := plan.Seal(ctx.Ctx, req.OutputFile, limit)
	if err != nil {
		if errors.Is(err, fileops.ErrTempZipCleanupIncomplete) {
			return errors.Join(ErrEncryptInputCleanupIncomplete, err)
		}
		return err
	}
	ctx.InputFile = tempZip.Path()
	ctx.tempZip = tempZip
	return nil
}

func admitDirectArchiveOutput(req *EncryptRequest, size uint64) error {
	free, err := diskspace.Available(filepath.Dir(req.OutputFile))
	if err != nil {
		return err
	}
	need, err := pcv3ZIPOutputSize(req, size)
	if err != nil {
		return err
	}
	if req.Split {
		need, err = splitOutputPeak(req, need)
		if err != nil {
			return err
		}
	}
	if free < 0 || uint64(free) < need {
		return ErrTemporaryZIPDiskAdmission
	}
	return nil
}

func preparePCV3ProviderArchive(ctx *OperationContext, req *EncryptRequest, source *fileops.ProviderArchiveSource) error {
	if !req.PCV3 || req.Deniability || req.Compress || req.Split || req.releaseStagedCopies != nil ||
		req.BorrowedSpool != nil || req.archiveEvidence != nil || req.InputFile != "" ||
		len(req.InputFiles)+len(req.InputIdentities)+len(req.OnlyFiles)+len(req.OnlyFolders) != 0 {
		return os.ErrInvalid
	}
	if err := pcv3operation.AdmitZIPWorkingMemory(ctx.Ctx, req.ZIPBudget); err != nil {
		return err
	}
	ctx.reportStatus(legacyprogress.CompressingFiles.Status())
	plan, err := fileops.PlanProviderArchive(ctx.Ctx, req.ZIPBudget, source)
	if err != nil {
		return err
	}
	ctx.archivePlan = plan
	size, exact, err := plan.ExactLength()
	if err != nil || !exact {
		return errors.Join(os.ErrInvalid, err)
	}
	if err = admitDirectArchiveOutput(req, size); err != nil {
		return err
	}
	ctx.archiveSummary = plan.Summary()
	return nil
}

// The synchronous consumer owns Read and Close. Start on its first demand,
// after KDF admission. Closing before or during a read releases the producer;
// no source or metadata reservation may be retired until the worker settles.
type archiveStream struct {
	ctx      context.Context
	cancel   context.CancelFunc
	plan     *fileops.ArchivePlan
	reader   *io.PipeReader
	done     chan struct{}
	closeErr error
}

func newArchiveStream(parent context.Context, plan *fileops.ArchivePlan) *archiveStream {
	ctx, cancel := context.WithCancel(parent)
	return &archiveStream{ctx: ctx, cancel: cancel, plan: plan}
}

func (s *archiveStream) Read(b []byte) (int, error) {
	if s.plan == nil {
		return 0, os.ErrClosed
	}
	if len(b) == 0 {
		return 0, nil
	}
	if s.reader == nil {
		reader, writer := io.Pipe()
		s.reader = reader
		s.done = make(chan struct{})
		go s.produce(writer)
	}
	return s.reader.Read(b)
}

func (s *archiveStream) produce(w *io.PipeWriter) {
	var err error
	defer close(s.done)
	defer func() {
		if recover() != nil {
			err = errors.New("archive producer failed")
		}
		var closeErr *fileops.ArchiveInputCloseError
		if errors.As(err, &closeErr) {
			s.closeErr = closeErr
		}
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		_ = w.CloseWithError(err)
	}()
	err = s.plan.WriteToContext(s.ctx, w)
}

func (s *archiveStream) Close() error {
	s.cancel()
	if s.reader != nil {
		_ = s.reader.Close()
		<-s.done
	}
	s.plan = nil
	return s.closeErr
}
