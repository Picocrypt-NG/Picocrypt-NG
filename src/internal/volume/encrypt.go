package volume

import (
	"Picocrypt-NG/internal/crypto"
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/keyfile"
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/log"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/pcv3publication"
	"Picocrypt-NG/internal/util"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"time"

	perrors "Picocrypt-NG/internal/errors"
	pwnorm "Picocrypt-NG/internal/password"
)

// Encrypt performs a complete volume encryption operation.
// This is the main entry point for encryption.
// If ctx is nil, a background context is used.
func Encrypt(ctx context.Context, req *EncryptRequest) error {
	_, err := EncryptWithResult(ctx, req, pcv3operation.ExecutionOptions{})
	return err
}

// EncryptWithResult returns the core-owned PCV3 result only after source and
// preprocessing cleanup. Legacy v2 returns a nil result and its existing error.
func EncryptWithResult(ctx context.Context, req *EncryptRequest, options pcv3operation.ExecutionOptions) (result *pcv3operation.Result, retErr error) {
	if req == nil {
		return nil, errors.New("encryption request is required")
	}
	if !req.PCV3 {
		return nil, encryptLegacy(ctx, req)
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	opCtx := NewEncryptContext(ctx, req)
	defer func() {
		panicValue := recover()
		cleanupErr := opCtx.Close()
		if cleanupErr != nil {
			if result != nil {
				result.WithCleanupWarning()
			}
			retErr = errors.Join(retErr, cleanupErr)
		}
		if panicValue != nil {
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
	}()

	return encryptPCV3(opCtx, req, options)
}

func encryptLegacy(ctx context.Context, req *EncryptRequest) (retErr error) {
	if err := req.Validate(); err != nil {
		return err
	}

	opCtx := NewEncryptContext(ctx, req)
	defer func() {
		panicValue := recover()
		cleanupErr := opCtx.Close()
		retErr = errors.Join(retErr, cleanupErr)
		if panicValue != nil {
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
	}() // Secure zeroing of key material and fail-loud stage cleanup

	log.Info("starting encryption", log.String("output", req.OutputFile))

	// Preprocess (zip if multiple files or compression is requested).
	if err := encryptPreprocess(opCtx, req); err != nil {
		return err
	}

	// Generate cryptographic values.
	if err := encryptGenerateValues(opCtx, req); err != nil {
		return err
	}

	// Write the header.
	if err := encryptWriteHeader(opCtx, req); err != nil {
		return err
	}

	// Derive keys.
	if err := encryptDeriveKeys(opCtx, req); err != nil {
		return err
	}

	// Process keyfiles.
	if err := encryptProcessKeyfiles(opCtx, req); err != nil {
		return err
	}

	// Compute header authentication.
	if err := encryptComputeAuth(opCtx, req); err != nil {
		return err
	}

	// Encrypt the payload.
	if err := encryptPayload(opCtx, req); err != nil {
		return err
	}

	// Finalize (write authentication values, add deniability, split).
	if err := encryptFinalize(opCtx, req); err != nil {
		return err
	}

	log.Info("encryption completed successfully")
	return nil
}

func encryptPCV3(ctx *OperationContext, req *EncryptRequest, options pcv3operation.ExecutionOptions) (result *pcv3operation.Result, retErr error) {
	ctx.reportStatus(legacyprogress.GeneratingValues.Status())
	ctx.SetCanCancel(true)
	if ctx.IsCancelled() {
		return nil, ctx.CancellationError()
	}
	factors, desktopHeld, err := prepareDesktopEncryptCleanup(req, options)
	defer func() {
		panicValue := recover()
		var cleanupErr error
		if factors != nil {
			cleanupErr = factors.Close()
		}
		for _, file := range desktopHeld {
			cleanupErr = errors.Join(cleanupErr, file.Close())
		}
		if cleanupErr != nil {
			if result != nil {
				result.WithCleanupWarning()
			}
			retErr = errors.Join(retErr, ErrEncryptInputCleanupIncomplete, cleanupErr)
		}
		if panicValue != nil {
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
	}()
	if err != nil {
		return nil, err
	}
	options.DesktopProtectedFiles = append(append([]*os.File(nil), options.DesktopProtectedFiles...), desktopHeld...)
	prepared, err := prepareEncryptInput(ctx, req, nil, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		panicValue := recover()
		cleanupErr := prepared.Close()
		if cleanupErr != nil {
			if result != nil {
				result.WithCleanupWarning()
			}
			retErr = errors.Join(retErr, cleanupErr)
		}
		if panicValue != nil {
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
	}()
	if factors == nil {
		factors, err = pcv3WriteFactors(req)
		if err != nil {
			return nil, err
		}
	}
	protected := append([]string{ctx.InputFile}, req.InputFiles...)
	protected = append(protected, req.OnlyFiles...)
	protected = append(protected, req.OnlyFolders...)
	protected = append(protected, req.Keyfiles...)
	for _, identity := range req.InputIdentities {
		protected = append(protected, identity.ReadPath())
	}
	mode := pcv3operation.WriteModeNormal
	suite := pcv3operation.SuiteStandard
	if req.Paranoid {
		suite = pcv3operation.SuiteParanoid
	}
	if req.Deniability {
		mode = pcv3operation.WriteModeD1
	}
	request := &pcv3operation.WriteRequest{
		Mode: mode, Suite: suite, PayloadKind: prepared.PayloadKind(), PayloadBodyRS: req.ReedSolomon,
		ArchiveSummary:  prepared.ArchiveSummary(),
		PlaintextLength: prepared.Length(),
		Comment:         []byte(req.Comments), Factors: factors, Source: prepared.Reader(),
		SourceFile: prepared.File(), SourcePath: prepared.Path(), Target: req.OutputFile, Protected: protected,
		Reporter: func(status pcv3operation.Status) error {
			switch status.Code() {
			case pcv3operation.StatusEncrypting, pcv3operation.StatusSplitting:
				args := status.Args()
				if len(args) == 2 && args[1] > 0 && args[0] <= args[1] {
					ctx.UpdateProgress(float32(float64(args[0])/float64(args[1])), "")
				}
			case pcv3operation.StatusDerivingKey:
				ctx.reportStatus(legacyprogress.DerivingKey.Status())
			case pcv3operation.StatusPublishing:
				ctx.reportStatus(legacyprogress.WritingValues.Status())
			}
			return nil
		},
	}
	if req.Split {
		request.Split = &pcv3operation.WriteSplitOptions{ChunkSize: req.ChunkSize, Unit: req.ChunkUnit}
	}
	if req.VerifyBeforeRemoval && request.PayloadKind == pcv3operation.PayloadKindManifest && !request.ArchiveSummary.Subset {
		request.RemovalFactors, err = pcv3ArchiveRemovalFactors(req, factors)
		if err != nil {
			clear(request.Comment)
			return nil, err
		}
	}
	result = pcv3operation.RunWriteWithOptions(ctx.Ctx, request, options)
	if result.CompletionClass() != pcv3operation.CompletionClean {
		return result, result
	}
	ctx.reportProgress(1, legacyprogress.Percent(1, false))
	return result, nil
}

func pcv3WriteFactors(req *EncryptRequest) (*pcv3operation.FactorRequest, error) {
	request := pcv3operation.NewSelectedFactorRequest(append([]byte(nil), req.Password...), len(req.Keyfiles) != 0, req.KeyfileOrdered)
	for _, path := range req.Keyfiles {
		file, err := fileops.OpenRegularReadNoSymlink(path)
		if err != nil {
			_ = request.Close()
			return nil, fmt.Errorf("open PCV3 keyfile: %w", err)
		}
		request.Keyfiles = append(request.Keyfiles, pcv3operation.OwnKeyfileReader(file))
	}
	return request, nil
}

func pcv3ArchiveRemovalFactors(req *EncryptRequest, original *pcv3operation.FactorRequest) (*pcv3operation.FactorRequest, error) {
	request := pcv3operation.NewSelectedFactorRequest(append([]byte(nil), req.Password...), len(original.Keyfiles) != 0, req.KeyfileOrdered)
	for _, keyfile := range original.Keyfiles {
		reader, err := pcv3publication.NewPinnedFileReader(keyfile.BorrowFile())
		if err != nil {
			return nil, errors.Join(fmt.Errorf("pin PCV3 readback keyfile: %w", err), request.Close())
		}
		request.Keyfiles = append(request.Keyfiles, pcv3operation.OwnKeyfileReader(reader))
	}
	return request, nil
}

func preprocessInputFiles(req *EncryptRequest) []string {
	if len(req.InputFiles) > 0 {
		return req.InputFiles
	}
	if req.InputFile != "" {
		return []string{req.InputFile}
	}
	return nil
}

func encryptPreprocess(ctx *OperationContext, req *EncryptRequest) error {
	return encryptPreprocessWithBorrowed(ctx, req, nil)
}

func encryptPreprocessWithBorrowed(ctx *OperationContext, req *EncryptRequest, borrowed *os.File) error {
	inputFiles := preprocessInputFiles(req)
	if evidence := req.archiveEvidence; evidence != nil {
		if !req.PCV3 || req.BorrowedSpool != nil || len(inputFiles) == 0 || evidence.Files == nil {
			return fileops.ErrArchiveSelectionChanged
		}
		if name := evidence.SingleName; name != "" {
			_, ok := evidence.Files[req.InputFile]
			if _, err := fileops.ParseZIPEntryPath(name, false, fileops.ZIPPathPortableExact); err != nil ||
				path.Base(name) != name || !ok || len(evidence.Files) != 1 || len(evidence.Directories) != 0 ||
				!req.Compress || evidence.Subset || len(inputFiles) != 1 || inputFiles[0] != req.InputFile ||
				len(req.OnlyFiles) != 0 || len(req.OnlyFolders) != 0 {
				return fileops.ErrArchiveSelectionChanged
			}
		}
	}

	var spoolSource *fileops.ZIPSequentialSource
	if req.BorrowedSpool != nil {
		if borrowed != nil || len(inputFiles) != 1 || inputFiles[0] != req.BorrowedSpool.Path() || len(req.OnlyFolders) > 0 {
			return errors.New("encrypted spool does not match a single input")
		}
		borrowed = req.BorrowedSpool.File()
		if borrowed == nil {
			return errors.New("encrypted spool source is closed")
		}
		info, err := borrowed.Stat()
		if err != nil {
			return err
		}
		spoolSource = &fileops.ZIPSequentialSource{Info: spoolInputInfo{FileInfo: info, length: int64(req.BorrowedSpool.Length())}, Open: req.BorrowedSpool.OpenReader} //nolint:gosec // Sealed spool lengths fit in signed file extents.
	}

	// Create a zip when the selection is anything other than a single bare file:
	// multiple files, a single file with compression requested, or any folder
	// selection (even one containing a single file). A dropped folder is labelled
	// "Zip and Encrypt" by the UI and named "<name>.zip.pcv", so it must decrypt to
	// a real zip that preserves the folder structure — see issue #130. OnlyFolders
	// is the signal that a folder (not a bare file) was selected.
	if len(inputFiles) > 1 || (len(inputFiles) == 1 && (req.Compress || len(req.OnlyFolders) > 0 || req.archiveEvidence != nil && req.archiveEvidence.Subset)) {
		budget := req.ZIPBudget
		if budget == nil {
			budget = fileops.NewZIPResourceBudget()
		}
		if err := pcv3operation.AdmitZIPWorkingMemory(ctx.Ctx, budget); err != nil {
			return err
		}
		selectionCharge, err := reserveZIPSelection(budget, req, inputFiles)
		if err != nil {
			return err
		}
		defer budget.Release(selectionCharge)
		var metadata fileops.ZIPInputMetadataReservation
		defer metadata.Release()
		identities, err := metadata.CaptureInputs(budget, inputFiles, req.InputIdentities)
		if err != nil {
			return err
		}
		if req.BorrowedSpool != nil {
			if err := identities[0].CheckFile(borrowed); err != nil {
				return err
			}
		}

		ctx.reportStatus(legacyprogress.CompressingFiles.Status())
		zipReq := *req
		zipReq.InputFiles = inputFiles

		commonRoot, entryNames, err := buildZipEntryNames(&zipReq)
		if err != nil {
			return err
		}
		if req.BorrowedSpool != nil {
			entryNames[inputFiles[0]] = "stdin"
		} else if req.archiveEvidence != nil && req.archiveEvidence.SingleName != "" {
			entryNames[inputFiles[0]] = req.archiveEvidence.SingleName
		}

		if req.PCV3 {
			return preparePCV3Archive(ctx, req, borrowed, fileops.ArchiveSelection{
				ZipOptions: fileops.ZipOptions{Files: inputFiles, InputIdentities: identities, RootDir: commonRoot, EntryNames: entryNames, Compress: req.Compress, Budget: budget, Cancel: ctx.IsCancelled},
				Direct:     req.OnlyFiles, Folders: req.OnlyFolders, FollowSymlinks: req.FollowSymlinks, Source: spoolSource, Evidence: req.archiveEvidence,
			})
		}

		maxPhysical, err := admitTemporaryZIP(req)
		if err != nil {
			return err
		}
		tempZip, err := fileops.CreateTempZip(ctx.Ctx, fileops.TempZipOptions{
			Files: inputFiles, InputIdentities: identities, RootDir: commonRoot, EntryNames: entryNames, SingleSource: spoolSource,
			NearPath: req.OutputFile, Compress: req.Compress, MaxPhysicalBytes: maxPhysical,
			Budget: budget, Transfer: ctx.reportTransfer, Cancel: ctx.IsCancelled,
		})
		if err != nil {
			if errors.Is(err, fileops.ErrTempZipCleanupIncomplete) {
				return errors.Join(err, ErrEncryptInputCleanupIncomplete)
			}
			return err
		}

		ctx.InputFile = tempZip.Path()
		ctx.tempZip = tempZip
	} else if len(inputFiles) == 1 {
		if req.PCV3 && len(req.OnlyFiles) > 1 {
			return fileops.ErrArchiveSelectionChanged
		}
		ctx.InputFile = inputFiles[0]
		budget := req.ZIPBudget
		if budget == nil {
			budget = fileops.NewZIPResourceBudget()
		}
		charge, err := fileops.ReserveZIPInputPath(budget, len(ctx.InputFile))
		if err != nil {
			return err
		}
		defer budget.Release(charge)
		var metadata fileops.ZIPInputMetadataReservation
		defer metadata.Release()
		identities, err := metadata.CaptureInputs(budget, inputFiles, req.InputIdentities)
		if err != nil {
			return err
		}
		if borrowed != nil {
			if err := identities[0].CheckFile(borrowed); err != nil {
				return err
			}
			ctx.selectedEncryptFile = borrowed
		} else {
			ctx.selectedEncryptFile, err = identities[0].Open()
			if err != nil {
				return err
			}
			ctx.ownsSelectedEncryptFile = true
		}
	} else {
		ctx.InputFile = req.InputFile
	}

	return nil
}

func encryptGenerateValues(ctx *OperationContext, req *EncryptRequest) error {
	ctx.reportStatus(legacyprogress.GeneratingValues.Status())

	// Generate random cryptographic values
	salt, err := crypto.RandomBytes(header.SaltSize)
	if err != nil {
		return err
	}

	hkdfSalt, err := crypto.RandomBytes(header.HKDFSaltSize)
	if err != nil {
		return err
	}

	serpentIV, err := crypto.RandomBytes(header.SerpentIVSize)
	if err != nil {
		return err
	}

	nonce, err := crypto.RandomBytes(header.NonceSize)
	if err != nil {
		return err
	}

	// Authentication tags belong only to the private spool, never to the
	// public legacy payload length or RS padding decision.
	if ctx.tempZip != nil {
		ctx.Total = int64(ctx.tempZip.Length()) //nolint:gosec // The finalized spool enforces physical extent <= MaxInt64.
	} else {
		if ctx.selectedEncryptFile == nil {
			return errors.New("selected input descriptor is unavailable")
		}
		stat, err := ctx.selectedEncryptFile.Stat()
		if err != nil {
			return fmt.Errorf("stat input: %w", err)
		}
		ctx.Total = stat.Size()
	}

	// Determine if padding is needed (RS internals)
	// Padding is required when the last partial block would leave fewer than RS128DataSize
	// bytes after RS128 encoding chunks are filled.
	ctx.Padded = ctx.Total%int64(util.MiB) >= int64(util.MiB)-encoding.RS128DataSize

	// Create header
	ctx.Header = header.NewVolumeHeader(salt, hkdfSalt, serpentIV, nonce)
	ctx.Header.Comments = req.Comments
	ctx.Header.Flags = header.Flags{
		Paranoid:       req.Paranoid,
		UseKeyfiles:    len(req.Keyfiles) > 0,
		KeyfileOrdered: req.KeyfileOrdered,
		ReedSolomon:    req.ReedSolomon,
		Padded:         ctx.Padded,
	}

	return nil
}

func encryptWriteHeader(ctx *OperationContext, req *EncryptRequest) error {
	if err := ctx.beginStagedOutput(); err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	fout, err := ctx.stagedOutputFile()
	if err != nil {
		return err
	}

	// Write header
	w := header.NewWriter(fout, req.RSCodecs)
	if _, err := w.WriteHeader(ctx.Header); err != nil {
		return fmt.Errorf("write header: %w", err)
	}

	return nil
}

func encryptDeriveKeys(ctx *OperationContext, req *EncryptRequest) error {
	ctx.reportStatus(legacyprogress.DerivingKey.Status())

	// Feed the KDF the NFC-normalized password so new volumes derive a
	// canonical, cross-platform-stable key regardless of how it was typed (#19).
	kdfInput := pwnorm.EncodeForKDF(req.Password)
	defer crypto.SecureZero(kdfInput)
	key, err := admittedVolumeKey(ctx.Ctx, kdfInput, ctx.Header.Salt, req.Paranoid)
	if err != nil {
		return err
	}
	ctx.setKey(key)

	return nil
}

func encryptProcessKeyfiles(ctx *OperationContext, req *EncryptRequest) error {
	if len(req.Keyfiles) == 0 {
		ctx.KeyfileHash = make([]byte, 32)
		return nil
	}

	ctx.reportStatus(legacyprogress.ReadingKeyfiles.Status())
	ctx.UseKeyfiles = true

	result, err := keyfile.Process(req.Keyfiles, req.KeyfileOrdered, func(p float32) {
		ctx.UpdateProgress(p, "")
	})
	if err != nil {
		return err
	}

	ctx.setKeyfileKey(result.Key)
	ctx.KeyfileHash = result.Hash

	return nil
}

func encryptComputeAuth(ctx *OperationContext, req *EncryptRequest) error { //nolint:unparam // (ctx, req) signature shared by encrypt steps; req unused here by design
	ctx.reportStatus(legacyprogress.CalculatingValues.Status())

	// v2: Initialize HKDF BEFORE keyfile XOR
	hkdfStream := crypto.NewHKDFStream(ctx.Key.Bytes(), ctx.Header.HKDFSalt)
	ctx.SubkeyReader = crypto.NewSubkeyReader(hkdfStream)

	// Read header subkey for v2 MAC
	subkeyHeader, err := ctx.SubkeyReader.HeaderSubkey()
	if err != nil {
		return err
	}
	defer crypto.SecureZero(subkeyHeader)

	// Compute header MAC
	ctx.Header.KeyHash = header.ComputeV2HeaderMAC(subkeyHeader, ctx.Header, ctx.KeyfileHash)
	ctx.Header.KeyfileHash = ctx.KeyfileHash

	return nil
}

func encryptPayload(ctx *OperationContext, req *EncryptRequest) error {
	// Apply keyfile XOR to key (AFTER HKDF init for v2).
	if ctx.UseKeyfiles && ctx.KeyfileKey != nil {
		if keyfile.IsDuplicateKeyfileKey(ctx.KeyfileKey.Bytes()) {
			return perrors.ErrDuplicateKeyfiles
		}
		// SEC-05/WR-01: route the XOR reassignment through setKey for symmetry
		// with the decrypt path. keyfile.XORWithKey allocates a NEW slice, so the
		// old Argon2 backing array would otherwise linger until Close(); setKey
		// zeros it now. Safe here because HKDF has already extracted ctx.Key
		// (encryptComputeAuth read HeaderSubkey, so the stream's PRK is fixed) and
		// the cipher uses the XOR result, not the original key. The pointer-identity
		// guard means the no-keyfile path (this branch skipped) is never wiped.
		ctx.setKey(keyfile.XORWithKey(ctx.Key.Bytes(), ctx.KeyfileKey.Bytes()))
	}
	key := ctx.Key.Bytes()

	// Read remaining subkeys
	macSubkey, err := ctx.SubkeyReader.MACSubkey()
	if err != nil {
		return err
	}
	defer crypto.SecureZero(macSubkey)

	serpentKey, err := ctx.SubkeyReader.SerpentKey()
	if err != nil {
		return err
	}
	defer crypto.SecureZero(serpentKey)

	// Create MAC
	mac, err := crypto.NewMAC(macSubkey, req.Paranoid)
	if err != nil {
		return err
	}

	// Create cipher suite
	cipherSuite, err := crypto.NewCipherSuite(
		key,
		ctx.Header.Nonce,
		serpentKey,
		ctx.Header.SerpentIV,
		mac,
		ctx.SubkeyReader.Reader(),
		req.Paranoid,
	)
	if err != nil {
		return err
	}
	ctx.CipherSuite = cipherSuite

	// Open files
	fin, closeInput, err := ctx.openInput()
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	if closeInput {
		defer func() { _ = fin.Close() }()
	}

	fout, err := ctx.stagedOutputFile()
	if err != nil {
		return fmt.Errorf("open output: %w", err)
	}
	if _, err := fout.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("seek output: %w", err)
	}

	reader, err := ctx.TempZipReader(fin)
	if err != nil {
		return err
	}
	reader = newPayloadReader(reader)

	// Encrypt loop
	ctx.SetCanCancel(true)
	startTime := time.Now()
	var done int64
	var counter int64

	// Get buffers from pool to reduce GC pressure
	src := util.GetMiBBuffer()
	defer util.PutMiBBuffer(src)
	dst := util.GetMiBBuffer()
	defer util.PutMiBBuffer(dst)

	for {
		if ctx.IsCancelled() {
			return ctx.CancellationError()
		}

		n, readErr := io.ReadFull(reader, src)
		if n > 0 {
			srcData := src[:n]
			dstData := dst[:n]

			// Encrypt: Serpent -> XChaCha20 -> MAC
			ctx.CipherSuite.Encrypt(dstData, srcData)

			// Apply Reed-Solomon if enabled
			var writeData []byte
			if req.ReedSolomon {
				enc, err := encoding.EncodeRSPayloadBlock(dstData, req.RSCodecs)
				if err != nil {
					return fmt.Errorf("rs encode payload: %w", err)
				}
				writeData = enc
			} else {
				writeData = dstData
			}

			if _, err := fout.Write(writeData); err != nil {
				return fmt.Errorf("write ciphertext: %w", err)
			}

			done += int64(n)
			counter += int64(util.MiB)

			progress, speed, eta := util.TransferStats(done, ctx.Total, startTime)
			ctx.reportProgress(progress, legacyprogress.Percent(progress, false))
			ctx.reportStatus(legacyprogress.Rate(legacyprogress.Encrypting, speed, eta))

			// Rekey every 60 GiB
			if counter >= crypto.RekeyThreshold {
				if err := ctx.CipherSuite.Rekey(); err != nil {
					return err
				}
				counter = 0
			}
		}

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read input: %w", readErr)
		}
	}

	// Sync to ensure all encrypted data is written before finalize
	if err := fout.Sync(); err != nil {
		return fmt.Errorf("sync output: %w", err)
	}

	return nil
}

func encryptFinalize(ctx *OperationContext, req *EncryptRequest) error {
	ctx.reportStatus(legacyprogress.WritingValues.Status())

	fout, err := ctx.stagedOutputFile()
	if err != nil {
		return fmt.Errorf("open output for auth: %w", err)
	}

	// Write auth values
	offset := header.AuthValuesOffset(len(ctx.Header.Comments))
	err = header.WriteAuthValues(
		fout,
		offset,
		ctx.Header.KeyHash,
		ctx.Header.KeyfileHash,
		ctx.CipherSuite.Sum(),
		req.RSCodecs,
	)
	if err != nil {
		return err
	}

	if req.Deniability {
		if err := wrapLegacyEncryptionStage(ctx, req.Password); err != nil {
			return err
		}
	}
	if err := req.ValidateOutputSafety(); err != nil {
		return err
	}
	if ctx.IsCancelled() {
		return ctx.CancellationError()
	}
	if err := ctx.publishStagedOutput(); err != nil {
		return fmt.Errorf("publish output: %w", err)
	}
	outputInfo := ctx.publishedOutputInfo

	if req.Split {
		ctx.reportStatus(legacyprogress.Splitting.Status())
		if outputInfo == nil {
			return errors.New("published output identity is unavailable")
		}
		_, err := fileops.Split(fileops.SplitOptions{
			InputPath:     req.OutputFile,
			ExpectedInput: outputInfo,
			ChunkSize:     req.ChunkSize,
			Unit:          req.ChunkUnit,
			Transfer:      ctx.reportTransfer,
			Cancel: func() bool {
				return ctx.IsCancelled()
			},
		})
		if err != nil {
			return err
		}

		removed, err := fileops.RemoveIfSameFile(req.OutputFile, outputInfo)
		if err != nil {
			return fmt.Errorf("remove unsplit output: %w", err)
		}
		if !removed {
			if _, err := os.Lstat(req.OutputFile); err == nil {
				return fmt.Errorf("unsplit output path %q changed during splitting; refusing to remove it", req.OutputFile)
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("inspect unsplit output after splitting: %w", err)
			}
		}
	}
	return nil
}

// spoolInputInfo preserves archive metadata while excluding private AEAD tags.
type spoolInputInfo struct {
	os.FileInfo
	length int64
}

func (info spoolInputInfo) Size() int64 { return info.length }
