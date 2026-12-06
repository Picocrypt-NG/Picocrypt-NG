package volume

import (
	"Picocrypt-NG/internal/crypto"
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/keyfile"
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/log"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/util"
	"archive/zip"
	"compress/flate"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	perrors "Picocrypt-NG/internal/errors"

	pwnorm "Picocrypt-NG/internal/password"
)

// newPayloadReader is identity in production; tests replace it to inject short
// reads and check that the io.ReadFull loops reassemble full blocks.
var newPayloadReader = func(r io.Reader) io.Reader { return r }

// Decrypt performs a complete volume decryption operation.
// This is the main entry point for decryption.
// If ctx is nil, a background context is used.
func Decrypt(ctx context.Context, req *DecryptRequest) (retErr error) {
	if req != nil && req.LegacyMetadata != nil {
		*req.LegacyMetadata = header.LegacyMetadata{}
	}
	if req != nil && req.OutputCleanupWarning != nil {
		*req.OutputCleanupWarning = nil
	}
	if err := validateRecombineExpectedInputs(req); err != nil {
		return err
	}
	if err := req.validateInputPath(); err != nil {
		return err
	}
	if err := validateEncryptedDecryptOutput(req); err != nil {
		return err
	}
	preparedInput, err := PrepareDecryptInputContext(ctx, req.InputFile, req.Recombine)
	if err != nil {
		return err
	}
	// This entry point owns preparedInput too, so withhold stdout authority
	// until its final close succeeds. DecryptPrepared borrows that descriptor.
	var output *fileops.EncryptedSpool
	var metadata header.LegacyMetadata
	var outputCleanupWarning error
	operationReq := req
	if req.EncryptedOutput != nil || req.LegacyMetadata != nil || req.OutputCleanupWarning != nil {
		copyReq := *req
		if req.EncryptedOutput != nil {
			copyReq.EncryptedOutput = &output
		}
		if req.LegacyMetadata != nil {
			copyReq.LegacyMetadata = &metadata
		}
		if req.OutputCleanupWarning != nil {
			copyReq.OutputCleanupWarning = &outputCleanupWarning
		}
		operationReq = &copyReq
	}
	defer func() {
		retErr = errors.Join(retErr, preparedInput.Close())
		if retErr != nil {
			retErr = errors.Join(retErr, outputCleanupWarning, output.Close())
		} else {
			if req.EncryptedOutput != nil {
				*req.EncryptedOutput = output
			}
			if req.LegacyMetadata != nil {
				*req.LegacyMetadata = metadata
			}
			if req.OutputCleanupWarning != nil {
				*req.OutputCleanupWarning = outputCleanupWarning
			}
		}
	}()
	return DecryptPrepared(ctx, operationReq, preparedInput)
}

// DecryptPrepared decrypts using the exact descriptor routed before a caller
// collected credentials. The input is borrowed and must remain open until this
// function returns.
func DecryptPrepared(ctx context.Context, req *DecryptRequest, preparedInput *PreparedDecryptInput) error {
	if req != nil && req.LegacyMetadata != nil {
		*req.LegacyMetadata = header.LegacyMetadata{}
	}
	if req != nil && req.OutputCleanupWarning != nil {
		*req.OutputCleanupWarning = nil
	}
	if err := validateRecombineExpectedInputs(req); err != nil {
		return err
	}
	if err := validateEncryptedDecryptOutput(req); err != nil {
		return err
	}
	if err := req.validatePrepared(preparedInput); err != nil {
		return err
	}
	return decryptPrepared(ctx, req, preparedInput)
}

func validateRecombineExpectedInputs(req *DecryptRequest) error {
	if req != nil && req.RecombineExpectedInputs != nil && !req.Recombine {
		return errors.New("RecombineExpectedInputs requires Recombine")
	}
	return nil
}

func decryptPrepared(ctx context.Context, req *DecryptRequest, preparedInput *PreparedDecryptInput) (retErr error) {
	opCtx := NewDecryptContext(ctx, req)
	opCtx.protectedInputInfos = append([]os.FileInfo(nil), preparedInput.inputInfos...)
	defer func() {
		if panicValue := recover(); panicValue != nil {
			cleanupErr := errors.Join(opCtx.Close(), opCtx.outputCleanupWarning)
			if err := opCtx.cleanupRecombinedFile(); err != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("cleanup recombined input: %w", err))
			}
			fileops.RepanicWithCleanup(panicValue, cleanupErr)
		}
		retErr = finishLegacyDecrypt(opCtx, req, retErr)
		if retErr == nil && req.LegacyMetadata != nil {
			*req.LegacyMetadata = opCtx.Header.LegacyMetadata(opCtx.headerAuthenticated)
		}
	}() // Secure zeroing of key material and fail-loud temporary-file cleanup

	log.Info("starting decryption", log.String("input", req.InputFile))

	// Preprocess (recombine split input and remove deniability).
	if err := decryptPreprocess(opCtx, req, preparedInput); err != nil {
		return err
	}

	// Read the header.
	if err := decryptReadHeader(opCtx, req); err != nil {
		return err
	}

	// Derive keys, process keyfiles, and verify authentication,
	// trying each password normalization form (NFC/NFD/raw) until one
	// authenticates (#19). On success the winning form is left on the context so
	// the verify-first and RS-retry re-derivations reuse it.
	if err := decryptDeriveProcessVerify(opCtx, req); err != nil {
		return err
	}

	// Optionally verify the MAC before decryption.
	// This addresses security audit recommendation PCC-004: authenticate ciphertext
	// before decrypting. Slower but ensures we never decrypt attacker-controlled data.
	if req.VerifyFirst {
		if err := decryptVerifyMACFirst(opCtx, req); err != nil {
			return err
		}

		// Re-derive keys to reset HKDF stream for actual decryption
		if err := decryptDeriveKeys(opCtx, req); err != nil {
			return err
		}
		if err := decryptProcessKeyfiles(opCtx, req); err != nil {
			return err
		}
		if err := decryptVerifyAuth(opCtx, req); err != nil {
			return err
		}
	}

	// Decrypt the payload.
	if err := decryptPayload(opCtx, req); err != nil {
		return err
	}

	// Finalize (verify MAC, clean up, auto-unzip).
	if err := decryptFinalize(opCtx, req); err != nil {
		return err
	}

	log.Info("decryption completed successfully")
	return nil
}

func decryptPreprocess(ctx *OperationContext, req *DecryptRequest, preparedInput *PreparedDecryptInput) (retErr error) {
	inputFile := req.InputFile
	var (
		input      *os.File
		inputOwned bool
	)
	// Recombined input is locally owned until deniability closes it or the
	// context accepts the descriptor. Reporter callbacks can panic before that
	// transfer, so the outer context cleanup cannot close this handle for us.
	defer func() {
		panicValue := recover()
		var closeErr error
		if inputOwned {
			closeErr = input.Close()
			input = nil
			inputOwned = false
			if closeErr != nil {
				closeErr = fmt.Errorf("close preprocessing input: %w", closeErr)
			}
		}
		if panicValue != nil {
			fileops.RepanicWithCleanup(panicValue, closeErr)
		}
		retErr = errors.Join(retErr, closeErr)
	}()

	// Recombine split chunks if needed
	if req.Recombine {
		firstChunk, err := preparedInput.rewindRouted()
		if err != nil {
			return fmt.Errorf("open prepared chunk zero: %w", err)
		}
		inputBase := inputFile
		if base, ok := fileops.SplitChunkBase(inputFile); ok {
			inputBase = base
		}

		outputPath := inputBase
		stage, err := prepareLegacyRecombineStage(inputBase, req.OutputFile, preparedInput.inputInfos, req.Deniability, req.EncryptedOutput != nil)
		if err != nil {
			return err
		}
		var stageFile *os.File
		if stage != nil {
			ctx.recombinedStage = stage
			outputPath = stage.Path()
			stageFile = stage.File()
		}
		var (
			recombinedInfo os.FileInfo
			chunkInfos     []os.FileInfo
		)
		err = fileops.Recombine(fileops.RecombineOptions{
			InputBase:      inputBase,
			OutputPath:     outputPath,
			Output:         stageFile,
			OutputInfo:     &recombinedInfo,
			InputInfos:     &chunkInfos,
			ExpectedInputs: preparedInput.inputInfos,
			FirstChunk:     firstChunk,
			ValidateFirstChunk: func(*os.File) error {
				ctx.reportStatus(legacyprogress.RecombiningChunks.Status())
				return nil
			},
			Transfer: ctx.reportTransfer,
			Cancel: func() bool {
				return ctx.IsCancelled()
			},
		})
		if err != nil {
			return err
		}
		// Retain the recombined file identity so cleanup cannot unlink a
		// replacement planted at the same pathname.
		if err := ctx.rememberRecombinedFile(outputPath, recombinedInfo); err != nil {
			return err
		}
		if len(chunkInfos) == 0 || !os.SameFile(preparedInput.info, chunkInfos[0]) {
			return errors.New("recombined input identities do not include prepared chunk zero")
		}
		ctx.protectedInputInfos = append(ctx.protectedInputInfos, chunkInfos...)
		ctx.TempFile = outputPath
		inputFile = outputPath

		// Open the completed operation-owned volume once and retain this exact
		// descriptor through deniability removal or legacy payload processing.
		input = stageFile
		if input == nil {
			input, err = fileops.OpenRegularReadNoSymlink(outputPath)
			if err != nil {
				return fmt.Errorf("open recombined input: %w", err)
			}
			inputOwned = true
		}
		currentInfo, err := input.Stat()
		if err != nil {
			return fmt.Errorf("inspect recombined input: %w", err)
		}
		if !os.SameFile(recombinedInfo, currentInfo) {
			return errors.New("recombined input path changed before use")
		}
	} else {
		var err error
		input, err = preparedInput.rewindRouted()
		if err != nil {
			return fmt.Errorf("open prepared input: %w", err)
		}
	}

	// Remove deniability wrapper if present
	if req.Deniability {
		var expectedInput os.FileInfo
		if ctx.RecombinedFile == inputFile {
			expectedInput = ctx.recombinedInfo
		}
		decrypted, err := removeDeniability(
			ctx.Ctx,
			inputFile,
			req.Password,
			ctx.Reporter,
			req.RSCodecs,
			expectedInput,
			input,
			ctx.recombinedStage,
		)
		if inputOwned {
			closeErr := input.Close()
			input = nil
			inputOwned = false
			if err == nil && closeErr != nil {
				return errors.Join(
					fmt.Errorf("close recombined deniability input: %w", closeErr),
					decrypted.Cleanup(),
				)
			}
			if err != nil {
				err = errors.Join(err, closeErr)
			}
		}
		if err != nil {
			return err
		}

		// Note: if we recombined, the recombined file path is stored in ctx.RecombinedFile
		// for cleanup after decryption completes (see decryptFinalize)

		ctx.adoptTempInput(decrypted)
		inputFile = decrypted.Path()
		input = decrypted.File()
	}

	ctx.InputFile = inputFile

	// Pin and classify the final post-processed descriptor before header parsing,
	// KDF work, or any output allocation. Every later decrypt step reuses it.
	if err := ctx.pinLegacyDecryptInput(input, inputOwned); err != nil {
		return fmt.Errorf("open final input: %w", err)
	}
	inputOwned = false
	fin := input
	stat, err := fin.Stat()
	if err != nil {
		return fmt.Errorf("stat input: %w", err)
	}
	ctx.Total = stat.Size() - int64(header.BaseHeaderSize)

	return nil
}

func decryptReadHeader(ctx *OperationContext, req *DecryptRequest) error {
	fin, err := ctx.openLegacyDecryptInput()
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}
	ctx.reportStatus(legacyprogress.ReadingValues.Status())

	reader := header.NewReader(fin, req.RSCodecs)
	result, err := reader.ReadHeader()
	if err != nil {
		return fmt.Errorf("read header: %w", err)
	}

	ctx.Header = result.Header

	// Handle decode errors
	if result.DecodeError != nil {
		if req.ForceDecrypt {
			markForcedOutputUntrusted(ctx, req)
		} else {
			return fmt.Errorf("header damaged: %w", result.DecodeError)
		}
	}

	// Update total size with comment length
	ctx.Total -= int64(len(ctx.Header.Comments)) * 3

	// Check for legacy v1
	ctx.IsLegacyV1 = ctx.Header.IsLegacyV1()

	// Determine if keyfiles are needed based on header
	ctx.UseKeyfiles = ctx.Header.Flags.UseKeyfiles

	return nil
}

func decryptDeriveKeys(ctx *OperationContext, req *DecryptRequest) error { //nolint:unparam // (ctx, req) signature shared by decrypt steps; req unused here by design
	ctx.reportStatus(legacyprogress.DerivingKey.Status())

	key, err := admittedVolumeKey(ctx.Ctx, ctx.passwordBytes.Bytes(), ctx.Header.Salt, ctx.Header.Flags.Paranoid)
	if err != nil {
		return err
	}
	// SEC-05/WR-01: on the full-RS retry this re-runs, orphaning the prior key; setKey
	// zeros the old backing array before reassigning (no-op on the first pass).
	ctx.setKey(key)

	return nil
}

func decryptProcessKeyfiles(ctx *OperationContext, req *DecryptRequest) error {
	if !ctx.UseKeyfiles {
		ctx.KeyfileHash = make([]byte, 32)
		return nil
	}

	if len(req.Keyfiles) == 0 {
		return perrors.NewValidationError("keyfiles", "keyfiles required but none provided")
	}

	ctx.reportStatus(legacyprogress.ReadingKeyfiles.Status())

	result, err := keyfile.Process(req.Keyfiles, ctx.Header.Flags.KeyfileOrdered, func(p float32) {
		ctx.UpdateProgress(p, "")
	})
	if err != nil {
		return err
	}

	// SEC-05/WR-01: on the full-RS retry this re-runs, orphaning the prior keyfile
	// key; setKeyfileKey zeros the old backing array before reassigning.
	ctx.setKeyfileKey(result.Key)
	ctx.KeyfileHash = result.Hash

	return nil
}

func decryptVerifyAuth(ctx *OperationContext, req *DecryptRequest) error {
	ctx.headerAuthenticated = false
	ctx.reportStatus(legacyprogress.CalculatingValues.Status())

	if ctx.IsLegacyV1 {
		// v1: HKDF initialized AFTER keyfile XOR
		// First verify password using SHA3-512(key)
		authResult := header.VerifyV1Header(ctx.Key.Bytes(), ctx.Header)

		if !authResult.Valid {
			if req.ForceDecrypt {
				markForcedOutputUntrusted(ctx, req)
			} else {
				return header.NewPasswordError()
			}
		}

		// Verify keyfiles
		if ctx.UseKeyfiles {
			if !header.VerifyKeyfileHash(ctx.KeyfileHash, ctx.Header.KeyfileHash) {
				if req.ForceDecrypt {
					markForcedOutputUntrusted(ctx, req)
				} else {
					return header.NewKeyfileError(ctx.Header.Flags.KeyfileOrdered)
				}
			}
		}

		// For v1, XOR keyfile key into main key BEFORE HKDF, owning the result first.
		if ctx.UseKeyfiles && ctx.KeyfileKey != nil {
			// DATA-02: a legacy v1 volume may have been authored with an
			// even-count duplicate keyfile set whose unordered XOR cancels to
			// all-zeros. Original Picocrypt did not block this, so the volume
			// is already decryptable (its effective key is just the password
			// key). We must NOT block here like the v2 path does (D-11) — we
			// only WARN, mirroring the encrypt-side detection (D-10/D-12). This
			// sits AFTER the v1 SHA3-512(key) password verifier above, so it
			// does not let a wrong-password/tampered volume through.
			if keyfile.IsDuplicateKeyfileKey(ctx.KeyfileKey.Bytes()) {
				log.Warn("duplicate keyfiles detected (keys cancel out)")
				ctx.reportStatus(legacyprogress.DuplicateKeyfilesWarning.Status())
			}
			// XORWithKey returns a NEW slice; setKey zeros the orphaned Argon2
			// backing array and adopts the result. No two-step window.
			ctx.setKey(keyfile.XORWithKey(ctx.Key.Bytes(), ctx.KeyfileKey.Bytes()))
		}
		// (no keyfiles: ctx.Key already holds the password key — self-assign-safe)

		// Initialize HKDF with the (possibly XORed) owned key.
		hkdfStream := crypto.NewHKDFStream(ctx.Key.Bytes(), ctx.Header.HKDFSalt)
		ctx.SubkeyReader = crypto.NewSubkeyReader(hkdfStream)
	} else {
		// v2: HKDF initialized BEFORE keyfile XOR
		hkdfStream := crypto.NewHKDFStream(ctx.Key.Bytes(), ctx.Header.HKDFSalt)
		ctx.SubkeyReader = crypto.NewSubkeyReader(hkdfStream)

		// Read header subkey for verification
		subkeyHeader, err := ctx.SubkeyReader.HeaderSubkey()
		if err != nil {
			return err
		}
		defer crypto.SecureZero(subkeyHeader)

		// Verify header MAC
		authResult := header.VerifyV2Header(subkeyHeader, ctx.Header, ctx.KeyfileHash)
		ctx.headerAuthenticated = authResult.Valid

		if !authResult.Valid {
			if req.ForceDecrypt {
				markForcedOutputUntrusted(ctx, req)
			} else {
				// Could be password or tampered header
				return header.NewV2PasswordOrTamperError()
			}
		}

		// Verify keyfiles separately for better error messages
		if ctx.UseKeyfiles {
			if !header.VerifyKeyfileHash(ctx.KeyfileHash, ctx.Header.KeyfileHash) {
				if req.ForceDecrypt {
					markForcedOutputUntrusted(ctx, req)
				} else {
					return header.NewKeyfileError(ctx.Header.Flags.KeyfileOrdered)
				}
			}
		}

		// For v2, XOR keyfile key AFTER HKDF init
		if ctx.UseKeyfiles && ctx.KeyfileKey != nil {
			if keyfile.IsDuplicateKeyfileKey(ctx.KeyfileKey.Bytes()) {
				return perrors.ErrDuplicateKeyfiles
			}
			// SEC-05/WR-01: XORWithKey returns a NEW slice; setKey zeros the orphaned
			// Argon2 backing array before reassigning.
			ctx.setKey(keyfile.XORWithKey(ctx.Key.Bytes(), ctx.KeyfileKey.Bytes()))
		}
	}

	return nil
}

// A valid ciphertext MAC cannot undo an earlier forced authentication bypass.
func markForcedOutputUntrusted(ctx *OperationContext, req *DecryptRequest) {
	ctx.Kept = true
	if req.Kept != nil {
		*req.Kept = true
	}
}

// decryptDeriveProcessVerify derives keys, processes keyfiles and checks header
// authentication for up to five forms from pwnorm.Candidates. Selection uses the
// v1 password-key hash or v2 header MAC, not the payload MAC.
// Only a password/tamper rejection advances to the next form; keyfile,
// derivation and other failures return immediately. The winning form stays on
// ctx.passwordBytes so verify-first and RS retries derive the same key.
// Native ForceDecrypt uses only the raw password because it may bypass failed
// header checks; it cannot use them to select a normalization form.
func decryptDeriveProcessVerify(ctx *OperationContext, req *DecryptRequest) error {
	var candidates [][]byte
	if req.ForceDecrypt {
		// Own a copy so setPasswordBytes adopts an independent slice (it may zero
		// the predecessor); never alias the caller's req.Password backing array.
		candidates = [][]byte{append([]byte(nil), req.Password...)}
	} else {
		candidates = pwnorm.Candidates(req.Password)
	}
	defer crypto.SecureZeroMultiple(candidates...)

	var lastErr error
	for i, cand := range candidates {
		// The context owns this candidate through verify-first and RS retries;
		// untried candidates remain owned by the deferred cleanup above.
		candidates[i] = nil
		ctx.setPasswordBytes(cand)

		if err := decryptDeriveKeys(ctx, req); err != nil {
			return err
		}
		if err := decryptProcessKeyfiles(ctx, req); err != nil {
			return err
		}
		err := decryptVerifyAuth(ctx, req)
		if err == nil {
			return nil
		}
		if !header.IsPasswordError(err) || i == len(candidates)-1 {
			return err
		}
		lastErr = err
	}
	return lastErr
}

// reDeriveForRetry resets the key-derivation state before a full-RS decode retry.
//
// IN-03: both the decryptFinalize retry and the verify-first (DATA-01) retry must
// re-run the SAME three-step sequence — decryptDeriveKeys → decryptProcessKeyfiles
// → decryptVerifyAuth — in this exact order so the HKDF stream and keyfile XOR
// reset correctly (re-derive the key BEFORE any v1/v2 keyfile XOR so it is never
// double-XORed, re-set the keyfile key/hash, and rebuild the SubkeyReader). This is
// a pure extraction of the previously-duplicated sequence: a single source of truth
// keeps the two AUDIT-CRITICAL retry paths in lockstep. It performs NO additional
// work and changes NO behavior, MAC, output, or on-disk format.
func reDeriveForRetry(ctx *OperationContext, req *DecryptRequest) error {
	if err := decryptDeriveKeys(ctx, req); err != nil {
		return err
	}
	if err := decryptProcessKeyfiles(ctx, req); err != nil {
		return err
	}
	return decryptVerifyAuth(ctx, req)
}

// verifyFirstProgressDelta returns how many bytes to advance the verify-first pass's
// progress counter for a read of n on-disk bytes.
//
// VER-03 (D-13/D-14, mechanism a): advance by the ACTUAL bytes read, n, for BOTH the
// Reed-Solomon and plain cases. ctx.Total is the raw on-disk ciphertext byte count
// (filesize - headerSize - comments*3, decrypt.go:160,192) and the verify loop reads
// exactly those on-disk bytes — so `done` must track n to stay faithful to ctx.Total.
// The previous code advanced by a FIXED full-block size for RS volumes, which
// over-counts on the final partial read and pushes `done` past ctx.Total. util.Statify
// masked the visible fraction with its <=1.0 clamp, but the counter was unfaithful;
// advancing by n is monotonic, never overshoots ctx.Total, and reaches it exactly at
// EOF (== 50% in pass-1 terms). This is verify-pass-only and display-only: it does not
// touch the decrypt-pass increment (decrypt.go), the MAC, output bytes, the on-disk
// format, or util.Statify.
func verifyFirstProgressDelta(n int) int64 {
	return int64(n)
}

// decryptVerifyMACFirst performs a verification-only pass to check MAC before decryption.
// This addresses security audit recommendation PCC-004: the ciphertext is authenticated
// BEFORE any decryption occurs, ensuring we never apply crypto to attacker-controlled data.
//
// Trade-off: This doubles the I/O time since we read the file twice.
// The MAC is computed over ciphertext, so we can verify without decrypting.
//
// It runs the fast RS decode first (matching the decrypt pass's first pass); on a
// MAC mismatch with Reed-Solomon enabled it retries once with full RS correction
// (DATA-01) via decryptVerifyMACFirstWithDecode.
func decryptVerifyMACFirst(ctx *OperationContext, req *DecryptRequest) error {
	return decryptVerifyMACFirstWithDecode(ctx, req, true)
}

// decryptVerifyMACFirstWithDecode is the verify-first pass body, parameterized by
// fastDecode (sibling shape to decryptPayloadWithFastDecode):
//   - fastDecode=true:  skip RS error correction (fast path, matches the decrypt
//     pass's first pass). This is what the single call site uses.
//   - fastDecode=false: full RS error correction — the DATA-01 one-shot retry,
//     entered only on a MAC mismatch when Reed-Solomon is enabled.
//
// DATA-01 / Pitfall 4 (LOCKED guard rule): the retry guard is LOCAL — the
// fastDecode recursion parameter. It MUST NOT touch or reuse ctx.TriedFullRSDecode,
// which is owned exclusively by decryptFinalize; reusing it would disable the
// decrypt-pass retry or risk infinite recursion. The fastDecode=false invocation
// never recurses again, so the retry is one-shot (T-03-05).
func decryptVerifyMACFirstWithDecode(ctx *OperationContext, req *DecryptRequest, fastDecode bool) error {
	ctx.reportStatus(legacyprogress.VerifyingIntegrity.Status())

	// Read remaining subkeys (same order as decryptPayload)
	macSubkey, err := ctx.SubkeyReader.MACSubkey()
	if err != nil {
		return err
	}
	defer crypto.SecureZero(macSubkey)

	// Skip serpent key read to maintain HKDF stream position
	serpentKey, err := ctx.SubkeyReader.SerpentKey()
	if err != nil {
		return err
	}
	defer crypto.SecureZero(serpentKey)

	// Create MAC for verification
	mac, err := crypto.NewMAC(macSubkey, ctx.Header.Flags.Paranoid)
	if err != nil {
		return err
	}

	// Open input file
	fin, err := ctx.openLegacyDecryptInput()
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}

	// Skip past header
	headerSize := header.HeaderSize(len(ctx.Header.Comments))
	if _, err := fin.Seek(int64(headerSize), 0); err != nil {
		return fmt.Errorf("seek past header: %w", err)
	}

	// Verification loop - read ciphertext and update MAC without decrypting
	ctx.SetCanCancel(true)
	startTime := time.Now()
	var done int64 // display-only progress counter (drives util.Statify)
	// WR-02: `read` is a dedicated on-disk byte counter used SOLELY to detect the
	// final chunk for RS unpadding (isLast). It is deliberately decoupled from the
	// display-only `done` counter: decodeWithRSFast only unpads the last RS chunk
	// when isLast && padded, and a wrong isLast would unpad the wrong block and
	// corrupt the MAC input (turning a valid volume into a false ErrAuthFailed). By
	// tracking the actual bytes read here, isLast stays correct even if `done`'s
	// display semantics ever change (e.g. a future fixed-block increment), and the
	// fast first pass and the full-RS verify retry detect the final chunk identically.
	var read int64

	reedsolo := ctx.Header.Flags.ReedSolomon
	padded := ctx.Header.Flags.Padded

	// Pre-allocate buffer outside loop to reduce GC pressure
	var srcBufSize int
	if reedsolo {
		srcBufSize = encoding.RSEncodedBlockSize
	} else {
		srcBufSize = util.MiB
	}
	src := make([]byte, srcBufSize)

	reader := newPayloadReader(io.Reader(fin))

	for {
		if ctx.IsCancelled() {
			return ctx.CancellationError()
		}

		n, readErr := io.ReadFull(reader, src)
		if n > 0 {
			srcData := src[:n]
			var data []byte

			// Advance the on-disk byte counter BEFORE deriving isLast so the check
			// reflects this read's bytes (matches the prior `done+int64(n)` basis,
			// since done was advanced by the actual bytes read on earlier iterations).
			read += int64(n)
			isLast := read >= ctx.Total

			// Decode Reed-Solomon if enabled. fastDecode mirrors the decrypt pass:
			// true skips RS error correction (fast path); false (the DATA-01 retry)
			// applies full RS correction to repair correctable damage.
			if reedsolo {
				var decErr error
				data, decErr = decodeWithRSFast(srcData, req.RSCodecs, isLast, padded, req.ForceDecrypt, fastDecode)
				if decErr != nil && !req.ForceDecrypt {
					return decErr
				}
			} else {
				data = srcData
			}

			// Update MAC with ciphertext (no decryption!)
			mac.Write(data)

			done += verifyFirstProgressDelta(n) // display only

			progress, speed, eta := util.TransferStats(done, ctx.Total, startTime)
			ctx.reportProgress(progress/2, legacyprogress.Percent(progress/2, true)) // Show 0-50% for pass 1
			ctx.reportStatus(legacyprogress.Rate(legacyprogress.Verifying, speed, eta))

			// No rekey handling here: the verify pass holds no cipher to rekey. It
			// MACs the identical ciphertext bytes with the identical keyed MAC
			// subkey as the decrypt pass, and Rekey() only reseeds the cipher
			// nonce/IV (never the MAC), so the verify MAC matches the decrypt-pass
			// MAC across the 60 GiB rekey boundary without any rekeying.
		}

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read input: %w", readErr)
		}
	}

	// Verify MAC
	computedMAC := mac.Sum(nil)
	if subtle.ConstantTimeCompare(computedMAC, ctx.Header.AuthTag) != 1 {
		if req.ForceDecrypt {
			// Continue anyway - user forced it
			ctx.reportStatus(legacyprogress.MACVerificationFailedContinuing.Status())
		} else if ctx.Header.Flags.ReedSolomon && fastDecode {
			// DATA-01: the fast verify pass skips RS error correction, so
			// correctable damage (<= 4 errors / 136-byte block) yields wrong
			// ciphertext -> MAC mismatch. Before rejecting, retry the verify pass
			// ONCE with full RS correction (fastDecode=false), mirroring
			// decryptFinalize's guarded retry. Only reject if the full-RS verify
			// ALSO fails — a genuinely forged MAC (damage beyond the RS budget)
			// still returns ErrAuthFailed (PCC-004 fail-closed; T-03-04).
			//
			// State reset before recursing: the verify pass consumed MACSubkey()
			// and SerpentKey() from ctx.SubkeyReader (one-shot reads), so re-derive
			// keys + rebuild the HKDF stream first — otherwise the recursive read
			// errors with "subkey already consumed". The verify pass writes no
			// output, so there is no staged plaintext to reset.
			ctx.reportStatus(legacyprogress.RepairingVerifying.Status())
			if err := reDeriveForRetry(ctx, req); err != nil {
				return err
			}
			// One-shot: fastDecode=false never recurses again (T-03-05).
			return decryptVerifyMACFirstWithDecode(ctx, req, false)
		} else {
			return perrors.ErrAuthFailed
		}
	}

	ctx.reportStatus(legacyprogress.IntegrityVerifiedDecrypting.Status())
	return nil
}

func decryptPayload(ctx *OperationContext, req *DecryptRequest) error {
	return decryptPayloadWithFastDecode(ctx, req, true) // First pass: fast decode (skip RS error correction)
}

// decryptPayloadWithFastDecode performs the actual decryption.
// When fastDecode is true, RS decoding just returns first 128 bytes (no error correction).
// This matches the original Picocrypt behavior for performance.
func decryptPayloadWithFastDecode(ctx *OperationContext, req *DecryptRequest, fastDecode bool) error {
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
	mac, err := crypto.NewMAC(macSubkey, ctx.Header.Flags.Paranoid)
	if err != nil {
		return err
	}

	// Create cipher suite
	cipherSuite, err := crypto.NewCipherSuite(
		ctx.Key.Bytes(),
		ctx.Header.Nonce,
		serpentKey,
		ctx.Header.SerpentIV,
		mac,
		ctx.SubkeyReader.Reader(),
		ctx.Header.Flags.Paranoid,
	)
	if err != nil {
		return err
	}
	// RS-03: zero the previous suite's key material before replacing it on retry.
	// On the full-RS-decode retry this function runs a second time; without this
	// the prior XChaCha20/Serpent key + MAC state would linger until ctx.Close()
	// at the very end (mirror OperationContext.Close, context.go:266-269).
	if ctx.CipherSuite != nil {
		ctx.CipherSuite.Close()
	}
	ctx.CipherSuite = cipherSuite

	// Open files
	fin, err := ctx.openLegacyDecryptInput()
	if err != nil {
		return fmt.Errorf("open input: %w", err)
	}

	// Skip past header
	headerSize := header.HeaderSize(len(ctx.Header.Comments))
	if _, err := fin.Seek(int64(headerSize), 0); err != nil {
		return fmt.Errorf("seek past header: %w", err)
	}

	var output io.Writer
	if req.EncryptedOutput != nil {
		if err := ctx.beginEncryptedOutput(); err != nil {
			return fmt.Errorf("create encrypted output: %w", err)
		}
		output = ctx.encryptedOutput
	} else {
		if ctx.stagedOutput == nil {
			ctx.stagedOutput, err = fileops.CreatePlaintextSiblingTemp(ctx.OutputFile)
			if err != nil {
				return fmt.Errorf("create output: %w", err)
			}
		} else if err := ctx.resetStagedOutput(); err != nil {
			return fmt.Errorf("reset output: %w", err)
		}
		output, err = ctx.stagedOutputFile()
		if err != nil {
			return err
		}
	}

	// Decrypt loop
	ctx.SetCanCancel(true)
	startTime := time.Now()
	var done int64
	var counter int64

	reedsolo := ctx.Header.Flags.ReedSolomon
	padded := ctx.Header.Flags.Padded

	// Pre-allocate buffers outside loop to reduce GC pressure
	// RS-encoded buffer is larger: 1 MiB * 136/128 = ~1.0625 MiB
	var srcBufSize int
	if reedsolo {
		srcBufSize = encoding.RSEncodedBlockSize
	} else {
		srcBufSize = util.MiB
	}
	src := make([]byte, srcBufSize) // Variable size due to RS encoding
	dst := util.GetMiBBuffer()      // Decrypted data is always <= 1 MiB
	defer util.PutMiBBuffer(dst)

	reader := newPayloadReader(io.Reader(fin))

	for {
		if ctx.IsCancelled() {
			return ctx.CancellationError()
		}

		n, readErr := io.ReadFull(reader, src)
		if n > 0 {
			srcData := src[:n]
			var data []byte

			// Decode Reed-Solomon if enabled
			if reedsolo {
				var decErr error
				data, decErr = decodeWithRSFast(srcData, req.RSCodecs, done+int64(n) >= ctx.Total, padded, req.ForceDecrypt, fastDecode)
				if decErr != nil && !req.ForceDecrypt {
					return decErr
				}
			} else {
				data = srcData
			}

			dstData := dst[:len(data)]

			// Decrypt: MAC -> XChaCha20 -> Serpent
			ctx.CipherSuite.Decrypt(dstData, data)

			written, err := output.Write(dstData)
			if err != nil {
				return fmt.Errorf("write plaintext: %w", err)
			}
			if written != len(dstData) {
				return fmt.Errorf("write plaintext: %w", io.ErrShortWrite)
			}

			if reedsolo {
				done += int64(encoding.RSEncodedBlockSize)
			} else {
				done += int64(n)
			}
			counter += int64(util.MiB)

			progress, speed, eta := util.TransferStats(done, ctx.Total, startTime)
			ctx.reportProgress(progress, legacyprogress.Percent(progress, false))
			if fastDecode {
				ctx.reportStatus(legacyprogress.Rate(legacyprogress.Decrypting, speed, eta))
			} else {
				ctx.reportStatus(legacyprogress.Rate(legacyprogress.Repairing, speed, eta))
			}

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

	// Preserve the ordinary legacy guarantee: staged plaintext reaches the
	// filesystem before the final MAC/publication decision.
	if req.EncryptedOutput == nil {
		stagedOutput, err := ctx.stagedOutputFile()
		if err != nil {
			return err
		}
		if err := stagedOutput.Sync(); err != nil {
			return fmt.Errorf("sync output: %w", err)
		}
	}

	return nil
}

func decryptFinalize(ctx *OperationContext, req *DecryptRequest) error {
	ctx.reportStatus(legacyprogress.ComparingValues.Status())

	// Verify MAC
	computedMAC := ctx.CipherSuite.Sum()
	if subtle.ConstantTimeCompare(computedMAC, ctx.Header.AuthTag) != 1 {
		// MAC verification failed
		// If Reed-Solomon is enabled, retry with full RS error correction (fastDecode=false)
		reedsolo := ctx.Header.Flags.ReedSolomon
		if reedsolo && !ctx.TriedFullRSDecode {
			// RS-03: state reset invariant — the full-RS retry below re-runs the
			// decrypt pipeline from a clean state so a second pass cannot bleed
			// state into (or corrupt) the output. Every mutated piece of state is
			// reset before the retry decode:
			//   - ctx.Key:         re-derived by decryptDeriveKeys BEFORE any v1/v2
			//                      keyfile XOR, so the key is never double-XORed.
			//   - ctx.KeyfileKey/Hash: re-set by decryptProcessKeyfiles.
			//   - ctx.SubkeyReader (HKDF stream): rebuilt by decryptVerifyAuth.
			//   - ctx.CipherSuite: freshly built in decryptPayloadWithFastDecode;
			//                      the previous suite is now Close()'d (key zeroed)
			//                      before reassignment (see that function).
			//   - input offset:    the pinned descriptor is rewound and then seeks
			//                      to the payload for each pass.
			//   - output:          the file stage is reset through its retained
			//                      handle; encrypted stdout discards the owner
			//                      and starts a fresh key/nonce session.
			// The Argon2id re-derivation is intentionally KEPT (D-07); reducing
			// Argon2 passes is Out of Scope — correctness over perf in a paranoid
			// tool. Do NOT cache derived material or skip the re-derive.
			ctx.TriedFullRSDecode = true
			if err := ctx.discardEncryptedOutput(); err != nil {
				return fmt.Errorf("discard rejected encrypted output: %w", err)
			}

			// Re-derive keys (needed to reset HKDF stream); see reDeriveForRetry.
			if err := reDeriveForRetry(ctx, req); err != nil {
				return err
			}

			// Retry with full RS decode (fastDecode=false)
			if err := decryptPayloadWithFastDecode(ctx, req, false); err != nil {
				return err
			}

			// Verify MAC again
			return decryptFinalize(ctx, req)
		}

		if req.ForceDecrypt {
			markForcedOutputUntrusted(ctx, req)
		} else {
			return perrors.ErrCorruptData
		}
	}

	if err := req.ValidateOutputSafety(); err != nil {
		return err
	}
	if err := validatePreparedOutputAliases(req.OutputFile, ctx.protectedInputInfos); err != nil {
		return err
	}

	// Retire both the recombined and the unwrapped volume before publishing
	// plaintext. Release the input pin before deleting their owned stages.
	if err := ctx.releasePinnedLegacyInput(); err != nil {
		return err
	}
	if err := ctx.cleanupRecombinedFile(); err != nil {
		return fmt.Errorf("cleanup recombined input: %w", err)
	}
	if err := ctx.cleanupOwnedTemps(); err != nil {
		return fmt.Errorf("cleanup legacy input intermediate: %w", err)
	}
	if ctx.IsCancelled() {
		return ctx.CancellationError()
	}
	if req.EncryptedOutput != nil {
		if ctx.encryptedOutput == nil {
			return errors.New("encrypted decrypt output is unavailable")
		}
		if err := ctx.encryptedOutput.Seal(); err != nil {
			if ctx.IsCancelled() {
				return errors.Join(ctx.CancellationError(), fmt.Errorf("seal encrypted output: %w", err))
			}
			return fmt.Errorf("seal encrypted output: %w", err)
		}
		return nil
	}

	shouldUnzip := false
	if req.AutoUnzip && !ctx.Kept {
		var err error
		shouldUnzip, err = isStagedOutputZip(ctx)
		if err != nil {
			return err
		}
	}

	// A non-same-level extraction has a dedicated output directory. Build it
	// directly from the still-owned plaintext stage so the directory can be
	// reserved exclusively before any plaintext entry is written. The encrypted
	// input remains untouched throughout extraction.
	if shouldUnzip && !req.SameLevel {
		if err := autoUnzipUnpublishedOutput(ctx, req); err != nil {
			return err
		}
		return nil
	}
	if shouldUnzip && ctx.stagedOutput.UsesPrivateWorkspace() {
		return autoUnzipSharedSameLevel(ctx, req)
	}

	var (
		autoUnzipRoot       *os.Root
		autoUnzipParentPath string
		autoUnzipTargetName string
		autoUnzipRootInfo   os.FileInfo
		autoUnzipPrepared   *fileops.PreparedZIPUnpack
		autoUnzipBudget     *fileops.ZIPResourceBudget
		autoUnzipPrepareErr error
	)
	if shouldUnzip {
		var err error
		autoUnzipRoot, autoUnzipParentPath, autoUnzipTargetName, autoUnzipRootInfo, err = openStagedOutputParent(ctx.stagedOutput, req.OutputFile)
		if err != nil {
			return err
		}
		autoUnzipBudget = fileops.NewZIPResourceBudget()
		if err := pcv3operation.AdmitZIPWorkingMemory(ctx.Ctx, autoUnzipBudget); err != nil {
			return closePinnedAutoUnzipRoot(autoUnzipRoot, err)
		}
		archive, err := ctx.stagedOutputFile()
		if err != nil {
			return closePinnedAutoUnzipRoot(autoUnzipRoot, err)
		}
		autoUnzipPrepared, autoUnzipPrepareErr = fileops.PrepareZIPUnpack(
			archive, autoUnzipParentPath,
			fileops.ZIPReadOptions{Cancel: ctx.IsCancelled, Budget: autoUnzipBudget},
		)
		if autoUnzipPrepared != nil {
			defer autoUnzipPrepared.Close()
		}
		if ctx.IsCancelled() {
			return closePinnedAutoUnzipRoot(autoUnzipRoot, errors.Join(autoUnzipPrepareErr, errors.New("operation cancelled")))
		}
		if errors.Is(autoUnzipPrepareErr, fileops.ErrZIPMetadataLimit) {
			return closePinnedAutoUnzipRoot(autoUnzipRoot, autoUnzipPrepareErr)
		}
	}

	if err := ctx.publishStagedOutput(); err != nil {
		return closePinnedAutoUnzipRoot(autoUnzipRoot, fmt.Errorf("publish output: %w", err))
	}

	if shouldUnzip {
		if autoUnzipPrepareErr != nil {
			// Keep the historical recoverable archive on malformed ZIP/input
			// errors, without reparsing potentially changed metadata after publish.
			return closePinnedAutoUnzipRoot(autoUnzipRoot, fmt.Errorf("unzip: %w", autoUnzipPrepareErr))
		}
		return autoUnzipDecryptedOutput(
			ctx,
			req,
			autoUnzipRoot,
			autoUnzipParentPath,
			autoUnzipTargetName,
			autoUnzipRootInfo,
			autoUnzipPrepared,
			autoUnzipBudget,
		)
	}

	return nil
}

func autoUnzipUnpublishedOutput(ctx *OperationContext, req *DecryptRequest) (retErr error) {
	budget := fileops.NewZIPResourceBudget()
	if err := pcv3operation.AdmitZIPWorkingMemory(ctx.Ctx, budget); err != nil {
		return err
	}
	archive, err := ctx.stagedOutputFile()
	if err != nil {
		return fmt.Errorf("open staged auto-unzip archive: %w", err)
	}
	extractDir, distinctArchivePath, err := autoUnzipExtractionRoot(req.OutputFile)
	if err != nil {
		return err
	}
	var sharedParent *os.Root
	var sharedTarget string
	if distinctArchivePath && ctx.stagedOutput.UsesPrivateWorkspace() {
		sharedParent, _, sharedTarget, _, err = openVacantArchiveParent(ctx.stagedOutput, req.OutputFile)
		if err != nil {
			return err
		}
		defer func() { retErr = closePinnedAutoUnzipRoot(sharedParent, retErr) }()
	}

	outputInfo, err := ctx.stagedOutput.ReserveSiblingDirectory(extractDir)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("auto-unzip extraction root already exists: %s: %w", extractDir, os.ErrExist)
		}
		return fmt.Errorf("reserve auto-unzip output directory: %w", err)
	}

	ctx.reportStatus(legacyprogress.Unzipping.Status())
	unpackErr, workspaceWarning := fileops.UnpackWithWorkspaceWarning(fileops.UnpackOptions{
		Budget:              budget,
		ZipPath:             req.OutputFile,
		ZipFile:             archive,
		ExtractDir:          extractDir,
		ExpectedExtractRoot: outputInfo,
		Transfer:            ctx.reportTransfer,
		Cancel:              ctx.IsCancelled,
	})
	defer func() { retErr = errors.Join(retErr, ctx.recordOutputCleanupWarning(workspaceWarning)) }()
	if unpackErr == nil {
		unpackErr = verifyAutoUnzipExtractionRoot(extractDir, outputInfo)
	}
	if unpackErr == nil {
		if !distinctArchivePath || sharedParent != nil {
			parentInfo := ctx.stagedOutput.TargetParentInfo()
			var vacancyErr error
			if sharedParent != nil {
				vacancyErr = requireVacantArchiveName(sharedParent, sharedTarget)
			}
			return errors.Join(
				retireExtractedArchive(ctx), vacancyErr,
				verifyAutoUnzipParentPath(filepath.Dir(extractDir), parentInfo),
				verifyAutoUnzipExtractionRoot(extractDir, outputInfo),
			)
		}
		parentRoot, _, targetName, _, err := openStagedOutputParent(
			ctx.stagedOutput,
			req.OutputFile,
		)
		if err != nil {
			return err
		}
		if err := ctx.publishStagedOutput(); err != nil {
			return closePinnedAutoUnzipRoot(
				parentRoot,
				fmt.Errorf("publish decrypted archive before final auto-unzip cleanup: %w", err),
			)
		}
		removeErr := removeOwnedAutoUnzipArchiveAt(
			parentRoot,
			targetName,
			ctx.publishedOutputInfo,
		)
		closeErr := closePinnedAutoUnzipRoot(parentRoot, removeErr)
		return errors.Join(
			closeErr,
			verifyAutoUnzipExtractionRoot(extractDir, outputInfo),
		)
	}

	removeErr := ctx.stagedOutput.RemoveSiblingDirectory(extractDir, outputInfo)
	if ctx.IsCancelled() {
		return errors.Join(ctx.CancellationError(), unpackErr, removeErr)
	}
	if errors.Is(unpackErr, fileops.ErrZIPMetadataLimit) {
		return errors.Join(fmt.Errorf("unzip: %w", unpackErr), removeErr)
	}
	if distinctArchivePath {
		var publishErr error
		if sharedParent != nil {
			if sharedArchiveRecoveryAllowed(ctx, unpackErr) {
				publishErr = retainSharedRecoveryArchive(ctx.stagedOutput, sharedParent, req.OutputFile, sharedTarget)
			}
		} else {
			publishErr = ctx.publishStagedOutput()
		}
		var recoveryErr error
		if removeErr != nil {
			recoveryErr = fmt.Errorf(
				"could not roll back the auto-unzip extraction root %s: %w",
				extractDir,
				removeErr,
			)
		}
		if publishErr != nil {
			recoveryErr = errors.Join(
				recoveryErr,
				fmt.Errorf("restore decrypted archive at %s: %w", req.OutputFile, publishErr),
			)
		}
		return errors.Join(fmt.Errorf("unzip: %w", unpackErr), recoveryErr)
	}

	if removeErr == nil {
		if ctx.stagedOutput.UsesPrivateWorkspace() {
			// The parent may have become removable since staging. Its vacant
			// name still carries no authority to replace another file.
			if workspaceWarning != nil || !recoverableZIPError(unpackErr) {
				return fmt.Errorf("unzip: %w", unpackErr)
			}
			root, _, name, _, err := openVacantArchiveParent(ctx.stagedOutput, req.OutputFile)
			if err != nil {
				return errors.Join(unpackErr, err)
			}
			err = retainSharedRecoveryArchive(ctx.stagedOutput, root, req.OutputFile, name)
			return errors.Join(fmt.Errorf("unzip: %w", unpackErr), closePinnedAutoUnzipRoot(root, err))
		}
		if err := ctx.publishStagedOutput(); err != nil {
			return errors.Join(
				fmt.Errorf("unzip: %w", unpackErr),
				fmt.Errorf("restore decrypted archive at %s: %w", req.OutputFile, err),
			)
		}
		return fmt.Errorf("unzip: %w", unpackErr)
	}
	if ctx.stagedOutput.UsesPrivateWorkspace() && errors.Is(removeErr, os.ErrPermission) &&
		workspaceWarning == nil && recoverableZIPError(unpackErr) {
		const recoveryName = "recovered.zip"
		recoveryPath := filepath.Join(extractDir, recoveryName)
		if err := retainArchiveInExtractionDirectory(ctx, extractDir, outputInfo, recoveryName); err != nil {
			return errors.Join(fmt.Errorf("unzip: %w", unpackErr), removeErr, fmt.Errorf("recovery to %q failed: %w", recoveryPath, err))
		}
		return fmt.Errorf("unzip: %w (archive saved at %q)", unpackErr, recoveryPath)
	}
	return errors.Join(
		fmt.Errorf("unzip: %w", unpackErr),
		fmt.Errorf(
			"could not restore the decrypted archive because the extraction directory was not safely removable: %w",
			removeErr,
		),
	)
}

func recoverableZIPError(err error) bool {
	if errors.Is(err, fileops.ErrZIPMetadataLimit) || errors.Is(err, fileops.ErrUnpackCleanupIncomplete) {
		return false
	}
	var corrupt flate.CorruptInputError
	return errors.Is(err, zip.ErrFormat) || errors.Is(err, zip.ErrChecksum) ||
		errors.Is(err, zip.ErrAlgorithm) || errors.As(err, &corrupt)
}

func retainArchiveInExtractionDirectory(ctx *OperationContext, path string, expected os.FileInfo, name string) (retErr error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	linked := false
	defer func() {
		retErr = errors.Join(retErr, root.Close())
		if linked && retErr != nil {
			retErr = fmt.Errorf("recovery archive may exist in the originally selected directory for %q: %w", filepath.Join(path, name), retErr)
		}
	}()
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { retErr = errors.Join(retErr, directory.Close()) }()
	verify := func() error {
		if !dircustody.PrivateCleanupAllowed(directory, expected) {
			return errors.New("private extraction directory custody could not be verified")
		}
		return errors.Join(
			verifyAutoUnzipParentPath(filepath.Dir(path), ctx.stagedOutput.TargetParentInfo()),
			verifyAutoUnzipExtractionRoot(path, expected),
		)
	}
	if err := verify(); err != nil {
		return err
	}
	if names, err := directory.Readdirnames(1); err != io.EOF || len(names) != 0 {
		return errors.Join(errors.New("recovery requires an empty extraction directory"), err)
	}
	if ctx.IsCancelled() {
		return ctx.CancellationError()
	}
	if err := ctx.stagedOutput.RetainArchiveNoReplace(root, name); err != nil {
		return err
	}
	linked = true
	return verify()
}

func verifyAutoUnzipExtractionRoot(path string, expected os.FileInfo) error {
	current, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("inspect completed auto-unzip output: %w", err)
	}
	if expected == nil || !current.IsDir() || !os.SameFile(expected, current) {
		return errors.New("auto-unzip output directory changed during extraction")
	}
	return nil
}

func autoUnzipExtractionRoot(outputPath string) (string, bool, error) {
	if !strings.HasSuffix(outputPath, ".zip") {
		return outputPath, false, nil
	}
	base := strings.TrimSuffix(filepath.Base(outputPath), ".zip")
	if base == "" || base == "." {
		return "", false, errors.New("auto-unzip output must have a name before the .zip suffix")
	}
	return filepath.Join(filepath.Dir(outputPath), base), true, nil
}

func openStagedOutputParent(
	stage *fileops.StagedFile,
	outputPath string,
) (*os.Root, string, string, os.FileInfo, error) {
	if stage == nil || stage.TargetParentInfo() == nil {
		return nil, "", "", nil, errors.New("staged output parent identity is unavailable")
	}
	absoluteOutput, err := filepath.Abs(filepath.Clean(outputPath))
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("resolve staged output path: %w", err)
	}
	parentPath := filepath.Dir(absoluteOutput)
	root, err := os.OpenRoot(parentPath)
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("open staged output parent: %w", err)
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, "", "", nil, fmt.Errorf("inspect staged output parent: %w", err)
	}
	if !os.SameFile(stage.TargetParentInfo(), rootInfo) {
		_ = root.Close()
		return nil, "", "", nil, errors.New("output directory changed before auto-unzip")
	}
	return root, parentPath, filepath.Base(absoluteOutput), rootInfo, nil
}

func closePinnedAutoUnzipRoot(root *os.Root, primary error) error {
	if root == nil {
		return primary
	}
	if err := root.Close(); err != nil {
		return errors.Join(primary, fmt.Errorf("close auto-unzip output directory: %w", err))
	}
	return primary
}

func autoUnzipDecryptedOutput(
	ctx *OperationContext,
	req *DecryptRequest,
	parentRoot *os.Root,
	parentPath, targetName string,
	parentInfo os.FileInfo,
	prepared *fileops.PreparedZIPUnpack,
	budget *fileops.ZIPResourceBudget,
) (retErr error) {
	if parentRoot == nil || parentInfo == nil || targetName == "" {
		return errors.New("pinned output parent is unavailable for same-level auto-unzip")
	}
	defer func() {
		retErr = closePinnedAutoUnzipRoot(parentRoot, retErr)
	}()
	expected := ctx.publishedOutputInfo
	if expected == nil {
		return errors.New("published output identity is unavailable for auto-unzip")
	}
	if err := verifyAutoUnzipParentPath(parentPath, parentInfo); err != nil {
		return err
	}

	archive, err := parentRoot.Open(targetName)
	if err != nil {
		return fmt.Errorf("open auto-unzip archive: %w", err)
	}
	defer func() {
		if archive != nil {
			if err := archive.Close(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("close auto-unzip archive: %w", err))
			}
		}
	}()
	archiveInfo, err := archive.Stat()
	if err != nil {
		return fmt.Errorf("inspect auto-unzip archive: %w", err)
	}
	pathInfo, err := parentRoot.Lstat(targetName)
	if err != nil {
		return fmt.Errorf("inspect auto-unzip archive path: %w", err)
	}
	if !pathInfo.Mode().IsRegular() ||
		!os.SameFile(expected, archiveInfo) ||
		!os.SameFile(expected, pathInfo) {
		return errors.New("auto-unzip output path changed before extraction")
	}

	ctx.reportStatus(legacyprogress.Unzipping.Status())
	unpackErr, workspaceWarning := fileops.UnpackWithWorkspaceWarning(fileops.UnpackOptions{
		Budget:              budget,
		Prepared:            prepared,
		ZipPath:             req.OutputFile,
		ZipFile:             archive,
		ExtractDir:          parentPath,
		ExtractRoot:         parentRoot,
		ExpectedExtractRoot: parentInfo,
		SameLevel:           true,
		Transfer:            ctx.reportTransfer,
		Cancel:              ctx.IsCancelled,
	})
	defer func() { retErr = errors.Join(retErr, ctx.recordOutputCleanupWarning(workspaceWarning)) }()
	closeErr := archive.Close()
	archive = nil
	if unpackErr != nil {
		var closeContextErr error
		if closeErr != nil {
			closeContextErr = fmt.Errorf("close auto-unzip archive: %w", closeErr)
		}
		return errors.Join(
			fmt.Errorf("unzip: %w", unpackErr),
			closeContextErr,
		)
	}
	if closeErr != nil {
		return fmt.Errorf("close auto-unzip archive: %w", closeErr)
	}
	if err := verifyAutoUnzipParentPath(parentPath, parentInfo); err != nil {
		return err
	}
	if err := removeOwnedAutoUnzipArchiveAt(parentRoot, targetName, expected); err != nil {
		return fmt.Errorf("remove unpacked archive: %w", err)
	}
	if err := verifyAutoUnzipParentPath(parentPath, parentInfo); err != nil {
		return err
	}
	return nil
}

func verifyAutoUnzipParentPath(parentPath string, expected os.FileInfo) error {
	current, err := os.Stat(parentPath)
	if err != nil {
		return fmt.Errorf("inspect auto-unzip output parent: %w", err)
	}
	if expected == nil || !os.SameFile(expected, current) {
		return errors.New("auto-unzip output parent changed during extraction")
	}
	return nil
}

func removeOwnedAutoUnzipArchiveAt(root *os.Root, name string, expected os.FileInfo) error {
	if root == nil || name == "" || expected == nil {
		return os.ErrInvalid
	}
	current, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("auto-unzip archive disappeared before removal")
	}
	if err != nil {
		return fmt.Errorf("inspect auto-unzip archive: %w", err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(expected, current) {
		return errors.New("auto-unzip archive path changed; refusing to remove it")
	}
	if err := fileops.RemoveExpectedAt(root, name, expected); err != nil {
		return fmt.Errorf("remove auto-unzip archive: %w", err)
	}
	return nil
}

func isStagedOutputZip(ctx *OperationContext) (bool, error) {
	file, err := ctx.stagedOutputFile()
	if err != nil {
		return false, fmt.Errorf("open staged output for ZIP detection: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		return false, fmt.Errorf("inspect staged output for ZIP detection: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("staged output for ZIP detection is not a regular file")
	}
	return hasZipSignature(file)
}

func hasZipSignature(reader io.ReaderAt) (bool, error) {
	sig := make([]byte, 4)
	if _, err := io.ReadFull(io.NewSectionReader(reader, 0, int64(len(sig))), sig); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, fmt.Errorf("read output for ZIP detection: %w", err)
	}

	if sig[0] != 'P' || sig[1] != 'K' {
		return false, nil
	}

	// ZIP signatures:
	// 0x03 0x04 = local file header
	// 0x05 0x06 = empty archive end record
	// 0x07 0x08 = spanned/split archive
	return (sig[2] == 0x03 && sig[3] == 0x04) ||
		(sig[2] == 0x05 && sig[3] == 0x06) ||
		(sig[2] == 0x07 && sig[3] == 0x08), nil
}

// decodeWithRSFast delegates to the shared encoding codec, translating the
// encoding-layer sentinel to perrors.ErrCorruptData so existing volume callers
// and IsCorrupt() keep matching. forceDecode is honored (desktop ForceDecrypt).
func decodeWithRSFast(data []byte, rs *encoding.RSCodecs, isLast, padded, forceDecode, fastDecode bool) ([]byte, error) {
	out, err := encoding.DecodeRSPayloadBlock(data, rs, isLast, padded, forceDecode, fastDecode)
	if errors.Is(err, encoding.ErrCorruptData) {
		return out, perrors.ErrCorruptData
	}
	return out, err
}
