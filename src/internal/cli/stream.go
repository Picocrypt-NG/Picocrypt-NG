package cli

import (
	"Picocrypt-NG/internal/diskspace"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/secret"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
)

var (
	activeStdinTempPath     atomic.Pointer[string]
	availableStdinTempSpace = diskspace.AvailableFile
	errStdinTempBudget      = errors.New("stdin exceeds temporary file budget")
	errStreamCleanup        = errors.New("temporary file cleanup failed")
)

// cleanupTempFiles removes every stdin/stdout staging temp. It attempts all
// paths and reports a generic error without disclosing temporary pathnames.
func cleanupTempFiles(paths ...string) error {
	failed := false
	for _, p := range paths {
		if p != "" {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				failed = true
				continue
			}
			if active := activeStdinTempPath.Load(); active != nil && *active == p {
				activeStdinTempPath.CompareAndSwap(active, nil)
			}
		}
	}
	if failed {
		return errStreamCleanup
	}
	return nil
}

func cleanupActiveStdinTemp() error {
	active := activeStdinTempPath.Swap(nil)
	if active == nil {
		return nil
	}
	return cleanupTempFiles(*active)
}

// IsStdin returns true if the path indicates stdin ("-")
func IsStdin(path string) bool {
	return path == "-"
}

// IsStdout returns true if the path indicates stdout ("-")
func IsStdout(path string) bool {
	return path == "-"
}

// bufferStdinToTemp stages ciphertext for decryption. The caller owns cleanup
// after a successful return.
func bufferStdinToTemp(ctx context.Context, input io.Reader, outputPath string) (path string, retErr error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tempDir, err := chooseStdinTempDir(outputPath)
	if err != nil {
		return "", fmt.Errorf("selecting temp directory: %w", err)
	}

	tmp, err := os.CreateTemp(tempDir, "picocrypt-stdin-*")
	if err != nil {
		return "", fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		if err := tmp.Close(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("closing temp file: %w", err))
		}
		if path != "" {
			retErr = errors.Join(retErr, ctx.Err())
		}
		if path == "" || retErr != nil {
			path = ""
			retErr = errors.Join(retErr, cleanupTempFiles(tmpPath))
		}
	}()
	if !activeStdinTempPath.CompareAndSwap(nil, &tmpPath) {
		return "", errors.New("another stdin temporary file is already active")
	}
	if err := tmp.Chmod(0o600); err != nil {
		return "", fmt.Errorf("setting temp file permissions: %w", err)
	}

	available, err := availableStdinTempSpace(tmp)
	if err != nil {
		return "", fmt.Errorf("measuring stdin temporary space: %w", err)
	}
	budget, err := encryptedStdinPhysicalBudget(available)
	if err != nil {
		return "", err
	}
	if err := copyStdinWithinBudget(ctx, tmp, input, budget); err != nil {
		return "", err
	}
	return tmpPath, nil
}

func copyStdinWithinBudget(ctx context.Context, output io.Writer, input io.Reader, remaining uint64) error {
	scratch := make([]byte, 32<<10)
	defer secret.SecureZero(scratch)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Read at most one byte past the remaining budget to distinguish EOF
		// from an incomplete stream, even when the source has no known length.
		readSize := min(remaining, uint64(len(scratch)-1)) + 1
		n, readErr := input.Read(scratch[:readSize])
		eof := errors.Is(readErr, io.EOF)
		if readErr != nil && !eof {
			return errors.Join(ctx.Err(), fmt.Errorf("reading stdin: %w", readErr))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if n > 0 {
			count := uint64(n)
			if count > remaining {
				return errStdinTempBudget
			}
			written, err := output.Write(scratch[:n])
			if err != nil {
				return errors.Join(ctx.Err(), fmt.Errorf("writing stdin temp file: %w", err))
			}
			if written != n {
				return fmt.Errorf("writing stdin temp file: %w", io.ErrShortWrite)
			}
			remaining -= count
		}
		if eof {
			return nil
		}
		if n == 0 {
			return fmt.Errorf("reading stdin: %w", io.ErrNoProgress)
		}
	}
}

// StreamFileToStdout consumes a temporary file while copying it to stdout.
// Unix unlinks it before the first write, so an interrupted process cannot
// leave plaintext at the temporary pathname. Windows removes it after close.
func StreamFileToStdout(ctx context.Context, path string) (retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	absolutePath, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return fmt.Errorf("resolving file for stdout: %w", err)
	}
	root, err := fileops.OpenRootNoSymlink(filepath.Dir(absolutePath))
	if err != nil {
		return fmt.Errorf("opening directory for stdout: %w", err)
	}
	name := filepath.Base(absolutePath)
	f, err := root.Open(name)
	if err != nil {
		return errors.Join(fmt.Errorf("opening file for stdout: %w", err), root.Close())
	}
	identity, statErr := f.Stat()
	current, pathErr := root.Lstat(name)
	if statErr != nil || pathErr != nil || identity == nil || current == nil ||
		!identity.Mode().IsRegular() || !current.Mode().IsRegular() ||
		current.Mode()&os.ModeSymlink != 0 || !os.SameFile(identity, current) {
		return errors.Join(
			errors.New("temporary stdout file identity changed"),
			statErr,
			pathErr,
			f.Close(),
			root.Close(),
		)
	}
	unlinked := false
	if runtime.GOOS != "windows" {
		current, err := root.Lstat(name)
		if err != nil || current == nil || !current.Mode().IsRegular() ||
			!os.SameFile(identity, current) || root.Remove(name) != nil {
			return errors.Join(
				errors.New("temporary stdout file cleanup failed"),
				err,
				f.Close(),
				root.Close(),
			)
		}
		unlinked = true
	}
	defer func() {
		if err := f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			retErr = errors.Join(retErr, err)
		}
		if !unlinked {
			current, err := root.Lstat(name)
			if err != nil || current == nil || !current.Mode().IsRegular() ||
				!os.SameFile(identity, current) || root.Remove(name) != nil {
				retErr = errors.Join(retErr, errors.New("temporary stdout file cleanup failed"), err)
			}
		}
		retErr = errors.Join(retErr, root.Close())
	}()

	done := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(os.Stdout, f)
		done <- copyErr
	}()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("streaming to stdout: %w", err)
		}
	case <-ctx.Done():
		_ = f.Close()
		_ = os.Stdout.Close()
		return ctx.Err()
	}

	return nil
}

// CreateTempOutput creates a temp file for output.
// estimatedSize is the expected output size (0 for unknown).
// Caller is responsible for removing the temp file.
func CreateTempOutput(estimatedSize int64) (string, error) {
	// Choose temp directory with space checking
	tempDir, err := ChooseTempDir(estimatedSize, "")
	if err != nil {
		return "", fmt.Errorf("selecting temp directory: %w", err)
	}

	tmp, err := os.CreateTemp(tempDir, "picocrypt-out-*")
	if err != nil {
		return "", fmt.Errorf("creating temp output file: %w", err)
	}
	tmpPath := tmp.Name()

	// Set restrictive permissions
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", errors.Join(
			fmt.Errorf("setting temp file permissions: %w", err),
			cleanupTempFiles(tmpPath),
		)
	}

	// Close immediately - volume package will reopen
	if err := tmp.Close(); err != nil {
		return "", errors.Join(
			fmt.Errorf("closing temp file: %w", err),
			cleanupTempFiles(tmpPath),
		)
	}

	return tmpPath, nil
}
