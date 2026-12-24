// Package fileops provides file operations for Picocrypt volumes:
// zip archive creation, file splitting, chunk recombining, and zip extraction.
//
// These operations are used during encryption (zipping multiple files, splitting output)
// and decryption (recombining chunks, extracting zips).
package fileops

import (
	"Picocrypt-NG/internal/dircustody"
	"Picocrypt-NG/internal/legacyprogress"
	"Picocrypt-NG/internal/util"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var splitDirectorySyncFn = SyncDirectory

var (
	ErrSplitCleanupIncomplete          = errors.New("split cleanup incomplete")
	ErrSplitCleanupDurabilityUncertain = errors.New("split rollback durability uncertain")
)

func isSplitArtifact(baseName, candidateName string) bool {
	prefix := baseName + "."
	if !strings.HasPrefix(candidateName, prefix) {
		return false
	}

	suffix := strings.TrimPrefix(candidateName, prefix)
	suffix = strings.TrimSuffix(suffix, ".incomplete")
	_, ok := parseUnsignedChunkIndex(suffix)
	return ok
}

func existingSplitArtifact(basePath string) (string, error) {
	dir := filepath.Dir(basePath)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("read split output directory: %w", err)
	}
	baseName := filepath.Base(basePath)
	for _, entry := range entries {
		if isSplitArtifact(baseName, entry.Name()) {
			return filepath.Join(dir, entry.Name()), nil
		}
	}
	return "", nil
}

type ownedFilePath struct {
	path string
	name string
	info os.FileInfo
	root *os.Root
}

func newOwnedFilePath(path string, file *os.File) (ownedFilePath, error) {
	return newOwnedFileInRoot(path, "", nil, file)
}

func newOwnedFileInRoot(path, name string, root *os.Root, file *os.File) (ownedFilePath, error) {
	info, err := file.Stat()
	if err != nil {
		return ownedFilePath{}, err
	}
	return ownedFilePath{path: path, name: name, info: info, root: root}, nil
}

func (owned ownedFilePath) lstat() (os.FileInfo, error) {
	if owned.root != nil {
		return owned.root.Lstat(owned.name)
	}
	return os.Lstat(owned.path)
}

func (owned ownedFilePath) remove() error {
	current, err := owned.lstat()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect owned output %s during cleanup: %w", owned.path, err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(owned.info, current) {
		return nil
	}
	if owned.root != nil {
		err = owned.root.Remove(owned.name)
	} else {
		err = os.Remove(owned.path)
	}
	if err != nil {
		return fmt.Errorf("remove owned output %s: %w", owned.path, err)
	}
	return nil
}

func (owned ownedFilePath) matches() (bool, error) {
	current, err := owned.lstat()
	if err != nil {
		return false, err
	}
	return current.Mode().IsRegular() && current.Size() == owned.info.Size() &&
		current.ModTime().Equal(owned.info.ModTime()) && os.SameFile(owned.info, current), nil
}

// SplitUnit represents the unit of measurement for chunk sizes when splitting files.
type SplitUnit int

const (
	SplitUnitKiB   SplitUnit = iota // Kibibytes (1024 bytes)
	SplitUnitMiB                    // Mebibytes (1024^2 bytes)
	SplitUnitGiB                    // Gibibytes (1024^3 bytes)
	SplitUnitTiB                    // Tebibytes (1024^4 bytes)
	SplitUnitTotal                  // Special: divide file into N equal parts
)

// SplitOptions configures how a file should be split into chunks.
type SplitOptions struct {
	InputPath            string             // Path to file to split
	ExpectedInput        os.FileInfo        // Optional identity that InputPath must still name
	ExpectedDirectory    os.FileInfo        // Optional identity that the output directory must retain
	ExpectedSHA256       *[sha256.Size]byte // Optional digest frozen before splitting starts
	ChunkSize            int                // Size of each chunk in Unit (or number of parts if Unit=Total)
	Unit                 SplitUnit          // Unit of ChunkSize
	MinimumChunkSize     int64              // Optional minimum bytes required in every non-final chunk
	RequireDirectorySync bool               // Require durable chunk creation and rollback removal
	Progress             ProgressFunc       // Progress callback (optional)
	Status               StatusFunc         // Status message callback (optional)
	Transfer             TransferFunc
	Cancel               CancelFunc // Cancellation check callback (optional)
}

// ChunkSizeToBytes converts a chunk size expressed in unit to a byte count,
// rejecting values that overflow int64. It is defined for the fixed-size units
// (KiB/MiB/GiB/TiB); SplitUnitTotal and any unknown unit are size-relative and
// returned unscaled (they cannot overflow here). Callers must reject the error:
// an unchecked overflow wraps negative, making Split a silent no-op.
func ChunkSizeToBytes(chunkSize int, unit SplitUnit) (int64, error) {
	size := int64(chunkSize)
	var unitBytes int64
	switch unit {
	case SplitUnitKiB:
		unitBytes = util.KiB
	case SplitUnitMiB:
		unitBytes = util.MiB
	case SplitUnitGiB:
		unitBytes = util.GiB
	case SplitUnitTiB:
		unitBytes = util.TiB
	default:
		return size, nil
	}
	if size > math.MaxInt64/unitBytes {
		return 0, fmt.Errorf("chunk size too large: %d would overflow when converted to bytes", chunkSize)
	}
	return size * unitBytes, nil
}

// cleanupSplitOnError removes the random stage and every final chunk still
// backed by a file this Split invocation created.
func cleanupSplitOnError(stage *StagedFile, chunks []ownedFilePath) error {
	var cleanupErrs []error
	if stage != nil {
		if err := stage.Cleanup(); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
	}
	for _, chunk := range chunks {
		if err := chunk.remove(); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
	}
	return errors.Join(cleanupErrs...)
}

func openSplitDirectory(path string) (*os.Root, *os.File, os.FileInfo, error) {
	root, err := OpenRootNoSymlink(path)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open split output directory: %w", err)
	}
	identity, err := root.Stat(".")
	if err != nil {
		return nil, nil, nil, errors.Join(
			fmt.Errorf("inspect split output directory: %w", err),
			root.Close(),
		)
	}
	directory, err := root.Open(".")
	if err != nil {
		return nil, nil, nil, errors.Join(
			fmt.Errorf("retain split output directory: %w", err),
			root.Close(),
		)
	}
	opened, statErr := directory.Stat()
	if statErr != nil || opened == nil || !os.SameFile(identity, opened) {
		return nil, nil, nil, errors.Join(
			errors.New("split output directory identity changed while opening"),
			statErr,
			directory.Close(),
			root.Close(),
		)
	}
	return root, directory, identity, nil
}

// A reader discovers every numbered part. An extra part is just as unsafe as
// a missing one, even if all the chunks we wrote still have their original names.
func checkSplitNames(root *os.Root, basePath string, expected []ownedFilePath, cancel CancelFunc) (err error) {
	directory, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open split output directory: %w", err)
	}
	defer func() { err = errors.Join(err, directory.Close()) }()
	baseName := filepath.Base(basePath)
	seen := 0
	for {
		if cancel != nil && cancel() {
			return context.Canceled
		}
		names, readErr := directory.Readdirnames(128)
		for _, name := range names {
			if !isSplitArtifact(baseName, name) {
				continue
			}
			index, ok := parseUnsignedChunkIndex(name[len(baseName)+1:])
			if !ok || index >= len(expected) || expected[index].name != name {
				return fmt.Errorf("split artifact already exists: %s: %w", filepath.Join(filepath.Dir(basePath), name), os.ErrExist)
			}
			if matches, err := expected[index].matches(); err != nil || !matches {
				return errors.Join(errors.New("completed chunk path changed"), err)
			}
			seen++
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read split output directory: %w", readErr)
		}
	}
	if seen != len(expected) {
		return errors.New("split part set changed")
	}
	return nil
}

// Verify the published bytes against the original input digest. A directory
// sync can take long enough for a completed part to be changed in place.
func verifySplitContents(chunks []ownedFilePath, size int64, digest, buffer []byte, cancel CancelFunc) error {
	hash := sha256.New()
	for i, chunk := range chunks {
		if cancel != nil && cancel() {
			return context.Canceled
		}
		file, err := chunk.root.OpenFile(chunk.name, regularReadFlags, 0)
		if err != nil {
			return fmt.Errorf("open completed chunk %d: %w", i, err)
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || !os.SameFile(chunk.info, info) || info.Size() != chunk.info.Size() {
			return errors.Join(errors.New("completed chunk identity or size changed"), err, file.Close())
		}
		for remaining := info.Size(); remaining > 0; {
			if cancel != nil && cancel() {
				return errors.Join(context.Canceled, file.Close())
			}
			n, err := io.ReadFull(file, buffer[:min(remaining, int64(len(buffer)))])
			if err != nil {
				return errors.Join(err, file.Close())
			}
			_, _ = hash.Write(buffer[:n])
			remaining -= int64(n)
		}
		if err := file.Close(); err != nil {
			return err
		}
		if matches, err := chunk.matches(); err != nil || !matches {
			return errors.Join(errors.New("completed chunk path changed"), err)
		}
		size -= info.Size()
	}
	if size != 0 || !bytes.Equal(hash.Sum(nil), digest) {
		return errors.New("completed chunk content does not match split source")
	}
	return nil
}

func validateSplitDirectory(directory *os.File, path string, identity os.FileInfo) error {
	if directory == nil || identity == nil {
		return errors.New("split output directory is unavailable")
	}
	pinned, err := directory.Stat()
	if err != nil || pinned == nil || !os.SameFile(identity, pinned) {
		return errors.Join(errors.New("split output directory identity changed"), err)
	}
	current, err := os.Lstat(path)
	if err != nil || current == nil || !current.IsDir() ||
		current.Mode()&os.ModeSymlink != 0 || !os.SameFile(identity, current) {
		return errors.Join(errors.New("split output directory path changed"), err)
	}
	return nil
}

func syncSplitDirectory(directory *os.File, path string, identity os.FileInfo) error {
	if err := validateSplitDirectory(directory, path, identity); err != nil {
		return err
	}
	if err := splitDirectorySyncFn(directory); err != nil {
		return fmt.Errorf("sync split output directory: %w", err)
	}
	return nil
}

// Split divides a file into multiple sequential chunks for easier storage/transfer.
//
// Output files are named with numeric suffixes: inputPath.0, inputPath.1, inputPath.2, etc.
// Existing chunks cause Split to fail without changing them.
//
// Use cases:
//   - Storing large encrypted volumes on FAT32 (4 GiB file size limit)
//   - Uploading to cloud services with file size restrictions
//   - Splitting for distribution across multiple storage media
//
// To reassemble, use Recombine() or concatenate files in order: cat file.pcv.* > file.pcv
func Split(opts SplitOptions) (chunks []string, retErr error) {
	return split(opts, nil, nil, nil, nil, splitDirectorySyncFn, nil)
}

// SplitPinned is Split with borrowed input and output-directory handles. All
// chunk names are resolved through root; the handles remain owned by the caller.
func SplitPinned(
	opts SplitOptions,
	input *os.File,
	root *os.Root,
	directory *os.File,
) (chunks []string, retErr error) {
	if input == nil || root == nil || directory == nil {
		return nil, os.ErrInvalid
	}
	opts.RequireDirectorySync = true
	return split(opts, input, root, directory, nil, splitDirectorySyncFn, nil)
}

// SplitState describes verified chunk completion, independently of any full-file removal.
type SplitState uint8

const (
	SplitFailed SplitState = iota
	SplitCompleteDurable
	SplitCompleteDurabilityUncertain
	SplitPublicationIndeterminate
)

// SplitResult preserves a complete chunk set when only its final directory
// barrier failed. A non-nil returned error instead means split failure/rollback.
type SplitResult struct {
	State           SplitState
	Chunks          []string
	DurabilityError error
	parts           []ownedFilePath
	cancel          CancelFunc
}

// ConfirmParts checks the contents and names after removing the full volume.
// The caller must still hold the borrowed directory and original digest.
func (result SplitResult) ConfirmParts(directory *os.File, size int64, digest [sha256.Size]byte) error {
	if len(result.parts) == 0 || result.State != SplitCompleteDurable {
		return os.ErrInvalid
	}
	if err := verifySplitContents(result.parts, size, digest[:], make([]byte, 128<<10), result.cancel); err != nil {
		return err
	}
	first := result.parts[0]
	if err := checkSplitNames(first.root, strings.TrimSuffix(first.path, ".0"), result.parts, result.cancel); err != nil {
		return err
	}
	identity, err := first.root.Stat(".")
	if err != nil {
		return err
	}
	return validateSplitDirectory(directory, filepath.Dir(first.path), identity)
}

// SplitPinnedWithResult borrows the pinned handles and directory barrier policy.
// The barrier runs only after internal directory identity and content checks;
// uncertainty never relaxes file flush, close, cancellation or identity checks.
func SplitPinnedWithResult(opts SplitOptions, input *os.File, root *os.Root, directory *os.File, barrier func(*os.File) error) (result SplitResult, err error) {
	if input == nil || root == nil || directory == nil || barrier == nil {
		return result, os.ErrInvalid
	}
	opts.RequireDirectorySync = true
	result.Chunks, err = split(opts, input, root, directory, &result, barrier, nil)
	if err == nil && result.State != SplitCompleteDurabilityUncertain {
		result.State = SplitCompleteDurable
	}
	return result, err
}

// A new set must fit the reader's budget by both the selected and the absolute
// base path. Readers keep charging the actual supplied path for existing sets.
func checkSplitChunkMetadata(base string, count, limit uint64) error {
	if count == 0 {
		return nil
	}
	if limit < chunkMetadataWorkspace {
		return ErrChunkMetadataLimit
	}
	absolute, err := filepath.Abs(base)
	if err != nil {
		return fmt.Errorf("resolve split base for metadata budget: %w", err)
	}
	baseBytes := uint64(max(len(base), len(absolute)))
	remaining := limit - chunkMetadataWorkspace

	// Charge decimal index widths in groups (0–9, 10–99, ...).
	nameBytes := uint64(len(filepath.Base(base))) + 2 // separator and first digit
	for start, end := uint64(0), min(uint64(10), count); start < count; nameBytes++ {
		cost, ok := chunkMetadataCost(baseBytes, nameBytes)
		parts := end - start
		if !ok || parts > remaining/cost {
			return ErrChunkMetadataLimit
		}
		remaining -= parts * cost
		start = end
		if end > count/10 {
			end = count
		} else {
			end *= 10
		}
	}
	return nil
}

func split(
	opts SplitOptions,
	pinnedInput *os.File,
	pinnedRoot *os.Root,
	pinnedDirectory *os.File,
	completion *SplitResult,
	barrier func(*os.File) error,
	metadataBudget *ZIPResourceBudget,
) (chunks []string, retErr error) {
	if opts.ChunkSize <= 0 {
		return nil, errors.New("chunk size must be greater than zero")
	}

	fin := pinnedInput
	closeInput := false
	var err error
	if fin == nil {
		fin, err = os.Open(opts.InputPath)
		if err != nil {
			return nil, fmt.Errorf("open input: %w", err)
		}
		closeInput = true
	}
	if closeInput {
		defer func() { _ = fin.Close() }()
	}

	stat, err := fin.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat input: %w", err)
	}
	if opts.ExpectedInput != nil &&
		(!opts.ExpectedInput.Mode().IsRegular() || !stat.Mode().IsRegular() ||
			opts.ExpectedInput.Size() != stat.Size() || !os.SameFile(opts.ExpectedInput, stat)) {
		return nil, errors.New("input path changed before splitting (identity or size mismatch)")
	}
	totalSize := stat.Size()
	if _, err := fin.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("rewind input: %w", err)
	}

	splitRoot := pinnedRoot
	splitDirectory := pinnedDirectory
	var splitDirectoryIdentity os.FileInfo
	splitDirectoryPath := filepath.Dir(opts.InputPath)
	if opts.RequireDirectorySync {
		closeDirectory := false
		if splitRoot == nil || splitDirectory == nil {
			splitRoot, splitDirectory, splitDirectoryIdentity, err = openSplitDirectory(splitDirectoryPath)
			if err != nil {
				return nil, err
			}
			closeDirectory = true
		} else {
			rootInfo, rootErr := splitRoot.Stat(".")
			directoryInfo, directoryErr := splitDirectory.Stat()
			if rootErr != nil || directoryErr != nil || rootInfo == nil || directoryInfo == nil ||
				!rootInfo.IsDir() || !directoryInfo.IsDir() || !os.SameFile(rootInfo, directoryInfo) {
				return nil, errors.Join(errors.New("pinned split output directory is invalid"), rootErr, directoryErr)
			}
			splitDirectoryIdentity = rootInfo
		}
		if closeDirectory {
			defer func() {
				_ = splitDirectory.Close()
				_ = splitRoot.Close()
			}()
		}
		if opts.ExpectedDirectory != nil && !os.SameFile(opts.ExpectedDirectory, splitDirectoryIdentity) {
			return nil, errors.New("split output directory changed before splitting")
		}
	}

	var chunkSize, extraChunks int64
	var numChunks int
	if opts.Unit == SplitUnitTotal {
		numChunks = opts.ChunkSize
		count := int64(numChunks)
		if totalSize < count {
			return nil, fmt.Errorf("cannot split %d bytes into %d nonempty parts", totalSize, count)
		}
		chunkSize, extraChunks = totalSize/count, totalSize%count
		if chunkSize < opts.MinimumChunkSize && count > 1 {
			// Only the last part may be shorter than the routing prefix.
			if count-1 > (totalSize-1)/opts.MinimumChunkSize {
				return nil, fmt.Errorf("cannot create %d parts with a minimum non-final size of %d", count, opts.MinimumChunkSize)
			}
			chunkSize, extraChunks = opts.MinimumChunkSize, 0
		}
	} else {
		chunkSize, err = ChunkSizeToBytes(opts.ChunkSize, opts.Unit)
		if err != nil {
			return nil, err
		}
		if chunkSize < opts.MinimumChunkSize {
			return nil, fmt.Errorf("chunk size %d is below required minimum %d", chunkSize, opts.MinimumChunkSize)
		}
		count := totalSize / chunkSize
		if totalSize%chunkSize != 0 {
			count++
		}
		if count > math.MaxInt {
			return nil, errors.New("chunk count exceeds platform limit")
		}
		numChunks = int(count)
	}
	if metadataBudget == nil {
		metadataBudget = NewZIPResourceBudget()
	}
	if err := checkSplitChunkMetadata(opts.InputPath, uint64(numChunks), metadataBudget.LimitBytes()); err != nil {
		return nil, err
	}
	if numChunks > 0 && runtime.GOOS == "darwin" && !dircustody.Available() {
		return nil, fmt.Errorf("private staging for split chunks: %w", errors.ErrUnsupported)
	}

	if splitRoot != nil {
		if err := checkSplitNames(splitRoot, opts.InputPath, nil, opts.Cancel); err != nil {
			return nil, err
		}
	} else {
		existing, err := existingSplitArtifact(opts.InputPath)
		if err != nil {
			return nil, err
		}
		if existing != "" {
			return nil, fmt.Errorf("split artifact already exists: %s: %w", existing, os.ErrExist)
		}
	}

	var ownedChunks []ownedFilePath
	var activeStage *StagedFile
	directoryModified := false
	defer func() {
		if retErr != nil {
			if err := cleanupSplitOnError(activeStage, ownedChunks); err != nil {
				retErr = errors.Join(retErr, ErrSplitCleanupIncomplete, err)
			}
			if opts.RequireDirectorySync && directoryModified {
				if err := syncSplitDirectory(splitDirectory, splitDirectoryPath, splitDirectoryIdentity); err != nil {
					retErr = errors.Join(retErr, ErrSplitCleanupDurabilityUncertain, err)
				}
			}
		}
	}()
	var totalDone int64
	firstPassDigest := sha256.New()
	buffer := make([]byte, util.MiB)
	startTime := time.Now()

	for i := range numChunks {
		if opts.Cancel != nil && opts.Cancel() {
			return nil, context.Canceled
		}

		finalPath := fmt.Sprintf("%s.%d", opts.InputPath, i)
		finalName := filepath.Base(finalPath)
		var stage *StagedFile
		if splitRoot != nil {
			stage, err = createSiblingTempInRoot(splitRoot, splitDirectoryIdentity, finalName, finalPath)
		} else {
			stage, err = CreateSiblingTemp(finalPath)
		}
		if err != nil {
			return nil, fmt.Errorf("create chunk stage %d: %w", i, err)
		}
		directoryModified = true
		activeStage = stage
		fout := stage.File()

		var chunkDone int64

		partSize := chunkSize
		if int64(i) < extraChunks {
			partSize++
		}
		for chunkDone < partSize {
			if opts.Cancel != nil && opts.Cancel() {
				return nil, context.Canceled
			}

			n, readErr := fin.Read(buffer[:min(partSize-chunkDone, int64(len(buffer)))])
			if n > 0 {
				if opts.RequireDirectorySync || opts.ExpectedSHA256 != nil {
					_, _ = firstPassDigest.Write(buffer[:n])
				}
				if _, err := fout.Write(buffer[:n]); err != nil {
					return nil, fmt.Errorf("write chunk %d: %w", i, err)
				}
				chunkDone += int64(n)
				totalDone += int64(n)

				reportTransfer(opts.Transfer, opts.Progress, opts.Status, legacyprogress.SplittingRate, i+1, numChunks, totalDone, totalSize, startTime)
			}

			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				return nil, fmt.Errorf("read for chunk %d: %w", i, readErr)
			}
		}

		if err := fout.Sync(); err != nil {
			return nil, fmt.Errorf("sync chunk stage %d: %w", i, err)
		}
		if _, err := fout.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("rewind chunk stage %d: %w", i, err)
		}

		var finalFile *os.File
		if splitRoot != nil {
			finalFile, err = splitRoot.OpenFile(finalName, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		} else {
			finalFile, err = CreateExclusiveNoSymlink(finalPath)
		}
		if err != nil {
			return nil, fmt.Errorf("create chunk %d: %w", i, err)
		}
		ownedChunk, err := newOwnedFileInRoot(finalPath, finalName, splitRoot, finalFile)
		if err != nil {
			return nil, errors.Join(
				fmt.Errorf("inspect chunk %d: %w", i, err),
				finalFile.Close(),
				ErrSplitCleanupIncomplete,
			)
		}
		ownedChunks = append(ownedChunks, ownedChunk)
		copied, err := io.Copy(finalFile, fout)
		if err != nil {
			_ = finalFile.Close()
			return nil, fmt.Errorf("publish chunk %d: %w", i, err)
		}
		if copied != chunkDone {
			_ = finalFile.Close()
			return nil, fmt.Errorf("publish chunk %d: copied %d bytes, want %d", i, copied, chunkDone)
		}
		if err := finalFile.Sync(); err != nil {
			_ = finalFile.Close()
			return nil, fmt.Errorf("sync chunk %d: %w", i, err)
		}
		if err := finalFile.Close(); err != nil {
			return nil, fmt.Errorf("close chunk %d: %w", i, err)
		}
		current, err := ownedChunk.lstat()
		if err != nil {
			return nil, fmt.Errorf("inspect completed chunk %d: %w", i, err)
		}
		if !current.Mode().IsRegular() || !os.SameFile(ownedChunk.info, current) || current.Size() != chunkDone {
			return nil, fmt.Errorf("chunk %d path changed during splitting", i)
		}
		ownedChunks[i].info = current

		if err := stage.Cleanup(); err != nil {
			return nil, err
		}
		activeStage = nil
		chunks = append(chunks, finalPath)
	}

	for i, chunk := range ownedChunks {
		matches, err := chunk.matches()
		if err != nil || !matches {
			if err != nil {
				return nil, fmt.Errorf("inspect completed chunk %d: %w", i, err)
			}
			return nil, fmt.Errorf("chunk %d path changed during splitting", i)
		}
	}
	if totalDone != totalSize {
		return nil, fmt.Errorf("split source changed size while reading: copied %d of %d bytes", totalDone, totalSize)
	}
	if opts.ExpectedSHA256 != nil && !bytes.Equal(firstPassDigest.Sum(nil), opts.ExpectedSHA256[:]) {
		return nil, errors.New("split source does not match its prepublication digest")
	}
	if opts.RequireDirectorySync {
		current, err := fin.Stat()
		if err != nil || current == nil || !current.Mode().IsRegular() ||
			current.Size() != totalSize || !os.SameFile(stat, current) {
			return nil, errors.Join(errors.New("split source changed before verification"), err)
		}
		if _, err := fin.Seek(0, io.SeekStart); err != nil {
			return nil, fmt.Errorf("rewind split source for verification: %w", err)
		}
		secondPassDigest := sha256.New()
		remaining := totalSize
		for remaining > 0 {
			if opts.Cancel != nil && opts.Cancel() {
				return nil, context.Canceled
			}
			count, readErr := io.ReadFull(fin, buffer[:min(remaining, int64(len(buffer)))])
			if count > 0 {
				_, _ = secondPassDigest.Write(buffer[:count])
				remaining -= int64(count)
			}
			if readErr != nil {
				return nil, fmt.Errorf("verify split source: %w", readErr)
			}
		}
		verified, err := fin.Stat()
		if err != nil || verified == nil || !verified.Mode().IsRegular() ||
			verified.Size() != totalSize || !os.SameFile(stat, verified) ||
			!bytes.Equal(firstPassDigest.Sum(nil), secondPassDigest.Sum(nil)) ||
			(opts.ExpectedSHA256 != nil && !bytes.Equal(secondPassDigest.Sum(nil), opts.ExpectedSHA256[:])) {
			return nil, errors.Join(errors.New("split source changed while creating chunks"), err)
		}
	}
	if completion != nil {
		if err := verifySplitContents(ownedChunks, totalSize, firstPassDigest.Sum(nil), buffer, opts.Cancel); err != nil {
			return nil, err
		}
	}
	if opts.Cancel != nil && opts.Cancel() {
		return nil, context.Canceled
	}
	if opts.RequireDirectorySync {
		if err := validateSplitDirectory(splitDirectory, splitDirectoryPath, splitDirectoryIdentity); err != nil {
			return nil, err
		}
		sourcePath := ownedFilePath{path: opts.InputPath, name: filepath.Base(opts.InputPath), root: splitRoot, info: stat}
		if completion != nil {
			matches, err := sourcePath.matches()
			if err != nil || !matches {
				return nil, errors.Join(errors.New("split source path changed"), err)
			}
		}
		barrierErr := barrier(splitDirectory)
		if completion != nil {
			if err := verifySplitContents(ownedChunks, totalSize, firstPassDigest.Sum(nil), buffer, opts.Cancel); err != nil {
				return nil, errors.Join(barrierErr, err)
			}
		}
		if err := checkSplitNames(splitRoot, opts.InputPath, ownedChunks, opts.Cancel); err != nil {
			return nil, errors.Join(barrierErr, err)
		}
		// Revalidate after the syscall too: a lost/replaced directory is a
		// failed split, never merely unconfirmed durability.
		if identityErr := validateSplitDirectory(splitDirectory, splitDirectoryPath, splitDirectoryIdentity); identityErr != nil {
			return nil, errors.Join(barrierErr, identityErr)
		}
		if completion != nil {
			matches, err := sourcePath.matches()
			if err != nil || !matches {
				return nil, errors.Join(errors.New("split source path changed"), err)
			}
		}
		if opts.Cancel != nil && opts.Cancel() {
			return nil, context.Canceled
		}
		if err := barrierErr; err != nil {
			if completion == nil {
				return nil, fmt.Errorf("sync split output directory: %w", err)
			}
			completion.State = SplitCompleteDurabilityUncertain
			completion.DurabilityError = err
		} else if completion != nil {
			completion.parts = ownedChunks
			completion.cancel = opts.Cancel
		}
	}

	return chunks, nil
}
