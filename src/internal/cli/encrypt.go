package cli

import (
	"Picocrypt-NG/internal/encoding"
	"Picocrypt-NG/internal/fileops"
	"Picocrypt-NG/internal/header"
	"Picocrypt-NG/internal/pcv3operation"
	"Picocrypt-NG/internal/secret"
	"Picocrypt-NG/internal/volume"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/spf13/cobra"
)

func init() {
	// Silence Cobra's default error/usage printing - we handle it ourselves
	encryptCmd.SilenceErrors = true
	encryptCmd.SilenceUsage = true
}

var encryptCmd = &cobra.Command{
	Use:   "encrypt [PATH...]",
	Short: "Encrypt files into a .pcv volume",
	Long: `Encrypt one or more files into a Picocrypt volume (.pcv).

If no password is provided, you will be prompted to enter one interactively
(with confirmation). The password is hidden while typing.
New volumes use PCV3. Deniability uses PCV3 D1; --paranoid is optional.
Legacy v1/v2 volumes remain readable.

Script examples use a password file readable only by its owner or a secret provider
that writes one password line. Unix stream examples open descriptor 3 afresh.

Examples:
  # Encrypt interactively (prompts for password)
	  Picocrypt-NG encrypt secret.txt -o secret.pcv

  # Encrypt with password from a protected file
	  Picocrypt-NG encrypt secret.txt -o secret.pcv -P < /path/to/password-file

  # Encrypt multiple files (creates zip archive internally)
	  Picocrypt-NG encrypt file1.txt file2.txt -o archive.pcv

  # Encrypt files selected by explicit, quoted glob patterns
	  Picocrypt-NG encrypt --glob "*.jpg" --glob "*.png" -o images.pcv

  # Encrypt with paranoid mode and Reed-Solomon error correction
	  Picocrypt-NG encrypt data.db -o data.pcv --paranoid --reed-solomon

  # Read password from stdin (for scripts)
	  secret-command | Picocrypt-NG encrypt secret.txt -o secret.pcv -P

  # Encrypt from stdin to stdout with a separate password descriptor (Unix)
	  cat data.txt | Picocrypt-NG encrypt - -o - --password-fd=3 3< /path/to/password-file > data.pcv

  # Encrypt to stdout
	  secret-command | Picocrypt-NG encrypt secret.txt -o - -P > secret.pcv`,
	Args: func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("input") {
			return errors.New("--input/-i was removed; pass literal paths as arguments or use --glob for patterns")
		}
		if len(args) == 0 && len(encGlob) == 0 {
			return errors.New("at least one input path or --glob pattern is required")
		}
		return nil
	},
	RunE: runEncrypt,
}

// Encrypt flags
var (
	encGlob           []string
	encLegacyInputs   []string
	encOutput         string
	encPassword       string
	encPasswordStdin  bool
	encPasswordFD     int
	encKeyfiles       []string
	encKeyfileOrder   bool
	encPCV3           bool
	encComments       string
	encCommentFile    string
	encParanoid       bool
	encReedSolomon    bool
	encDeniability    bool
	encCompress       bool
	encSplit          bool
	encSplitSize      int
	encSplitUnit      string
	encQuiet          bool
	encYes            bool
	encFollowSymlinks bool
)

func init() {
	rootCmd.AddCommand(encryptCmd)

	// Input/Output
	encryptCmd.Flags().StringArrayVarP(&encGlob, "glob", "g", nil, "Add paths matching PATTERN (can be specified multiple times)")
	encryptCmd.Flags().StringArrayVarP(&encLegacyInputs, "input", "i", nil, "")
	_ = encryptCmd.Flags().MarkHidden("input")
	encryptCmd.Flags().StringVarP(&encOutput, "output", "o", "", "Output .pcv file path")

	// Credentials
	encryptCmd.Flags().StringVarP(&encPassword, "password", "p", "", "Encryption password")
	encryptCmd.Flags().BoolVarP(&encPasswordStdin, "password-stdin", "P", false, "Read password from stdin")
	encryptCmd.Flags().IntVar(&encPasswordFD, "password-fd", -1, "Read password from inherited Unix file descriptor (3 or higher)")
	encryptCmd.Flags().StringArrayVarP(&encKeyfiles, "keyfile", "k", nil, "PCV3 keyfile path (can be specified multiple times)")
	encryptCmd.Flags().BoolVar(&encKeyfileOrder, "keyfile-ordered", false, "Use the selected keyfile order for PCV3")
	encryptCmd.Flags().BoolVar(&encPCV3, "pcv3", true, "Create a PCV3 volume (default; disabling is unsupported)")

	// Security options
	encryptCmd.Flags().StringVarP(&encComments, "comments", "c", "", "Comment (plaintext in Normal PCV3; encrypted inside D1; command-line arguments may be visible)")
	encryptCmd.Flags().StringVar(&encCommentFile, "comment-file", "", "Read a UTF-8 comment verbatim from a regular file instead of --comments")
	encryptCmd.Flags().BoolVar(&encParanoid, "paranoid", false, "Enable paranoid mode (Serpent + XChaCha20)")
	encryptCmd.Flags().BoolVar(&encReedSolomon, "reed-solomon", false, "Enable Reed-Solomon error correction")
	encryptCmd.Flags().BoolVar(&encDeniability, "deniability", false, "Create PCV3 D1 (optional --paranoid)")
	encryptCmd.Flags().BoolVar(&encCompress, "compress", false, "Compress files before encryption")

	// Split options
	encryptCmd.Flags().BoolVar(&encSplit, "split", false, "Split output into chunks")
	encryptCmd.Flags().IntVar(&encSplitSize, "split-size", 0, "Size of each chunk (requires --split)")
	encryptCmd.Flags().StringVar(&encSplitUnit, "split-unit", "MiB", "Unit for split size: KiB, MiB, GiB, TiB, or Total")

	// Other
	encryptCmd.Flags().BoolVarP(&encQuiet, "quiet", "q", false, "Suppress progress output")
	encryptCmd.Flags().BoolVarP(&encYes, "yes", "y", false, "Skip confirmation; an existing PCV3 output is never replaced")
	encryptCmd.Flags().BoolVar(&encFollowSymlinks, "follow-symlinks", false, "Follow symlinks to regular files")
}

func defaultEncryptOutput(rawInput string, allFiles []string, onlyFolders []string, useStdin, payloadZip bool) string {
	extension := ".pcv"
	if payloadZip {
		extension = ".zip.pcv"
	}

	if useStdin {
		return "encrypted" + extension
	}

	if payloadZip && len(onlyFolders) == 1 && rawInput != "" {
		rawInput = namedDirectoryBase(rawInput)
		if rawInput == "" {
			return ""
		}
		return rawInput + extension
	}
	if len(allFiles) == 1 && len(onlyFolders) == 0 {
		return allFiles[0] + extension
	}
	if len(allFiles) == 0 && rawInput != "" {
		return rawInput + extension
	}
	return "encrypted" + extension
}

// Keep ".." in earlier components: removing it can change which directory
// contains the output when a preceding component is a symlink.
func namedDirectoryBase(path string) string {
	for len(path) > 0 && os.IsPathSeparator(path[len(path)-1]) {
		path = path[:len(path)-1]
	}
	base := filepath.Base(path)
	if len(path) <= len(filepath.VolumeName(path)) || base == "." || base == ".." {
		return ""
	}
	return path
}

func runEncrypt(cmd *cobra.Command, args []string) (retErr error) {
	if !encPCV3 {
		return errors.New("new encryption requires PCV3; --pcv3=false is unsupported")
	}
	if cmd.Flags().Changed("input") || len(encLegacyInputs) > 0 {
		return errors.New("--input/-i was removed; pass literal paths as arguments or use --glob for patterns")
	}
	if len(args) == 0 && len(encGlob) == 0 {
		return errors.New("at least one input path or --glob pattern is required")
	}

	if encOutput == "" && len(args) == 1 && args[0] != "" && len(encGlob) == 0 && namedDirectoryBase(args[0]) == "" {
		return errors.New("choose --output explicitly for the current, parent or root directory")
	}

	// Check for stdin/stdout
	useStdout := IsStdout(encOutput)

	// A stdin operand must be the sole literal input, without glob patterns.
	hasStdinInput := false
	for _, input := range args {
		if IsStdin(input) {
			hasStdinInput = true
			break
		}
	}
	useStdin := len(args) == 1 && hasStdinInput && len(encGlob) == 0
	passwordFDSet := cmd.Flags().Changed("password-fd")
	if jsonMode {
		if useStdout {
			return jsonResult.refuse("stdout-conflict")
		}
		if !encPasswordStdin && !passwordFDSet && encPassword == "" && (len(encKeyfiles) == 0 || !cmd.Flags().Changed("password")) {
			return jsonResult.refuse("non-interactive")
		}
	}

	if err := validatePasswordStdin(encPasswordStdin); err != nil {
		return err
	}
	// Validate stdin/stdout constraints
	if hasStdinInput && !useStdin {
		return errors.New("stdin (-) cannot be combined with other input paths or --glob")
	}
	if useStdin && encPasswordStdin {
		return errors.New("cannot use -P (password from stdin) with - (input from stdin)")
	}
	if passwordFDSet {
		if encPasswordFD < 3 {
			return errors.New("--password-fd must be 3 or higher")
		}
		if encPasswordStdin || cmd.Flags().Changed("password") {
			return errors.New("--password-fd cannot be combined with -p or -P")
		}
	}
	if (useStdin || useStdout) && encSplit {
		return errors.New("stdin/stdout not compatible with --split")
	}
	// Validate split options before any input buffering, temp creation,
	// overwrite confirmation, or credential prompting.
	var chunkSize int
	var chunkUnit fileops.SplitUnit
	if !encSplit && (cmd.Flags().Changed("split-size") || cmd.Flags().Changed("split-unit")) {
		return errors.New("--split-size and --split-unit require --split")
	}
	if encSplit {
		if encSplitSize <= 0 {
			return errors.New("--split-size is required when --split is enabled")
		}
		chunkSize = encSplitSize

		switch strings.ToLower(encSplitUnit) {
		case "kib":
			chunkUnit = fileops.SplitUnitKiB
		case "mib":
			chunkUnit = fileops.SplitUnitMiB
		case "gib":
			chunkUnit = fileops.SplitUnitGiB
		case "tib":
			chunkUnit = fileops.SplitUnitTiB
		case "total":
			chunkUnit = fileops.SplitUnitTotal
		default:
			return fmt.Errorf("invalid split unit: %s (must be KiB, MiB, GiB, TiB, or Total)", encSplitUnit)
		}
		if _, err := fileops.ChunkSizeToBytes(chunkSize, chunkUnit); err != nil {
			return err
		}
	}

	comments := encComments
	if cmd.Flags().Changed("comment-file") {
		if cmd.Flags().Changed("comments") {
			return errors.New("--comment-file and --comments cannot be combined")
		}
		var err error
		comments, err = readCommentFile(encCommentFile)
		if err != nil {
			return err
		}
	}

	// Keyfiles must exist before stdin buffering or stdout temp creation.
	for _, kf := range encKeyfiles {
		if _, err := os.Stat(kf); err != nil {
			return cliFileError("keyfile not found: %s", kf)
		}
	}

	// Auto-quiet when outputting to stdout (avoid mixing progress with data)
	if useStdout || jsonMode {
		encQuiet = true
	}

	// Stdin owns encrypted staging; stdout staging already contains ciphertext.
	var stdinSpool *fileops.EncryptedSpool
	var stdoutTempFile string
	defer func() {
		retErr = errors.Join(retErr, closeEncryptedStdin(stdinSpool), cleanupTempFiles(stdoutTempFile))
	}()

	outputFile := encOutput
	if outputFile == "" && useStdin {
		outputFile = "encrypted.pcv"
		if encCompress {
			outputFile = "encrypted.zip.pcv"
		}
	}
	if outputFile != "" && !useStdout && !strings.HasSuffix(outputFile, ".pcv") {
		outputFile += ".pcv"
	}
	if encPCV3 && !useStdout && outputFile != "" {
		if err := requireVacantPCV3Output(outputFile); err != nil {
			return err
		}
	}
	if useStdin && !useStdout {
		if err := validateEncryptOutputPaths(encryptInputs{}, encKeyfiles, outputFile, false); err != nil {
			return err
		}
	}
	if useStdin && !useStdout && !encYes {
		if info, err := os.Stat(outputFile); err == nil {
			if info.IsDir() {
				return fmt.Errorf("output path is a directory: %s", outputFile)
			}
			return fmt.Errorf("output file %s already exists; when reading input from stdin use -y to overwrite", outputFile)
		}
	}

	var inputs encryptInputs
	var err error

	// Handle stdin input
	if useStdin {
		stdinSpool, err = bufferEncryptionStdin(cmd.Context(), encOutput)
		if err != nil {
			return fmt.Errorf("buffering stdin: %w", err)
		}
		inputs.inputFiles = []string{stdinSpool.Path()}
		inputs.onlyFiles = []string{stdinSpool.Path()}
	} else {
		inputs, err = resolveEncryptInputsWithBudget(cmd.Context(), args, encGlob, encFollowSymlinks, fileops.NewZIPResourceBudget())
		if err != nil {
			return err
		}
	}
	allFiles := inputs.inputFiles
	onlyFiles := inputs.onlyFiles
	onlyFolders := inputs.onlyFolders
	payloadZip := len(allFiles) > 1 || len(onlyFolders) > 0 || encCompress

	// Determine output file
	if useStdout {
		// Create temp file for stdout output
		var err error
		stdoutTempFile, err = CreateTempOutput(0)
		if err != nil {
			return fmt.Errorf("creating temp output: %w", err)
		}
		if encPCV3 {
			if err := os.Remove(stdoutTempFile); err != nil {
				return fmt.Errorf("prepare PCV3 stdout target: %w", err)
			}
		}
		outputFile = stdoutTempFile
	} else if outputFile == "" {
		rawInput := ""
		if len(inputs.selections) == 1 {
			rawInput = inputs.selections[0]
		}
		outputFile = defaultEncryptOutput(rawInput, allFiles, onlyFolders, useStdin, payloadZip)
		if outputFile == "" {
			return errors.New("choose --output explicitly for the current, parent or root directory")
		}
	}

	// Add .pcv extension if missing (not for stdout temp)
	if !useStdout && !strings.HasSuffix(outputFile, ".pcv") {
		outputFile += ".pcv"
	}

	// Validate output collisions before confirmation or password work.
	if !useStdin && !useStdout {
		if err := validateEncryptOutputPaths(inputs, encKeyfiles, outputFile, encSplit); err != nil {
			return err
		}
	}

	if !useStdout {
		if err := requireVacantPCV3Output(outputFile); err != nil {
			return err
		}
	}

	// Get password. Owned []byte from boundary to KDF; zeroed when this returns.
	// A closure (not `defer secret.SecureZero(password)`) so the FINAL value is
	// zeroed — password is reassigned below by the stdin/interactive readers, and
	// a plain defer would bind the initial []byte(encPassword) at defer time.
	password := []byte(encPassword)
	defer func() { secret.SecureZero(password) }()
	passwordExplicit := cmd.Flags().Changed("password") || passwordFDSet
	if passwordFDSet {
		var err error
		secret.SecureZero(password)
		password, err = ReadPasswordFromFD(encPasswordFD)
		if err != nil {
			return err
		}
		if len(password) == 0 && len(encKeyfiles) == 0 {
			return fmt.Errorf("password input: %w", ErrPasswordEmpty)
		}
	} else if encPasswordStdin {
		var err error
		password, err = ReadPasswordFromStdin()
		if err != nil {
			return err
		}
		if len(password) == 0 && len(encKeyfiles) == 0 {
			return fmt.Errorf("password input: %w", ErrPasswordEmpty)
		}
	} else if len(password) == 0 && (len(encKeyfiles) == 0 || !passwordExplicit) {
		// Prompt for password interactively
		var err error
		password, err = ReadPasswordInteractive(true, encDeniability || (encPCV3 && len(encKeyfiles) > 0))
		if err != nil {
			return fmt.Errorf("password input: %w", err)
		}
	}

	// Initialize RS codecs
	rsCodecs, err := encoding.NewRSCodecs()
	if err != nil {
		return fmt.Errorf("initializing Reed-Solomon codecs: %w", err)
	}

	// Create reporter
	reporter := NewReporter(encQuiet)
	globalReporter.Store(reporter)
	defer globalReporter.CompareAndSwap(reporter, nil)

	// Build request
	req := &volume.EncryptRequest{
		InputFiles:      allFiles,
		BorrowedSpool:   stdinSpool,
		InputIdentities: inputs.inputIdentities,
		OnlyFiles:       onlyFiles,
		OnlyFolders:     onlyFolders,
		FollowSymlinks:  encFollowSymlinks,
		OutputFile:      outputFile,
		Password:        password,
		Keyfiles:        encKeyfiles,
		KeyfileOrdered:  encKeyfileOrder,
		PCV3:            encPCV3,
		Comments:        comments,
		Paranoid:        encParanoid,
		ReedSolomon:     encReedSolomon,
		Deniability:     encDeniability,
		Compress:        encCompress,
		Split:           encSplit,
		ChunkSize:       chunkSize,
		ChunkUnit:       chunkUnit,
		Reporter:        reporter,
		RSCodecs:        rsCodecs,
	}

	// Print info
	if !encQuiet {
		destName := outputFile
		if useStdout {
			destName = "stdout"
		}
		srcName := fmt.Sprintf("%d file(s)", len(allFiles))
		if useStdin {
			srcName = "stdin"
		}
		fmt.Fprintf(os.Stderr, "Encrypting %s to %s\n", srcName, destName)
		if encParanoid {
			fmt.Fprintln(os.Stderr, "Mode: Paranoid (Serpent-CTR + XChaCha20)")
		}
		if encReedSolomon {
			fmt.Fprintln(os.Stderr, "Reed-Solomon: Enabled")
		}
		if encDeniability {
			fmt.Fprintln(os.Stderr, "Deniability: Enabled")
		}
		if encPCV3 {
			fmt.Fprintln(os.Stderr, "Format: PCV3")
		}
		fmt.Fprintln(os.Stderr)
	}

	// Run encryption
	operationCtx := cmd.Context()
	if operationCtx == nil {
		operationCtx = context.Background()
	}
	if encPCV3 {
		var cancel context.CancelFunc
		operationCtx, cancel = context.WithCancel(operationCtx)
		reporter.setCancel(cancel)
		defer func() {
			reporter.setCancel(nil)
			cancel()
		}()
	}
	if encPCV3 && useStdout {
		// The PCV3 publication core now owns the absent random target name.
		// Never delete a later pathname replacement from the CLI defer.
		stdoutTempFile = ""
	}
	result, operationErr := volume.EncryptWithResult(operationCtx, req, pcv3operation.ExecutionOptions{RetainDurableOutput: useStdout, LinuxDesktopCleanup: true})
	reporter.Finish()
	if stdinSpool != nil {
		cleanupErr := closeEncryptedStdin(stdinSpool)
		stdinSpool = nil
		if cleanupErr != nil {
			if result != nil {
				result.WithCleanupWarning()
			}
			operationErr = errors.Join(operationErr, cleanupErr)
		}
	}
	return finishPCV3Encryption(operationCtx, result, operationErr, useStdout)
}

// finishPCV3Encryption consumes the runner-owned output capability. It never
// reopens a published pathname, which may already name an unrelated file.
func finishPCV3Encryption(operationCtx context.Context, result *pcv3operation.Result, operationErr error, useStdout bool) error {
	if result == nil {
		if operationErr != nil {
			return operationErr
		}
		return errors.New("PCV3 encryption result is unavailable")
	}
	adapter := pcv3CLIResultAdapter{result: result}
	transportErr := finishPCV3CLIStdout(operationCtx, adapter, useStdout)
	exitCode := renderPCV3CLIResult(os.Stderr, adapter, false, transportErr)
	if transportErr != nil {
		return errors.Join(transportErr, operationErr)
	}
	if exitCode != 0 {
		return errors.Join(newExitCodeError(exitCode, "PCV3 encryption did not complete cleanly"), operationErr)
	}
	return operationErr
}

// readCommentFile preserves embedded and trailing newlines, unlike a password line.
func readCommentFile(path string) (comment string, retErr error) {
	file, err := fileops.OpenRegularReadNoSymlink(path)
	if err != nil {
		return "", cliFileError("comment file could not be opened safely")
	}
	defer func() { retErr = errors.Join(retErr, file.Close()) }()
	buf := make([]byte, header.MaxCommentLen+1)
	defer secret.SecureZero(buf)
	n, err := io.ReadFull(file, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", cliFileError("comment file could not be read")
	}
	if n > header.MaxCommentLen || !utf8.Valid(buf[:n]) {
		return "", errors.New("comment file must contain at most 99999 bytes of valid UTF-8")
	}
	return string(buf[:n]), nil
}
