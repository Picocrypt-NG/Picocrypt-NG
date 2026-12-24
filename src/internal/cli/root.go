package cli

import (
	"Picocrypt-NG/internal/pcv3operation"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"
)

// Version is set by main.go
var Version = "dev"

const (
	ExitGeneralError                 = 1
	ExitForceDecryptKept             = 2
	ExitPCV3Warning                  = 2
	ExitPCV3DurabilityUncertain      = 3
	ExitPCV3PublicationIndeterminate = 4
)

func pcv3ExitCode(result pcv3CLIResult) int {
	if result == nil {
		return ExitGeneralError
	}
	switch result.CompletionClass() {
	case pcv3operation.CompletionClean:
		return 0
	case pcv3operation.CompletionWarning:
		// A durable full volume does not mean the requested split succeeded.
		if result.IsWriteOutput() && result.Outcome() == pcv3operation.OutcomeOperationFailed {
			return ExitGeneralError
		}
		for _, warning := range result.Warnings() {
			if warning == pcv3operation.WarningArchiveReadback {
				return ExitGeneralError
			}
		}
		return ExitPCV3Warning
	case pcv3operation.CompletionDurabilityUncertain:
		return ExitPCV3DurabilityUncertain
	case pcv3operation.CompletionPublicationIndeterminate:
		return ExitPCV3PublicationIndeterminate
	default:
		return ExitGeneralError
	}
}

type ExitCodeError interface {
	error
	ExitCode() int
}

type exitCodeError struct {
	message string
	code    int
}

func newExitCodeError(code int, message string) error {
	return exitCodeError{
		message: message,
		code:    code,
	}
}

func (e exitCodeError) Error() string {
	return e.message
}

func (e exitCodeError) ExitCode() int {
	return e.code
}

func exitCodeForError(err error) int {
	if err == nil {
		return 0
	}

	if exitErr, ok := errors.AsType[ExitCodeError](err); ok {
		return exitErr.ExitCode()
	}
	return ExitGeneralError
}

func isExitCodeError(err error) bool {
	var exitErr ExitCodeError
	return errors.As(err, &exitErr)
}

// rootCmd is the base command when called without subcommands
var rootCmd = &cobra.Command{
	Use:   "Picocrypt-NG",
	Short: "Secure file encryption tool",
	Long: `Picocrypt-NG is a secure file encryption tool that uses:
  - Argon2id for password-based key derivation (memory-hard, GPU-resistant)
  - XChaCha20 for symmetric encryption (256-bit security, extended nonce)
  - BLAKE2b-512 for message authentication (or HMAC-SHA3 in paranoid mode)
  - Optional Serpent-CTR as second cipher layer (paranoid mode)
  - Reed-Solomon error correction for data recovery`,
	Version:       Version,
	SilenceErrors: true,
	SilenceUsage:  true,
}

// Global reporter for signal handling (atomic for safe concurrent access)
var globalReporter atomic.Pointer[Reporter]

// savedTerminalState holds the terminal mode captured at the start of an
// interactive password prompt. term.ReadPassword puts the tty in no-echo mode
// and restores it via a deferred ioctl on normal return; but a SIGINT during
// the prompt drives the signal handler to os.Exit, which skips deferred
// functions and would leave the shell with echo disabled. The signal handler
// reads this to restore the tty before exiting. Nil outside a prompt, so the
// restore is a no-op on every other path.
var savedTerminalState atomic.Pointer[term.State]

// exitFn and restoreTerminalFn are overridable in tests; the signal path calls
// os.Exit and a real termios ioctl, neither of which a unit test can exercise.
var (
	exitFn            = os.Exit
	restoreTerminalFn = func(s *term.State) { _ = term.Restore(int(os.Stdin.Fd()), s) }
)

// handleSignal cancels active stdin accumulation or an operation cooperatively.
// Otherwise, typically during the password prompt, it restores the terminal
// mode before exiting so the shell is not left with echo disabled.
func handleSignal() {
	if cancelActiveEncryptedStdinCopy() {
		return
	}
	if r := globalReporter.Load(); r != nil {
		r.Cancel()
		return
	}
	restoreTerminalState()
	_ = cleanupActiveStdinTemp()
	_ = cleanupActiveEncryptedStdin()
	exitFn(1)
}

// restoreTerminalState restores the tty mode captured at prompt start, if any.
func restoreTerminalState() {
	if s := savedTerminalState.Load(); s != nil {
		restoreTerminalFn(s)
	}
}

// Execute runs the CLI application.
// Returns true if CLI mode was activated, false if GUI should run instead.
func Execute(version string) bool {
	return ExecuteWithStartupError(version, nil)
}

// ExecuteWithStartupError preserves help/version and syntax errors when the
// executable's startup policy failed, but refuses operations before their
// Run/RunE functions can read plaintext, credentials, or create output. Embedded
// callers of Execute keep responsibility for their own host process policy.
func ExecuteWithStartupError(version string, startupErr error) bool {
	if !detectCLIMode(os.Args[1:]) {
		return false
	}

	if code := RunCLIOnly(version, startupErr); code != 0 {
		os.Exit(code)
	}
	return true
}

// RunCLIOnly sends every argument to Cobra, including unknown commands and flags.
func RunCLIOnly(version string, startupErr error) int {
	Version = version
	rootCmd.Version = version
	return executeCLICommandWithStartupError(startupErr)
}

// executeCLICommand owns signal registration until command cleanup and result
// reporting finish. The signal loop never writes to possibly stalled stderr.
func executeCLICommand() int {
	return executeCLICommandWithStartupError(nil)
}

func executeCLICommandWithStartupError(startupErr error) int {
	// Cobra rejects unknown commands before parsing flags, and normally
	// prints help for a missing command. Honor a global JSON request in both
	// cases without scanning flag values or literal operands for "--json".
	_, jsonMode = detectCLICommand(os.Args[1:])
	defer func() { jsonMode, jsonResult = false, cliJSONResult{} }()
	if jsonMode {
		rootCmd.RunE = func(*cobra.Command, []string) error { return errors.New("missing command") }
		defer func() { rootCmd.RunE = nil }()
	}
	if startupErr != nil {
		previous := rootCmd.PersistentPreRunE
		rootCmd.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
			if cmd.Name() == "help" && cmd.Parent() == rootCmd {
				if previous != nil {
					return previous(cmd, args)
				}
				return nil
			}
			if jsonMode {
				jsonResult.Error = "startup"
			}
			return startupErr
		}
		defer func() { rootCmd.PersistentPreRunE = previous }()
	}
	signals := make(chan os.Signal, 2)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	stop := make(chan struct{})
	stopped := make(chan struct{})
	var interrupted atomic.Bool
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-signals:
				if interrupted.Swap(true) {
					// A repeated interrupt abandons cooperative cleanup. Restore the tty
					// and exit without waiting on filesystem I/O or an encrypted owner lock.
					restoreTerminalState()
					exitFn(1)
					return
				}
				handleSignal()
			}
		}
	}()
	defer func() {
		signal.Stop(signals)
		close(stop)
		<-stopped
	}()
	cmd, err := rootCmd.ExecuteC()
	if jsonMode {
		if err == nil && jsonResult.Outcome == "" {
			// Help and version are informational and have already printed.
			return 0
		}
		return jsonResult.write(os.Stdout, cmd, err)
	}
	if interrupted.Load() {
		fmt.Fprintln(os.Stderr, "\nCancelling operation...")
	}
	if err != nil && !isExitCodeError(err) {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	return exitCodeForError(err)
}

func detectCLIMode(args []string) bool {
	if len(args) == 0 {
		return false
	}

	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "-v" || arg == "--version" {
			return true
		}
	}
	cli, _ := detectCLICommand(args)
	return cli
}

func detectCLICommand(args []string) (cli, json bool) {
	index := 0
	for index < len(args) {
		arg := args[index]
		if arg == "--" {
			index++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}

		flagToken, value, hasInlineValue := strings.Cut(arg, "=")

		flag := lookupRootPersistentFlag(flagToken)
		if flag == nil {
			return hasKnownRootCommand(args[index+1:]), false
		}
		if flag.Name == "json" {
			enabled, _ := strconv.ParseBool(value)
			return true, !hasInlineValue || enabled
		}

		if flag.NoOptDefVal == "" && !hasInlineValue {
			remaining := args[index:]
			if len(remaining) < 2 {
				return true, false
			}
			if isKnownRootCommand(remaining[1]) {
				return true, false
			}
			index++
		}

		index++
	}

	if index >= len(args) {
		return false, false
	}

	return isKnownRootCommand(args[index]), false
}

func lookupRootPersistentFlag(token string) *pflag.Flag {
	switch {
	case strings.HasPrefix(token, "--"):
		return rootCmd.PersistentFlags().Lookup(strings.TrimPrefix(token, "--"))
	case strings.HasPrefix(token, "-") && len(token) == 2:
		return rootCmd.PersistentFlags().ShorthandLookup(strings.TrimPrefix(token, "-"))
	default:
		return nil
	}
}

func hasKnownRootCommand(args []string) bool {
	return slices.ContainsFunc(args, isKnownRootCommand)
}

func isKnownRootCommand(token string) bool {
	if token == "help" {
		return true
	}

	for _, cmd := range rootCmd.Commands() {
		if cmd.Name() == token {
			return true
		}
		if slices.Contains(cmd.Aliases, token) {
			return true
		}
	}

	return false
}

func init() {
	// Disable default completion command
	rootCmd.CompletionOptions.DisableDefaultCmd = true

	// Global flags
	rootCmd.PersistentFlags().BoolVar(&jsonMode, "json", false, "Write one non-interactive JSON result to stdout (incompatible with --output=-)")
	rootCmd.PersistentFlags().StringVar(&TempDirOverride, "temp-dir", "", "Directory for temp files (overrides automatic selection)")
}
