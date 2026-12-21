package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/keychain"
	"github.com/guneet-xyz/obscuro/internal/pwfile"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/guneet-xyz/obscuro/internal/version"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"
	"golang.org/x/mod/semver"
)

var password string
var passwordFile string
var namespace string

// Stdout is the writer for command output (payload data).
// Tests can override this to capture output.
var Stdout io.Writer = os.Stdout

// promptPasswordFn is a seam for testing password prompts.
var promptPasswordFn = promptPassword

// openTTYIOFn is a seam for testing TTY-backed prompts without a real terminal.
var openTTYIOFn = openTTYIO

// isStderrTTYFn is a seam for testing whether stderr is attached to a terminal.
var isStderrTTYFn = func() bool {
	fd := os.Stderr.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

// fetchLatestTagFn is a seam for testing background update checks without network calls.
var fetchLatestTagFn = fetchLatestTag

// updateResult carries the result of a background update check.
type updateResult struct {
	latest string
	err    error
}

var updateCh chan updateResult

// isCompletionCommand reports whether cmd is Cobra's shell completion generator
// ("completion" or any of its shell subcommands) or dynamic completion request
// ("__complete" / "__completeNoDesc").
func isCompletionCommand(cmd *cobra.Command) bool {
	for c := cmd; c != nil; c = c.Parent() {
		switch c.Name() {
		case "completion", cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd:
			return true
		}
	}
	return false
}

// isCIEnv reports whether the CI environment variable indicates a CI environment.
func isCIEnv() bool {
	ci := strings.TrimSpace(os.Getenv("CI"))
	if ci == "" || ci == "0" || strings.EqualFold(ci, "false") {
		return false
	}
	return true
}

// shouldCheckForUpdate reports whether PersistentPreRunE should launch a
// background GitHub release check for cmd.
func shouldCheckForUpdate(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	if os.Getenv("OBSCURO_NO_UPDATE_CHECK") == "1" {
		return false
	}
	if isCIEnv() {
		return false
	}
	if version.Version == "dev" {
		return false
	}
	if !isStderrTTYFn() {
		return false
	}
	if isCompletionCommand(cmd) {
		return false
	}
	switch cmd.Name() {
	case "upgrade", "version", "help", "run", "inject", "get", "list":
		return false
	}
	return true
}

// exitErr is a sentinel error type that carries an explicit OS exit code.
// Cobra returns 1 by default; exitErr lets auth store signal 2 (non-TTY/cancelled)
// and 3 (explicit --backend flag but backend unavailable), and run preserve a
// child command's exit status.
type exitErr struct {
	code int
	msg  string
}

func (e *exitErr) Error() string { return e.msg }

var rootCmd = &cobra.Command{
	Use:   "obscuro",
	Short: "Safely store encrypted secrets in your repository",
	Long: `Encrypt secrets and store them safely in your git repo.
Use 'obscuro inject' as a Helm post-renderer to replace __KEY__ placeholders at deploy time.
Use 'obscuro run -- COMMAND' to run a command with secrets in its environment.
Select secret groups with --namespace/-n (default: default); all share one master password.

Secrets are encrypted with Argon2id key derivation and AES-256-GCM.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		ensurePostInitCompletions(cmd.Root())
		updateCh = nil

		if !isCompletionCommand(cmd) && cmd.Name() != "help" {
			if err := store.ValidateNamespace(namespace); err != nil {
				return err
			}
		}

		if !shouldCheckForUpdate(cmd) {
			return nil
		}

		ch := make(chan updateResult, 1)
		updateCh = ch
		go func() {
			latest, err := fetchLatestTagFn()
			ch <- updateResult{latest: latest, err: err}
		}()
		return nil
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		ch := updateCh
		updateCh = nil
		if ch == nil {
			return
		}

		select {
		case res := <-ch:
			if res.err != nil || res.latest == "" {
				return
			}
			if semver.Compare(version.Version, res.latest) < 0 {
				fmt.Fprintf(os.Stderr, "\nA new version of obscuro is available: %s (current: %s). Run 'obscuro upgrade' to update.\n", res.latest, version.Version)
			}
		case <-time.After(2 * time.Second):
			// Don't block if the check is slow.
		}
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&password, "password", "p", "", "master password (avoids interactive prompt; visible in process list)")
	rootCmd.PersistentFlags().StringVar(&passwordFile, "password-file", "", "read master password from file (or - for stdin)")
	rootCmd.PersistentFlags().StringVarP(&namespace, "namespace", "n", store.DefaultNamespace, "secret namespace (all namespaces share the master password)")

	registerCompletions(rootCmd)
}

// Execute runs the root command.
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		var ee *exitErr
		if errors.As(err, &ee) {
			os.Exit(ee.code)
		}
		os.Exit(1)
	}
}

// RootCmd exposes the root command for testing.
func RootCmd() *cobra.Command {
	return rootCmd
}

// getPassword resolves the master password using the following priority:
//  1. --password / -p flag
//  2. --password-file flag (reads from file, or stdin if "-")
//  3. Configured backend (from cfg.PasswordBackend):
//     - "keychain" → OS keychain keyed by cfg.Salt
//     - "file"     → managed password file keyed by cfg.Salt
//     - "" or "none" → skipped (pre-migration vaults)
//     - unknown value → logged warning, skipped
//  4. OBSCURO_PASSWORD environment variable
//  5. Interactive /dev/tty prompt
func getPassword(prompt string, cfg store.Config) (string, error) {
	// 1. Flag
	if password != "" {
		return password, nil
	}

	// 2. Password file
	if passwordFile != "" {
		pw, err := readSecretFile(passwordFile)
		if err != nil {
			return "", fmt.Errorf("reading password file: %w", err)
		}
		return pw, nil
	}

	// 3. Configured backend
	switch cfg.PasswordBackend {
	case "", "none":
		// pre-migration vault or explicitly disabled; fall through to env/prompt
	case "keychain":
		if pw, err := keychain.Get(cfg.Salt); err == nil && pw != "" {
			return pw, nil
		}
		// keychain miss or error → fall through to env/prompt
	case "file":
		pw, err := pwfile.Read(cfg.Salt)
		if err == nil {
			return pw, nil
		}
		if !errors.Is(err, pwfile.ErrNotFound) {
			// Unexpected error (e.g. permission denied) → propagate
			return "", fmt.Errorf("reading password file: %w", err)
		}
		// ErrNotFound → fall through to env/prompt (first-run behaviour)
	default:
		fmt.Fprintf(os.Stderr, "warning: unknown password_backend %q in config, ignoring\n", cfg.PasswordBackend)
	}

	// 4. Environment variable
	if pw := os.Getenv("OBSCURO_PASSWORD"); pw != "" {
		return pw, nil
	}

	// 5. Interactive prompt
	return promptPasswordFn(prompt)
}

// promptPassword opens a TTY and reads a password from the user using the
// inline Bubble Tea secret prompt (falling back cleanly when not on a real TTY).
func promptPassword(prompt string) (string, error) {
	return promptSecretTUI(prompt, false)
}

// openTTY opens the terminal device directly, bypassing stdin.
// On Unix it opens /dev/tty read-write so callers can write prompts and read
// input from the same descriptor without hitting EBADF.
func openTTY() (*os.File, error) {
	if runtime.GOOS == "windows" {
		return os.Open("CONIN$")
	}
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

// openTTYIO opens readable and writable terminal handles directly, bypassing
// stdin and stdout. On Unix both handles share a single O_RDWR /dev/tty file
// descriptor; on Windows CONIN$ and CONOUT$ are opened separately and closed
// together by closeFn. Both console handles are opened read-write because
// GetConsoleMode/SetConsoleMode (used for TTY detection, raw mode, and VT
// processing) require GENERIC_READ even on the output screen buffer.
func openTTYIO() (in, out *os.File, closeFn func(), err error) {
	if runtime.GOOS == "windows" {
		in, err = os.OpenFile("CONIN$", os.O_RDWR, 0)
		if err != nil {
			return nil, nil, nil, err
		}
		out, err = os.OpenFile("CONOUT$", os.O_RDWR, 0)
		if err != nil {
			_ = in.Close()
			return nil, nil, nil, err
		}
		return in, out, func() {
			_ = in.Close()
			_ = out.Close()
		}, nil
	}

	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	return tty, tty, func() {
		_ = tty.Close()
	}, nil
}

const (
	strictV2Env        = "OBSCURO_STRICT_V2"
	minCiphertextVerV2 = 2
)

// effectiveMinCiphertextVersion returns the minimum ciphertext format version
// enforced for the vault: 2 when either cfg.MinCiphertextVersion >= 2 or
// OBSCURO_STRICT_V2=1 is set, otherwise 0 (allowing legacy v1 and v2).
func effectiveMinCiphertextVersion(cfg *store.Config) int {
	if os.Getenv(strictV2Env) == "1" {
		return minCiphertextVerV2
	}
	if cfg != nil && cfg.MinCiphertextVersion >= minCiphertextVerV2 {
		return cfg.MinCiphertextVersion
	}
	return 0
}

// verifyVaultKey verifies key against cfg.VerificationToken under minVersion.
// Policy rejections and unknown version prefixes are returned as actionable
// errors instead of a misleading "incorrect password" message.
func verifyVaultKey(key []byte, cfg *store.Config, minVersion int) error {
	ok, err := crypto.VerifyKeyWithPolicy(key, cfg.VerificationToken, minVersion)
	if err != nil {
		return fmt.Errorf("verification token in config.json: %w", err)
	}
	if !ok {
		return fmt.Errorf("incorrect password — verify your input or re-initialize with 'obscuro init'")
	}
	return nil
}

// decryptSecretForVault decrypts a secret while enforcing the vault's effective
// minimum ciphertext version policy.
func decryptSecretForVault(cfg *store.Config, key []byte, encoded, ns, name string) ([]byte, error) {
	return crypto.DecryptSecretWithPolicy(key, encoded, ns, name, effectiveMinCiphertextVersion(cfg))
}

// authenticate loads config, gets password, derives key, and verifies it.
func authenticate() ([]byte, error) {
	key, _, err := authenticateWithConfig()
	return key, err
}

// authenticateWithConfig loads config, resolves the password, derives the key,
// and verifies the verification token under the effective ciphertext policy.
func authenticateWithConfig() ([]byte, *store.Config, error) {
	return authenticateWithPolicy(false)
}

// authenticateAllowLegacy authenticates while permitting a legacy v1
// verification token even when strict v2 policy is active, allowing
// 'obscuro migrate' to upgrade legacy vaults when OBSCURO_STRICT_V2=1 is set.
func authenticateAllowLegacy() ([]byte, *store.Config, error) {
	return authenticateWithPolicy(true)
}

func authenticateWithPolicy(allowLegacy bool) ([]byte, *store.Config, error) {
	if !store.IsInitialized() {
		return nil, nil, fmt.Errorf("not initialized — run 'obscuro init' first")
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		return nil, nil, err
	}

	salt, err := cfg.DecodeSalt()
	if err != nil {
		return nil, nil, fmt.Errorf("decoding salt: %w", err)
	}

	pw, err := getPassword("Enter master password: ", *cfg)
	if err != nil {
		return nil, nil, err
	}

	key := crypto.DeriveKey(pw, salt)
	minVersion := effectiveMinCiphertextVersion(cfg)
	if allowLegacy {
		minVersion = 0
	}
	if err := verifyVaultKey(key, cfg, minVersion); err != nil {
		return nil, nil, err
	}

	return key, cfg, nil
}

// readSecretFile reads a secret from a file path, or from stdin if path is "-".
// It trims a single trailing newline to be friendly with files created by echo.
func readSecretFile(path string) (string, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return "", err
	}
	s := string(data)
	s = strings.TrimRight(s, "\r\n")
	return s, nil
}
