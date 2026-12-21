package cmd

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

// openEditorTTY opens the controlling terminal read-write on Unix so spawned
// editors can both read input and draw to stdout/stderr without EBADF.
// On Windows, CONIN$ is input-only; openEditorTTYIO pairs it with CONOUT$.
func openEditorTTY() (*os.File, error) {
	if runtime.GOOS == "windows" {
		return os.OpenFile("CONIN$", os.O_RDONLY, 0)
	}
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

// editOpenTTYFn is a seam for testing edit without requiring a controlling /dev/tty.
var editOpenTTYFn = openEditorTTY

// editorSignalGrace is how long launchEditor waits for a signaled editor
// process to exit cleanly before forcing termination with Kill.
var editorSignalGrace = 2 * time.Second

// openEditorTTYIO opens TTY descriptors for the spawned editor's stdin, stdout,
// and stderr and returns a close function for all opened handles.
func openEditorTTYIO() (stdin, stdout, stderr *os.File, closeFn func(), err error) {
	in, err := editOpenTTYFn()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if runtime.GOOS == "windows" && strings.EqualFold(in.Name(), "CONIN$") {
		out, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0)
		if err != nil {
			_ = in.Close()
			return nil, nil, nil, nil, err
		}
		return in, out, out, func() {
			_ = out.Close()
			_ = in.Close()
		}, nil
	}
	return in, in, in, func() {
		_ = in.Close()
	}, nil
}

// parseEditorCommand splits an editor command string into executable + args
// using shell-aware single/double quote parsing (e.g. `code --wait`,
// `vim -n -u NONE`, `"/path with spaces/ed" --wait`).
func parseEditorCommand(raw string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for _, r := range raw {
		if escaped {
			if inDouble && r != '"' && r != '\\' {
				cur.WriteRune('\\')
			}
			cur.WriteRune(r)
			escaped = false
			inToken = true
			continue
		}

		if inSingle {
			if r == '\'' {
				inSingle = false
			} else {
				cur.WriteRune(r)
			}
			continue
		}

		if inDouble {
			switch r {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteRune(r)
			}
			continue
		}

		switch {
		case r == '\'':
			inSingle = true
			inToken = true
		case r == '"':
			inDouble = true
			inToken = true
		case r == '\\' && runtime.GOOS != "windows":
			escaped = true
			inToken = true
		case unicode.IsSpace(r):
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}

	if escaped {
		return nil, fmt.Errorf("unterminated escape in editor command")
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in editor command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 || args[0] == "" {
		return nil, fmt.Errorf("editor command is empty")
	}
	return args, nil
}

// resolveEditor resolves the editor executable and arguments from
// $VISUAL -> $EDITOR -> "vi" and validates that the binary exists on PATH.
func resolveEditor() (string, []string, error) {
	raw := strings.TrimSpace(os.Getenv("VISUAL"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("EDITOR"))
	}
	if raw == "" {
		raw = "vi"
	}

	parts, err := parseEditorCommand(raw)
	if err != nil {
		return "", nil, fmt.Errorf("invalid editor command %q: %w — set $VISUAL or $EDITOR to a valid command", raw, err)
	}

	bin, err := exec.LookPath(parts[0])
	if err != nil {
		return "", nil, fmt.Errorf("editor %q not found in PATH — set $VISUAL or $EDITOR to an installed editor", parts[0])
	}

	return bin, parts[1:], nil
}

// normalizeEditorOutput strips a single editor-appended trailing newline
// (\n or \r\n) when the edited value is single-line and the original value did
// not already end with a newline (including newly created secrets where
// original is nil/empty). Originals that already ended with \n and multiline
// edited values are preserved verbatim.
func normalizeEditorOutput(original, edited []byte) []byte {
	if len(original) > 0 && bytes.HasSuffix(original, []byte("\n")) {
		return edited
	}
	var trimmed []byte
	switch {
	case bytes.HasSuffix(edited, []byte("\r\n")):
		trimmed = edited[:len(edited)-2]
	case bytes.HasSuffix(edited, []byte("\n")):
		trimmed = edited[:len(edited)-1]
	default:
		return edited
	}
	if bytes.IndexByte(trimmed, '\n') >= 0 {
		return edited
	}
	return trimmed
}

// editorTempFilename returns a safe filename inside the private temp directory
// derived from keyName. The result always has a fixed "obscuro-" prefix and
// ".txt" suffix so the base name can never be a Windows reserved device name
// (CON, NUL, COM1, LPT1, CONIN$, ...) on any OS. Unsafe or empty key names
// fall back to "obscuro-secret.txt".
func editorTempFilename(keyName string) string {
	const prefix, suffix, fallback = "obscuro-", ".txt", "obscuro-secret.txt"
	if keyName == "" || len(keyName) > 64 {
		return fallback
	}
	for i := 0; i < len(keyName); i++ {
		c := keyName[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 && !isAlphaNum {
			return fallback
		}
		if !isAlphaNum && c != '_' && c != '-' && c != '.' {
			return fallback
		}
	}
	return prefix + keyName + suffix
}

// secureRemoveTempDir overwrites tmpPath with zeros (best-effort) and removes
// the enclosing temp directory.
func secureRemoveTempDir(dir, tmpPath string, minSize int) {
	if f, err := os.OpenFile(tmpPath, os.O_WRONLY, 0); err == nil {
		size := int64(minSize)
		if info, statErr := f.Stat(); statErr == nil && info.Size() > size {
			size = info.Size()
		}
		if size > 0 {
			zeros := make([]byte, 32*1024)
			for remaining := size; remaining > 0; {
				chunk := int64(len(zeros))
				if remaining < chunk {
					chunk = remaining
				}
				if _, werr := f.Write(zeros[:chunk]); werr != nil {
					break
				}
				remaining -= chunk
			}
			_ = f.Sync()
		}
		_ = f.Close()
	}
	_ = os.RemoveAll(dir)
}

// editorInterruptedError is the error returned when SIGINT/SIGTERM cancels an edit.
func editorInterruptedError(sig os.Signal) error {
	return fmt.Errorf("editor interrupted by signal (%s), changes discarded", sig)
}

// stopEditorSignals unregisters sigCh and reports any SIGINT/SIGTERM that was
// delivered before unregistration (for example after the editor exited but
// before the edit was accepted). signal.Stop guarantees no further sends to
// sigCh once it returns, so draining afterwards closes the late-signal race.
func stopEditorSignals(sigCh chan os.Signal) error {
	signal.Stop(sigCh)
	select {
	case sig := <-sigCh:
		return editorInterruptedError(sig)
	default:
		return nil
	}
}

// editorExitedHook is a test seam invoked after the editor exits successfully
// and before pending signals are checked. It is nil in production.
var editorExitedHook func()

// runEditorWithSignals starts the editor command and waits for it to exit while
// handling SIGINT/SIGTERM so the caller can always wipe and remove the temp dir.
func runEditorWithSignals(c *exec.Cmd, sigCh <-chan os.Signal) error {
	select {
	case sig := <-sigCh:
		return editorInterruptedError(sig)
	default:
	}

	if err := c.Start(); err != nil {
		return fmt.Errorf("starting editor: %w", err)
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- c.Wait()
	}()

	select {
	case err := <-waitCh:
		if err != nil {
			return fmt.Errorf("editor exited with error, changes discarded: %w", err)
		}
		return nil
	case sig := <-sigCh:
		if c.Process != nil {
			if err := c.Process.Signal(sig); err != nil {
				_ = c.Process.Kill()
			}
		}
		timer := time.NewTimer(editorSignalGrace)
		defer timer.Stop()
		select {
		case <-waitCh:
		case <-timer.C:
			if c.Process != nil {
				_ = c.Process.Kill()
			}
			<-waitCh
		}
		return editorInterruptedError(sig)
	}
}

// launchEditor spawns the resolved interactive editor ($VISUAL -> $EDITOR -> vi)
// on a private 0600 tempfile inside a 0700 directory, guarantees signal-safe
// zeroization and removal of the temp directory, and normalizes single-line
// trailing newlines. Pass initial == nil when creating a new secret.
func launchEditor(initial []byte, keyName string) (edited []byte, changed bool, err error) {
	editorBin, editorArgs, err := resolveEditor()
	if err != nil {
		return nil, false, err
	}

	stdin, stdout, stderr, closeTTY, err := openEditorTTYIO()
	if err != nil {
		return nil, false, fmt.Errorf("cannot open terminal: %w", err)
	}
	defer closeTTY()

	// Register signal handling before creating the plaintext tempfile so
	// deferred cleanup always completes before default signal disposition
	// is restored (defers run LIFO).
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	dir, err := os.MkdirTemp("", "obscuro-edit-")
	if err != nil {
		return nil, false, fmt.Errorf("creating temp dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, false, fmt.Errorf("setting temp dir permissions: %w", err)
	}

	tmpPath := filepath.Join(dir, editorTempFilename(keyName))
	maxWritten := len(initial)
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			secureRemoveTempDir(dir, tmpPath, maxWritten)
		})
	}
	defer cleanup()

	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("creating temp file: %w", err)
	}
	if len(initial) > 0 {
		if _, err := tmp.Write(initial); err != nil {
			_ = tmp.Close()
			return nil, false, fmt.Errorf("writing temp file: %w", err)
		}
	}
	if err := tmp.Close(); err != nil {
		return nil, false, fmt.Errorf("closing temp file: %w", err)
	}

	cmdArgs := make([]string, 0, len(editorArgs)+1)
	cmdArgs = append(cmdArgs, editorArgs...)
	cmdArgs = append(cmdArgs, tmpPath)

	c := exec.Command(editorBin, cmdArgs...)
	c.Stdin = stdin
	c.Stdout = stdout
	c.Stderr = stderr

	if err := runEditorWithSignals(c, sigCh); err != nil {
		return nil, false, err
	}
	if editorExitedHook != nil {
		editorExitedHook()
	}

	rawEdited, err := os.ReadFile(tmpPath)
	if err != nil {
		return nil, false, fmt.Errorf("reading temp file: %w", err)
	}
	defer clear(rawEdited)
	if len(rawEdited) > maxWritten {
		maxWritten = len(rawEdited)
	}

	// Wipe the plaintext before restoring default signal disposition, then
	// discard the edit if SIGINT/SIGTERM arrived after the editor exited.
	cleanup()
	if err := stopEditorSignals(sigCh); err != nil {
		return nil, false, err
	}

	normalized := normalizeEditorOutput(initial, rawEdited)
	result := make([]byte, len(normalized))
	copy(result, normalized)

	if bytes.Equal(result, initial) {
		return result, false, nil
	}
	return result, true, nil
}

var editCmd = &cobra.Command{
	Use:   "edit KEY",
	Short: "Edit a secret in your default editor",
	Long: "Edits a secret in your default editor ($VISUAL, $EDITOR, or vi).\n\n" +
		"The decrypted value is written to a temporary file inside a private 0700 directory with mode 0600. " +
		"After the editor exits, the file is overwritten with zeros and removed.\n\n" +
		"This is a defense-in-depth measure, NOT a forensic guarantee: editor swap/backup files may write copies elsewhere, " +
		"and copy-on-write filesystems (APFS, btrfs, ZFS) may retain old blocks despite the overwrite.",
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		name := args[0]

		if !store.IsInitialized() {
			return fmt.Errorf("not initialized — run 'obscuro init' first")
		}
		if _, _, err := resolveEditor(); err != nil {
			return err
		}

		key, cfg, err := authenticateWithConfig()
		if err != nil {
			return err
		}
		defer clear(key)

		secrets, err := store.LoadNamespaceSecrets(namespace)
		if err != nil {
			return err
		}

		encrypted, ok := secrets[name]
		if !ok {
			return fmt.Errorf("secret '%s' not found in namespace '%s'", name, namespace)
		}

		plaintext, err := decryptSecretForVault(cfg, key, encrypted, namespace, name)
		if err != nil {
			return fmt.Errorf("decrypting secret: %w", err)
		}
		defer clear(plaintext)

		edited, changed, err := launchEditor(plaintext, name)
		if err != nil {
			return err
		}
		defer clear(edited)

		if !changed {
			fmt.Fprintln(os.Stderr, "No changes.")
			return nil
		}

		if len(edited) == 0 {
			return fmt.Errorf("secret value cannot be empty")
		}

		newEncrypted, err := crypto.EncryptSecret(key, edited, namespace, name)
		if err != nil {
			return err
		}

		secrets[name] = newEncrypted
		if err := store.SaveNamespaceSecrets(namespace, secrets); err != nil {
			return err
		}

		fmt.Fprintf(os.Stderr, "Secret '%s' updated.\n", name)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(editCmd)
}
