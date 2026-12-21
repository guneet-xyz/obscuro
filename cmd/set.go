package cmd

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

const (
	defaultGenerateBytes  = 32
	minGenerateBytes      = 1
	maxGenerateBytes      = 4096
	defaultGenerateFormat = "base64url"

	alphanumericAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	// Largest multiple of len(alphanumericAlphabet) (62) <= 256 for unbiased rejection sampling.
	alphanumericMaxByte = (256 / len(alphanumericAlphabet)) * len(alphanumericAlphabet)
)

var secretValue string
var secretValueFile string
var setGenerate bool
var setBytes int
var setFormat string
var setRaw bool
var setMultiline bool
var setEditor bool
var setForce bool
var setNoOverwrite bool

// setFlagNames lists every flag owned by setCmd, for resetSetFlagState.
var setFlagNames = []string{"value", "value-file", "raw", "generate", "bytes", "format", "multiline", "editor", "force", "no-overwrite"}

// setIsInteractiveFn reports whether set runs in an interactive terminal
// session (stdin and stderr are both terminals). It gates the overwrite
// confirmation, the rich value prompt, and 0-argument multi-secret entry.
var setIsInteractiveFn = func() bool {
	return isTerminalFile(os.Stdin) && isTerminalFile(os.Stderr)
}

var setCmd = &cobra.Command{
	Use:   "set [KEY]",
	Short: "Set an encrypted secret",
	Long: `Encrypts and stores a secret under KEY in the selected namespace.

By default, prompts interactively for the secret value (Ctrl+G generates a
random value, Ctrl+E switches to multiline entry, pasting multiple lines
switches automatically). Use --value or --value-file to supply a value
non-interactively, --multiline to type or paste a multiline value inline,
--editor to compose it in $VISUAL/$EDITOR, or --generate to create a
cryptographically random secret in-process without printing it to stdout or
stderr.

--value-file trims exactly one trailing newline (\n or \r\n); add --raw to
store the file's bytes verbatim. --value "" stores an empty value.

If KEY already exists and set runs in a terminal, you are asked before it is
overwritten. --force/-f overwrites without asking; --no-overwrite fails
instead. Without a terminal (scripts, CI) an existing KEY is overwritten, as
in earlier releases.

Run 'obscuro set' with no KEY in a terminal to add several secrets in one
authenticated session.

When --generate is set, --bytes controls the entropy in bytes (1..4096, default
32) and --format selects the encoding:
  - base64url    unpadded URL-safe base64 (default)
  - base64       standard base64
  - hex          lowercase hexadecimal
  - alphanumeric ASCII [A-Za-z0-9] via unbiased rejection sampling, with
                 character length ceil(8 * bytes / log2(62)) to preserve at
                 least 8*bytes bits of entropy (e.g. 32 bytes -> 43 chars)`,
	// Arguments are validated in RunE so the deferred flag reset always runs.
	Args:         cobra.ArbitraryArgs,
	SilenceUsage: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		defer resetSetFlagState(cmd)

		if err := validateSetFlags(cmd); err != nil {
			return err
		}

		if len(args) == 0 && !hasSetValueSource(cmd) && setIsInteractiveFn() {
			return runSetInteractive()
		}
		if err := cobra.ExactArgs(1)(cmd, args); err != nil {
			return err
		}
		return runSetSingle(cmd, args[0])
	},
}

// resetSetFlagState clears set's flag variables and their Changed bits. Cobra
// keeps both across Execute calls in one process, so without this an earlier
// invocation could make a later one see --value "" it never received.
func resetSetFlagState(cmd *cobra.Command) {
	secretValue = ""
	secretValueFile = ""
	setRaw = false
	setGenerate = false
	setBytes = defaultGenerateBytes
	setFormat = defaultGenerateFormat
	setMultiline = false
	setEditor = false
	setForce = false
	setNoOverwrite = false
	for _, name := range setFlagNames {
		if f := cmd.Flags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
}

// hasSetValueSource reports whether any flag that only applies to a single
// KEY was passed.
func hasSetValueSource(cmd *cobra.Command) bool {
	for _, name := range []string{"value", "value-file", "raw", "generate", "bytes", "format", "multiline", "editor"} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

func runSetSingle(cmd *cobra.Command, name string) error {
	flags := cmd.Flags()

	if !store.IsInitialized() {
		return fmt.Errorf("not initialized — run 'obscuro init' first")
	}
	secrets, err := store.LoadNamespaceSecrets(namespace)
	if err != nil {
		return err
	}
	existing, exists := secrets[name]
	if exists && setNoOverwrite {
		return fmt.Errorf("secret '%s' already exists in namespace '%s' (--no-overwrite); use --force to replace it", name, namespace)
	}
	if setEditor {
		if _, _, err := resolveEditor(); err != nil {
			return err
		}
	}

	interactive := setIsInteractiveFn()
	// --editor shows the current value, and saving it unchanged is a no-op,
	// so it needs no separate overwrite confirmation.
	if exists && interactive && !setForce && !setEditor {
		ok, err := promptConfirmYN(fmt.Sprintf("Overwrite existing secret '%s'?", name), false)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return fmt.Errorf("%w — secret '%s' was not changed", ErrCancelled, name)
			}
			return err
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "Secret '%s' was not changed.\n", name)
			return nil
		}
	}

	key, cfg, err := authenticateWithConfig()
	if err != nil {
		return err
	}
	defer clear(key)

	var plaintext []byte
	allowEmpty := false
	switch {
	case setGenerate:
		plaintext, err = generateSecret(rand.Reader, setBytes, setFormat)
		if err != nil {
			return err
		}
	case flags.Changed("value"):
		plaintext = []byte(secretValue)
		allowEmpty = true
	case flags.Changed("value-file"):
		plaintext, err = readSetValueFile(secretValueFile, setRaw)
		if err != nil {
			return fmt.Errorf("reading value file: %w", err)
		}
	case setEditor:
		var initial []byte
		if exists {
			initial, err = decryptSecretForVault(cfg, key, existing, namespace, name)
			if err != nil {
				return fmt.Errorf("decrypting secret: %w", err)
			}
			defer clear(initial)
		}
		edited, changed, err := launchEditor(initial, name)
		if err != nil {
			return err
		}
		if !changed {
			clear(edited)
			fmt.Fprintln(os.Stderr, "No changes.")
			return nil
		}
		plaintext = edited
	case setMultiline:
		fmt.Fprintf(os.Stderr, "Enter the secret value for '%s'.\n", name)
		res, err := promptSecretValueWithOptions("Enter secret value:", secretPromptOptions{StartMultiline: true})
		if err != nil {
			return fmt.Errorf("reading secret: %w", err)
		}
		plaintext = []byte(res.Value)
	default:
		fmt.Fprintf(os.Stderr, "Enter the secret value for '%s'.\n", name)
		plaintext, err = promptSetValue("Enter secret value: ", interactive)
		if err != nil {
			return fmt.Errorf("reading secret: %w", err)
		}
	}
	defer clear(plaintext)

	if len(plaintext) == 0 && !allowEmpty {
		return fmt.Errorf("secret value cannot be empty")
	}

	if err := storeSecret(key, name, plaintext); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, setResultMessage(name, exists))
	return nil
}

// promptSetValue prompts for a value. In an interactive session it uses the
// rich prompt (multiline paste, Ctrl+E multiline, Ctrl+G generate with the
// default --bytes/--format); otherwise it keeps the plain password prompt.
func promptSetValue(label string, interactive bool) ([]byte, error) {
	if !interactive {
		v, err := promptPasswordFn(label)
		if err != nil {
			return nil, err
		}
		return []byte(v), nil
	}
	res, err := promptSecretValueWithOptions(label, secretPromptOptions{
		AllowMultiline:       true,
		AllowGenerate:        true,
		AllowSwitchMultiline: true,
	})
	if err != nil {
		return nil, err
	}
	if res.Generate {
		return generateSecret(rand.Reader, defaultGenerateBytes, defaultGenerateFormat)
	}
	return []byte(res.Value), nil
}

// storeSecret encrypts plaintext under (namespace, name) and saves it. The
// namespace is reloaded right before saving so secrets written by another
// process while set waited for input are kept.
func storeSecret(key []byte, name string, plaintext []byte) error {
	encrypted, err := crypto.EncryptSecret(key, plaintext, namespace, name)
	if err != nil {
		return err
	}
	secrets, err := store.LoadNamespaceSecrets(namespace)
	if err != nil {
		return err
	}
	secrets[name] = encrypted
	return store.SaveNamespaceSecrets(namespace, secrets)
}

// setResultMessage returns the "Created/Updated secret" confirmation. It
// never includes the value.
func setResultMessage(name string, existed bool) string {
	verb := "Created"
	if existed {
		verb = "Updated"
	}
	return fmt.Sprintf("%s secret '%s'%s", verb, name, namespaceSuffix())
}

func namespaceSuffix() string {
	if namespace == store.DefaultNamespace {
		return ""
	}
	return fmt.Sprintf(" in namespace '%s'", namespace)
}

// readSetValueFile reads --value-file (or stdin for "-"). Unless raw is set,
// exactly one trailing "\n" or "\r\n" is trimmed, so files written by echo or
// an editor round-trip while intentional trailing blank lines survive.
func readSetValueFile(path string, raw bool) ([]byte, error) {
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if raw {
		return data, nil
	}
	return trimOneTrailingNewline(data), nil
}

func trimOneTrailingNewline(b []byte) []byte {
	switch {
	case bytes.HasSuffix(b, []byte("\r\n")):
		return b[:len(b)-2]
	case bytes.HasSuffix(b, []byte("\n")):
		return b[:len(b)-1]
	}
	return b
}

func validateSetFlags(cmd *cobra.Command) error {
	flags := cmd.Flags()
	valueSet := flags.Changed("value")
	fileSet := flags.Changed("value-file")

	if setForce && setNoOverwrite {
		return fmt.Errorf("cannot combine --force with --no-overwrite")
	}
	if valueSet && fileSet {
		return fmt.Errorf("cannot combine --value with --value-file")
	}
	if setRaw && !fileSet {
		return fmt.Errorf("--raw requires --value-file")
	}
	if setMultiline && setEditor {
		return fmt.Errorf("cannot combine --multiline with --editor")
	}
	for _, mode := range []struct {
		on   bool
		name string
	}{{setMultiline, "--multiline"}, {setEditor, "--editor"}} {
		if !mode.on {
			continue
		}
		switch {
		case setGenerate:
			return fmt.Errorf("cannot combine --generate with %s", mode.name)
		case valueSet:
			return fmt.Errorf("cannot combine %s with --value", mode.name)
		case fileSet:
			return fmt.Errorf("cannot combine %s with --value-file", mode.name)
		}
	}

	if setGenerate {
		if valueSet {
			return fmt.Errorf("cannot combine --generate with --value")
		}
		if fileSet {
			return fmt.Errorf("cannot combine --generate with --value-file")
		}
		if setBytes < minGenerateBytes || setBytes > maxGenerateBytes {
			return fmt.Errorf("--bytes must be between %d and %d (got %d)", minGenerateBytes, maxGenerateBytes, setBytes)
		}
		switch setFormat {
		case "base64url", "base64", "hex", "alphanumeric":
		default:
			return fmt.Errorf("invalid --format %q: must be one of base64url, base64, hex, alphanumeric", setFormat)
		}
		return nil
	}

	if flags.Changed("bytes") {
		return fmt.Errorf("--bytes requires --generate")
	}
	if flags.Changed("format") {
		return fmt.Errorf("--format requires --generate")
	}
	return nil
}

// alphanumericLength returns the smallest number of [A-Za-z0-9] characters
// carrying at least n bytes (8*n bits) of entropy: ceil(8*n / log2(62)).
func alphanumericLength(n int) int {
	return int(math.Ceil(float64(n*8) / math.Log2(float64(len(alphanumericAlphabet)))))
}

func generateSecret(randReader io.Reader, numBytes int, format string) ([]byte, error) {
	if numBytes < minGenerateBytes || numBytes > maxGenerateBytes {
		return nil, fmt.Errorf("--bytes must be between %d and %d (got %d)", minGenerateBytes, maxGenerateBytes, numBytes)
	}

	switch format {
	case "base64url":
		raw := make([]byte, numBytes)
		defer clear(raw)
		if _, err := io.ReadFull(randReader, raw); err != nil {
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		out := make([]byte, base64.RawURLEncoding.EncodedLen(len(raw)))
		base64.RawURLEncoding.Encode(out, raw)
		return out, nil
	case "base64":
		raw := make([]byte, numBytes)
		defer clear(raw)
		if _, err := io.ReadFull(randReader, raw); err != nil {
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		out := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
		base64.StdEncoding.Encode(out, raw)
		return out, nil
	case "hex":
		raw := make([]byte, numBytes)
		defer clear(raw)
		if _, err := io.ReadFull(randReader, raw); err != nil {
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		out := make([]byte, hex.EncodedLen(len(raw)))
		hex.Encode(out, raw)
		return out, nil
	case "alphanumeric":
		return generateAlphanumeric(randReader, numBytes)
	default:
		return nil, fmt.Errorf("invalid --format %q: must be one of base64url, base64, hex, alphanumeric", format)
	}
}

func generateAlphanumeric(randReader io.Reader, numBytes int) ([]byte, error) {
	length := alphanumericLength(numBytes)
	out := make([]byte, length)

	chunkSize := length + length/16 + 1
	if chunkSize > 4096 {
		chunkSize = 4096
	}
	buf := make([]byte, chunkSize)
	defer clear(buf)

	written := 0
	for written < length {
		need := length - written
		readLen := need + need/16 + 1
		if readLen > len(buf) {
			readLen = len(buf)
		}
		n, err := randReader.Read(buf[:readLen])
		for _, b := range buf[:n] {
			if int(b) >= alphanumericMaxByte {
				continue
			}
			out[written] = alphanumericAlphabet[int(b)%len(alphanumericAlphabet)]
			written++
			if written == length {
				break
			}
		}
		if written == length {
			break
		}
		if err != nil {
			clear(out)
			return nil, fmt.Errorf("generating random bytes: %w", err)
		}
		if n == 0 {
			clear(out)
			return nil, fmt.Errorf("generating random bytes: %w", io.ErrUnexpectedEOF)
		}
	}
	return out, nil
}

func init() {
	setCmd.Flags().StringVar(&secretValue, "value", "", "secret value (avoids interactive prompt; visible in process list); --value \"\" stores an empty value")
	setCmd.Flags().StringVar(&secretValueFile, "value-file", "", "read secret value from file (or - for stdin); trims one trailing newline unless --raw")
	setCmd.Flags().BoolVar(&setRaw, "raw", false, "with --value-file, store the file's bytes verbatim (no trailing-newline trim)")
	setCmd.Flags().BoolVarP(&setMultiline, "multiline", "m", false, "type or paste a multiline value inline (masked; ctrl+r reveals, ctrl+s/ctrl+d saves)")
	setCmd.Flags().BoolVarP(&setEditor, "editor", "e", false, "compose the value in $VISUAL/$EDITOR (prefilled with the current value if KEY exists)")
	setCmd.Flags().BoolVarP(&setForce, "force", "f", false, "overwrite an existing KEY without asking")
	setCmd.Flags().BoolVar(&setNoOverwrite, "no-overwrite", false, "fail if KEY already exists")
	setCmd.Flags().BoolVar(&setGenerate, "generate", false, "generate a cryptographically random secret value in-process without printing it")
	setCmd.Flags().IntVar(&setBytes, "bytes", defaultGenerateBytes, "number of random bytes of entropy for --generate (1..4096)")
	setCmd.Flags().StringVar(&setFormat, "format", defaultGenerateFormat, "output encoding for --generate: base64url, base64, hex, alphanumeric")
	rootCmd.AddCommand(setCmd)
}
