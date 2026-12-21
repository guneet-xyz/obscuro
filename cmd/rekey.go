package cmd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/keychain"
	"github.com/guneet-xyz/obscuro/internal/pwfile"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
	keyring "github.com/zalando/go-keyring"
)

var (
	rekeyNewPassword     string
	rekeyNewPasswordFile string
)

type stagedRekeyNamespace struct {
	name     string
	secrets  map[string]string
	count    int
	modified bool
}

var rekeyCmd = &cobra.Command{
	Use:   "rekey",
	Short: "Rotate the vault's master password and Argon2id salt",
	Long: `Rotates the vault's master password and generates a fresh random Argon2id salt,
re-encrypting config.json's verification token and every secret across all
namespaces into the authenticated v2 AAD ciphertext format.

Rekey always operates vault-wide because all namespaces share one master
password and salt. Passing --namespace/-n is rejected.

The current master password is authenticated using Obscuro's standard resolution
order (--password, --password-file, configured backend, OBSCURO_PASSWORD, or
interactive prompt).

The new master password is resolved in the following precedence order:
  1. --new-password flag
  2. --new-password-file flag (file path, or - for stdin)
  3. OBSCURO_NEW_PASSWORD environment variable
  4. Interactive /dev/tty prompt with confirmation

All secrets across all namespaces are decrypted and re-encrypted in memory
before any file is written on disk. If any entry fails decryption or validation,
rekey aborts leaving all vault files untouched.

When a stored password backend (keychain or managed file) is configured, rekey
stores the new master password under the rotated salt and removes the old
salt's stored credential after config.json is saved.`,
	Example: `  obscuro rekey
  obscuro rekey --password oldpass --new-password newpass
  obscuro rekey --password-file old.pw --new-password-file new.pw
  printf 'newpass\n' | obscuro rekey --password oldpass --new-password-file -
  OBSCURO_PASSWORD=oldpass OBSCURO_NEW_PASSWORD=newpass obscuro rekey`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         rekeyRunE,
}

func rekeyRunE(cmd *cobra.Command, args []string) error {
	if cmd.Flags().Changed("namespace") {
		return fmt.Errorf("rekey always operates vault-wide and cannot be scoped with --namespace")
	}

	if passwordFile == "-" && rekeyNewPasswordFile == "-" {
		return fmt.Errorf("cannot read both --password-file and --new-password-file from stdin (-)")
	}

	if !store.IsInitialized() {
		return fmt.Errorf("not initialized — run 'obscuro init' first")
	}

	preCfg, err := store.LoadConfig()
	if err != nil {
		return err
	}

	tokenFormat, err := crypto.ClassifyCiphertext(preCfg.VerificationToken)
	if err != nil {
		return fmt.Errorf("verification token in config.json: %w", err)
	}
	if effectiveMinCiphertextVersion(preCfg) >= minCiphertextVerV2 && tokenFormat == crypto.FormatLegacyV1 {
		return fmt.Errorf("verification token in config.json: %w", crypto.ErrLegacyCiphertextRejected)
	}

	oldKey, cfg, err := authenticateWithConfig()
	if err != nil {
		return err
	}
	defer clear(oldKey)

	oldSalt := cfg.Salt
	oldBackend := cfg.PasswordBackend

	newPassword, err := resolveRekeyNewPassword(cmd)
	if err != nil {
		return err
	}

	newSalt, err := crypto.GenerateSalt()
	if err != nil {
		return err
	}
	newSaltB64 := base64.StdEncoding.EncodeToString(newSalt)

	newKey := crypto.DeriveKey(newPassword, newSalt)
	defer clear(newKey)

	newToken, err := crypto.CreateVerificationToken(newKey)
	if err != nil {
		return fmt.Errorf("creating verification token: %w", err)
	}

	namespaces, err := store.ListNamespaces()
	if err != nil {
		return err
	}
	sort.Strings(namespaces)

	// All-or-nothing in-memory staging: decrypt and re-encrypt every secret
	// across all namespaces before mutating anything on disk.
	staged := make([]stagedRekeyNamespace, 0, len(namespaces))
	totalSecrets := 0

	for _, ns := range namespaces {
		secrets, err := store.LoadNamespaceSecrets(ns)
		if err != nil {
			return err
		}

		keys := store.ListKeys(secrets)
		if len(keys) == 0 {
			staged = append(staged, stagedRekeyNamespace{
				name:     ns,
				count:    0,
				modified: false,
			})
			continue
		}

		updated := make(map[string]string, len(secrets))
		for _, name := range keys {
			enc := secrets[name]
			if _, err := crypto.ClassifyCiphertext(enc); err != nil {
				return fmt.Errorf("namespace %q secret %q: %w", ns, name, err)
			}
			plaintext, err := decryptSecretForVault(cfg, oldKey, enc, ns, name)
			if err != nil {
				return fmt.Errorf("decrypting secret %q in namespace %q: %w", name, ns, err)
			}
			reencrypted, err := crypto.EncryptSecret(newKey, plaintext, ns, name)
			clear(plaintext)
			if err != nil {
				return fmt.Errorf("encrypting secret %q in namespace %q: %w", name, ns, err)
			}
			updated[name] = reencrypted
		}

		totalSecrets += len(keys)
		staged = append(staged, stagedRekeyNamespace{
			name:     ns,
			secrets:  updated,
			count:    len(keys),
			modified: true,
		})
	}

	// Mutate a copy of the loaded Config struct so all existing fields
	// (PasswordBackend, SchemaVersion, and any future fields) are preserved.
	updatedCfg := *cfg
	updatedCfg.Salt = newSaltB64
	updatedCfg.VerificationToken = newToken

	// Write phase: persist modified namespace files atomically, then config.json.
	for _, s := range staged {
		if !s.modified {
			continue
		}
		if err := store.SaveNamespaceSecrets(s.name, s.secrets); err != nil {
			return fmt.Errorf("saving namespace %q: %w", s.name, err)
		}
	}
	if err := store.SaveConfig(&updatedCfg); err != nil {
		return fmt.Errorf("saving config: %w", err)
	}

	errOut := cmd.ErrOrStderr()
	for _, s := range staged {
		if s.count > 0 {
			fmt.Fprintf(errOut, "Namespace %q: rekeyed %s\n", s.name, rekeyPlural(s.count, "secret", "secrets"))
		} else {
			fmt.Fprintf(errOut, "Namespace %q: 0 secrets\n", s.name)
		}
	}
	fmt.Fprintf(errOut, "Vault rekeyed: rotated master password and Argon2id salt (%s across %s).\n",
		rekeyPlural(totalSecrets, "secret", "secrets"),
		rekeyPlural(len(staged), "namespace", "namespaces"))

	syncRekeyBackends(errOut, oldBackend, oldSalt, newSaltB64, newPassword)
	return nil
}

// resolveRekeyNewPassword resolves and validates the new master password using:
//  1. --new-password flag
//  2. --new-password-file flag (file path, or "-" for stdin)
//  3. OBSCURO_NEW_PASSWORD environment variable
//  4. Interactive /dev/tty double-confirmation prompt
func resolveRekeyNewPassword(cmd *cobra.Command) (string, error) {
	if cmd.Flags().Changed("new-password") || rekeyNewPassword != "" {
		if strings.TrimSpace(rekeyNewPassword) == "" {
			return "", fmt.Errorf("new password cannot be empty")
		}
		return rekeyNewPassword, nil
	}

	if cmd.Flags().Changed("new-password-file") || rekeyNewPasswordFile != "" {
		if rekeyNewPasswordFile == "" {
			return "", fmt.Errorf("new password file path cannot be empty")
		}
		pw, err := readSecretFile(rekeyNewPasswordFile)
		if err != nil {
			return "", fmt.Errorf("reading new password file: %w", err)
		}
		if strings.TrimSpace(pw) == "" {
			return "", fmt.Errorf("new password cannot be empty")
		}
		return pw, nil
	}

	if envPw := os.Getenv("OBSCURO_NEW_PASSWORD"); envPw != "" {
		if strings.TrimSpace(envPw) == "" {
			return "", fmt.Errorf("new password cannot be empty")
		}
		return envPw, nil
	}

	pw, err := promptPasswordConfirmedTo(cmd.ErrOrStderr(), "Enter new master password: ", "Confirm new master password: ")
	if err != nil {
		if errors.Is(err, errPasswordEmpty) {
			return "", fmt.Errorf("new password cannot be empty")
		}
		if errors.Is(err, errPasswordMismatch) {
			return "", fmt.Errorf("new passwords do not match")
		}
		return "", err
	}
	return pw, nil
}

// syncRekeyBackends updates any configured or present stored password backends
// after config.json has been saved with the new salt. Failures are reported as
// clear warnings without leaking passwords or salts, since the vault on disk is
// already rotated.
func syncRekeyBackends(errOut io.Writer, oldBackend, oldSalt, newSaltB64, newPassword string) {
	needFile := oldBackend == string(BackendFile) || pwfile.Exists(oldSalt)
	needKeychain := oldBackend == string(BackendKeychain)

	if needFile {
		if err := pwfile.Write(newSaltB64, newPassword); err != nil {
			fmt.Fprintf(errOut, "warning: vault was rekeyed, but updating managed password file failed: %v (run 'obscuro auth store --backend=file' to update stored credentials)\n", err)
		} else {
			if oldSalt != newSaltB64 {
				if err := pwfile.Delete(oldSalt); err != nil {
					fmt.Fprintf(errOut, "warning: vault was rekeyed and new managed password file was written, but removing old password file failed: %v\n", err)
				}
			}
			fmt.Fprintln(errOut, "Stored credentials: updated managed password file.")
		}
	}

	if needKeychain {
		if err := keychain.Store(newSaltB64, newPassword); err != nil {
			fmt.Fprintf(errOut, "warning: vault was rekeyed, but updating OS keychain failed: %v (run 'obscuro auth store --backend=keychain' to update stored credentials)\n", err)
		} else {
			if oldSalt != newSaltB64 {
				if err := keychain.Delete(oldSalt); err != nil && !errors.Is(err, keyring.ErrNotFound) {
					fmt.Fprintf(errOut, "warning: vault was rekeyed and new OS keychain entry was stored, but removing old keychain entry failed: %v\n", err)
				}
			}
			fmt.Fprintln(errOut, "Stored credentials: updated OS keychain.")
		}
	}
}

func rekeyPlural(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func init() {
	rekeyCmd.Flags().StringVar(&rekeyNewPassword, "new-password", "", "new master password (avoids interactive prompt; visible in process list)")
	rekeyCmd.Flags().StringVar(&rekeyNewPasswordFile, "new-password-file", "", "read new master password from file (or - for stdin)")
	rootCmd.AddCommand(rekeyCmd)
}
