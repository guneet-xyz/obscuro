package cmd

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/keychain"
	"github.com/guneet-xyz/obscuro/internal/pwfile"
	"github.com/guneet-xyz/obscuro/internal/store"
	keyring "github.com/zalando/go-keyring"
)

const testNewPassword = "rotated-master-pw-2026!"

// resetRekeyFlags clears rekey-specific and persistent global flags (including
// pflag Changed bits) so tests never leak state across execCmd invocations.
func resetRekeyFlags() {
	rekeyNewPassword = ""
	rekeyNewPasswordFile = ""
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	secretValue = ""
	secretValueFile = ""

	for _, name := range []string{"new-password", "new-password-file", "namespace", "password", "password-file"} {
		if f := rekeyCmd.Flags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
	for _, name := range []string{"namespace", "password", "password-file"} {
		if f := rootCmd.PersistentFlags().Lookup(name); f != nil {
			f.Changed = false
		}
	}
}

func setupRekeyTest(t *testing.T) {
	t.Helper()
	setup(t)
	setIsolatedXDG(t)
	t.Setenv("OBSCURO_PASSWORD", "")
	t.Setenv("OBSCURO_NEW_PASSWORD", "")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "1")
	resetRekeyFlags()
	t.Cleanup(func() {
		resetRekeyFlags()
		store.ResetRoot()
	})
}

func execRekey(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	resetRekeyFlags()
	return execCmd(t, args...)
}

func assertMode0600(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s mode = %04o, want 0600", path, perm)
	}
}

func TestRekeyVaultWideMixedNamespaces(t *testing.T) {
	setupRekeyTest(t)

	// Start with a legacy v1 verification token and "none" backend to verify
	// v1 -> v2 upgrade and PasswordBackend preservation.
	oldKey, oldCfg := seedLegacyVault(t, "none")

	defaultPlain := map[string][]byte{
		"PLAIN_V1":         []byte("alpha-secret-value"),
		"PLAIN_V2":         []byte("beta-v2-secret-value"),
		"TRAILING_NEWLINE": []byte("line-with-newline\n"),
		"MULTILINE":        []byte("line1\nline2\r\n"),
		"WHITESPACE":       []byte("  padded secret \t "),
		"EMPTY":            []byte(""),
		"UTF8":             []byte("héllo 世界 🔐"),
		"BINARY":           {0x00, 0x01, 0x02, 0xff, 0xfe, 0x00},
	}
	prodPlain := map[string][]byte{
		"DB_PASS_V1": []byte("prod-db-s3cr3t!"),
		"API_KEY_V2": []byte("prod-api-key-999"),
	}
	stagingPlain := map[string][]byte{
		"STAGING_TOKEN": []byte("staging-token-xyz"),
	}

	mustV2 := func(ns, name string, plain []byte) string {
		enc, err := crypto.EncryptSecret(oldKey, plain, ns, name)
		if err != nil {
			t.Fatalf("EncryptSecret(%s, %s): %v", ns, name, err)
		}
		return enc
	}

	oldDefaultMap := map[string]string{
		"PLAIN_V1":         encryptLegacyV1ForTest(t, oldKey, defaultPlain["PLAIN_V1"]),
		"PLAIN_V2":         mustV2(store.DefaultNamespace, "PLAIN_V2", defaultPlain["PLAIN_V2"]),
		"TRAILING_NEWLINE": encryptLegacyV1ForTest(t, oldKey, defaultPlain["TRAILING_NEWLINE"]),
		"MULTILINE":        mustV2(store.DefaultNamespace, "MULTILINE", defaultPlain["MULTILINE"]),
		"WHITESPACE":       encryptLegacyV1ForTest(t, oldKey, defaultPlain["WHITESPACE"]),
		"EMPTY":            mustV2(store.DefaultNamespace, "EMPTY", defaultPlain["EMPTY"]),
		"UTF8":             encryptLegacyV1ForTest(t, oldKey, defaultPlain["UTF8"]),
		"BINARY":           mustV2(store.DefaultNamespace, "BINARY", defaultPlain["BINARY"]),
	}
	oldProdMap := map[string]string{
		"DB_PASS_V1": encryptLegacyV1ForTest(t, oldKey, prodPlain["DB_PASS_V1"]),
		"API_KEY_V2": mustV2("production", "API_KEY_V2", prodPlain["API_KEY_V2"]),
	}
	oldStagingMap := map[string]string{
		"STAGING_TOKEN": mustV2("staging", "STAGING_TOKEN", stagingPlain["STAGING_TOKEN"]),
	}

	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, oldDefaultMap); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("production", oldProdMap); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveNamespaceSecrets("staging", oldStagingMap); err != nil {
		t.Fatal(err)
	}
	// Empty named namespace file (hermes.json) should remain untouched.
	if err := store.SaveNamespaceSecrets("hermes", map[string]string{}); err != nil {
		t.Fatal(err)
	}
	hermesPath := filepath.Join(".obscuro", "namespaces", "hermes.json")
	origHermes := readFileBytes(t, hermesPath)

	stdout, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
	if err != nil {
		t.Fatalf("rekey failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout, got %q", stdout)
	}

	// Verify clear summary in stderr.
	for _, want := range []string{
		`Namespace "default": rekeyed 8 secrets`,
		`Namespace "hermes": 0 secrets`,
		`Namespace "production": rekeyed 2 secrets`,
		`Namespace "staging": rekeyed 1 secret`,
		"Vault rekeyed: rotated master password and Argon2id salt (11 secrets across 4 namespaces).",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr missing %q\ngot:\n%s", want, stderr)
		}
	}

	// Verify config.json rotated salt and verification_token while preserving PasswordBackend.
	newCfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if newCfg.Salt == oldCfg.Salt {
		t.Fatalf("expected salt to change, still %q", newCfg.Salt)
	}
	newSalt, err := newCfg.DecodeSalt()
	if err != nil {
		t.Fatalf("DecodeSalt: %v", err)
	}
	if len(newSalt) != crypto.SaltSize {
		t.Fatalf("new salt len = %d, want %d", len(newSalt), crypto.SaltSize)
	}
	if !strings.HasPrefix(newCfg.VerificationToken, crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2 verification_token, got %q", newCfg.VerificationToken)
	}
	if newCfg.PasswordBackend != "none" {
		t.Fatalf("PasswordBackend = %q, want %q", newCfg.PasswordBackend, "none")
	}
	if newCfg.SchemaVersion != 2 {
		t.Fatalf("SchemaVersion = %d, want 2", newCfg.SchemaVersion)
	}

	// Old password must be rejected under both old and new salt.
	newKey := crypto.DeriveKey(testNewPassword, newSalt)
	oldPasswordNewSaltKey := crypto.DeriveKey(testPassword, newSalt)
	if !crypto.VerifyKey(newKey, newCfg.VerificationToken) {
		t.Fatal("VerifyKey failed with new key")
	}
	if crypto.VerifyKey(oldKey, newCfg.VerificationToken) {
		t.Fatal("VerifyKey unexpectedly accepted old key")
	}
	if crypto.VerifyKey(oldPasswordNewSaltKey, newCfg.VerificationToken) {
		t.Fatal("VerifyKey unexpectedly accepted old password with new salt")
	}

	// Empty namespace file must not have been rewritten.
	if !bytes.Equal(readFileBytes(t, hermesPath), origHermes) {
		t.Fatal("empty namespace hermes.json was unnecessarily rewritten")
	}

	// Verify 0600 permissions on config and modified namespace files.
	for _, p := range []string{
		filepath.Join(".obscuro", "config.json"),
		filepath.Join(".obscuro", "secrets.json"),
		filepath.Join(".obscuro", "namespaces", "production.json"),
		filepath.Join(".obscuro", "namespaces", "staging.json"),
	} {
		assertMode0600(t, p)
	}

	// Zero secret leakage across stdout + stderr.
	combined := stdout + "\n" + stderr
	forbidden := []string{
		testPassword,
		testNewPassword,
		oldCfg.Salt,
		newCfg.Salt,
		oldCfg.VerificationToken,
		newCfg.VerificationToken,
		"alpha-secret-value",
		"beta-v2-secret-value",
		"prod-db-s3cr3t!",
		"prod-api-key-999",
		"staging-token-xyz",
		"héllo 世界",
		"padded secret",
	}
	for _, s := range forbidden {
		if strings.Contains(combined, s) {
			t.Fatalf("output leaked sensitive value %q:\n%s", s, combined)
		}
	}

	// Verify every secret across every namespace is v2, decrypts byte-for-byte under
	// newKey, rejects oldKey, and old ciphertexts cannot decrypt under newKey.
	checkNS := func(ns string, want map[string][]byte, oldEnc map[string]string) {
		gotMap, err := store.LoadNamespaceSecrets(ns)
		if err != nil {
			t.Fatalf("LoadNamespaceSecrets(%s): %v", ns, err)
		}
		if len(gotMap) != len(want) {
			t.Fatalf("namespace %s len = %d, want %d", ns, len(gotMap), len(want))
		}
		for k, wantBytes := range want {
			enc, ok := gotMap[k]
			if !ok {
				t.Fatalf("namespace %s missing key %q", ns, k)
			}
			if !strings.HasPrefix(enc, crypto.CiphertextVersionPrefix) {
				t.Fatalf("namespace %s key %q is not v2: %q", ns, k, enc)
			}
			if enc == oldEnc[k] {
				t.Fatalf("namespace %s key %q ciphertext did not rotate", ns, k)
			}
			if strings.Contains(combined, enc) || strings.Contains(combined, oldEnc[k]) {
				t.Fatalf("output leaked ciphertext for %s/%s", ns, k)
			}
			dec, err := crypto.DecryptSecret(newKey, enc, ns, k)
			if err != nil {
				t.Fatalf("DecryptSecret(%s, %s) with new key failed: %v", ns, k, err)
			}
			if !bytes.Equal(dec, wantBytes) {
				t.Fatalf("namespace %s key %q mismatch: got %x, want %x", ns, k, dec, wantBytes)
			}
			// New ciphertext must reject old key.
			if _, err := crypto.DecryptSecret(oldKey, enc, ns, k); err == nil {
				t.Fatalf("new ciphertext for %s/%s unexpectedly decrypted under old key", ns, k)
			}
			// Old v1/v2 ciphertext must NOT decrypt under new key.
			if _, err := crypto.DecryptSecret(newKey, oldEnc[k], ns, k); err == nil {
				t.Fatalf("old ciphertext for %s/%s unexpectedly decrypted under new key", ns, k)
			}
			// Verify AAD binding on rotated secret.
			otherNS := "other"
			if ns == otherNS {
				otherNS = "default"
			}
			if _, err := crypto.DecryptSecret(newKey, enc, otherNS, k); err == nil {
				t.Fatalf("AAD mismatch failed to reject %s/%s under %s", ns, k, otherNS)
			}
		}
	}
	checkNS(store.DefaultNamespace, defaultPlain, oldDefaultMap)
	checkNS("production", prodPlain, oldProdMap)
	checkNS("staging", stagingPlain, oldStagingMap)

	// CLI get must reject old password and succeed with new password across namespaces.
	if _, _, err := execRekey(t, "get", "PLAIN_V1", "--password", testPassword); err == nil || !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected old password to be rejected by get, got: %v", err)
	}
	out, _, err := execRekey(t, "get", "TRAILING_NEWLINE", "--password", testNewPassword)
	if err != nil || out != "line-with-newline\n" {
		t.Fatalf("get TRAILING_NEWLINE with new password: out=%q err=%v", out, err)
	}
	out, _, err = execRekey(t, "get", "-n", "production", "DB_PASS_V1", "--password", testNewPassword)
	if err != nil || out != "prod-db-s3cr3t!" {
		t.Fatalf("get -n production DB_PASS_V1: out=%q err=%v", out, err)
	}
	out, _, err = execRekey(t, "get", "-n", "staging", "STAGING_TOKEN", "--password", testNewPassword)
	if err != nil || out != "staging-token-xyz" {
		t.Fatalf("get -n staging STAGING_TOKEN: out=%q err=%v", out, err)
	}
}

func TestRekeyNewPasswordSourcesAndPrecedence(t *testing.T) {
	t.Run("new_password_file_path", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		if _, _, err := execRekey(t, "set", "K", "--password", testPassword, "--value", "v1"); err != nil {
			t.Fatal(err)
		}

		pwFile := filepath.Join(t.TempDir(), "new.pw")
		if err := os.WriteFile(pwFile, []byte("from-file-pw\r\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		_, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password-file", pwFile)
		if err != nil {
			t.Fatalf("rekey --new-password-file failed: %v", err)
		}
		assertVaultVerified(t, "from-file-pw", testPassword)
		out, _, err := execRekey(t, "get", "K", "--password", "from-file-pw")
		if err != nil || out != "v1" {
			t.Fatalf("get after rekey: out=%q err=%v", out, err)
		}
	})

	t.Run("new_password_file_stdin", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		if _, _, err := execRekey(t, "set", "K", "--password", testPassword, "--value", "v2"); err != nil {
			t.Fatal(err)
		}

		withFakeStdin(t, "from-stdin-pw\n")
		_, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password-file", "-")
		if err != nil {
			t.Fatalf("rekey --new-password-file - failed: %v", err)
		}
		assertVaultVerified(t, "from-stdin-pw", testPassword)
		out, _, err := execRekey(t, "get", "K", "--password", "from-stdin-pw")
		if err != nil || out != "v2" {
			t.Fatalf("get after stdin rekey: out=%q err=%v", out, err)
		}
	})

	t.Run("old_from_stdin_new_from_file", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)

		newFile := filepath.Join(t.TempDir(), "new.pw")
		if err := os.WriteFile(newFile, []byte("new-from-file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		withFakeStdin(t, testPassword+"\n")

		_, _, err := execRekey(t, "rekey", "--password-file", "-", "--new-password-file", newFile)
		if err != nil {
			t.Fatalf("rekey --password-file - --new-password-file <file> failed: %v", err)
		}
		assertVaultVerified(t, "new-from-file", testPassword)
	})

	t.Run("env_var_OBSCURO_NEW_PASSWORD", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		t.Setenv("OBSCURO_PASSWORD", testPassword)
		t.Setenv("OBSCURO_NEW_PASSWORD", "from-env-pw")

		_, _, err := execRekey(t, "rekey")
		if err != nil {
			t.Fatalf("rekey with OBSCURO_NEW_PASSWORD failed: %v", err)
		}
		assertVaultVerified(t, "from-env-pw", testPassword)
	})

	t.Run("interactive_tty_double_confirmation", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)

		var seenPrompts []string
		origPrompt := promptPasswordFn
		responses := []string{testPassword, "interactive-new-pw", "interactive-new-pw"}
		promptPasswordFn = func(prompt string) (string, error) {
			seenPrompts = append(seenPrompts, prompt)
			idx := len(seenPrompts) - 1
			if idx >= len(responses) {
				return "", fmt.Errorf("unexpected extra prompt %q", prompt)
			}
			return responses[idx], nil
		}
		t.Cleanup(func() { promptPasswordFn = origPrompt })

		_, _, err := execRekey(t, "rekey")
		if err != nil {
			t.Fatalf("interactive rekey failed: %v", err)
		}
		wantPrompts := []string{
			"Enter master password: ",
			"Enter new master password: ",
			"Confirm new master password: ",
		}
		if len(seenPrompts) != len(wantPrompts) {
			t.Fatalf("prompts = %v, want %v", seenPrompts, wantPrompts)
		}
		for i, want := range wantPrompts {
			if seenPrompts[i] != want {
				t.Fatalf("prompt[%d] = %q, want %q", i, seenPrompts[i], want)
			}
		}
		assertVaultVerified(t, "interactive-new-pw", testPassword)
	})

	t.Run("precedence_flag_over_file_and_env", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)

		pwFile := filepath.Join(t.TempDir(), "file.pw")
		if err := os.WriteFile(pwFile, []byte("file-pw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OBSCURO_NEW_PASSWORD", "env-pw")

		_, _, err := execRekey(t, "rekey",
			"--password", testPassword,
			"--new-password", "flag-pw",
			"--new-password-file", pwFile,
		)
		if err != nil {
			t.Fatalf("rekey precedence (flag) failed: %v", err)
		}
		assertVaultVerified(t, "flag-pw", "file-pw", "env-pw", testPassword)
	})

	t.Run("precedence_file_over_env", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)

		pwFile := filepath.Join(t.TempDir(), "file.pw")
		if err := os.WriteFile(pwFile, []byte("file-pw\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("OBSCURO_NEW_PASSWORD", "env-pw")

		_, _, err := execRekey(t, "rekey",
			"--password", testPassword,
			"--new-password-file", pwFile,
		)
		if err != nil {
			t.Fatalf("rekey precedence (file) failed: %v", err)
		}
		assertVaultVerified(t, "file-pw", "env-pw", testPassword)
	})
}

func TestRekeyValidationAndErrors(t *testing.T) {
	t.Run("reject_explicit_namespace_flag", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		for _, ns := range []string{"production", "default"} {
			_, _, err := execRekey(t, "rekey", "-n", ns, "--password", testPassword, "--new-password", testNewPassword)
			if err == nil || !strings.Contains(err.Error(), "cannot be scoped with --namespace") {
				t.Fatalf("rekey -n %s: expected namespace rejection error, got: %v", ns, err)
			}
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified despite --namespace rejection")
		}
	})

	t.Run("reject_stdin_conflict", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		withFakeStdin(t, testPassword+"\n")
		_, _, err := execRekey(t, "rekey", "--password-file", "-", "--new-password-file", "-")
		if err == nil || !strings.Contains(err.Error(), "stdin") {
			t.Fatalf("expected stdin conflict error, got: %v", err)
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified despite stdin conflict")
		}
	})

	t.Run("reject_empty_and_whitespace_new_passwords", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		// 1. Explicit empty --new-password "" (must NOT fall through to env).
		t.Setenv("OBSCURO_NEW_PASSWORD", "should-not-be-used")
		_, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", "")
		if err == nil || !strings.Contains(err.Error(), "new password cannot be empty") {
			t.Fatalf("expected empty new password error for --new-password \"\", got: %v", err)
		}

		// 2. Whitespace-only --new-password "   ".
		_, _, err = execRekey(t, "rekey", "--password", testPassword, "--new-password", "   \t ")
		if err == nil || !strings.Contains(err.Error(), "new password cannot be empty") {
			t.Fatalf("expected empty new password error for whitespace flag, got: %v", err)
		}

		// 3. Empty/whitespace --new-password-file.
		emptyFile := filepath.Join(t.TempDir(), "empty.pw")
		if err := os.WriteFile(emptyFile, []byte("  \n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err = execRekey(t, "rekey", "--password", testPassword, "--new-password-file", emptyFile)
		if err == nil || !strings.Contains(err.Error(), "new password cannot be empty") {
			t.Fatalf("expected empty new password error for empty file, got: %v", err)
		}

		// 4. Whitespace-only OBSCURO_NEW_PASSWORD.
		t.Setenv("OBSCURO_NEW_PASSWORD", "   ")
		_, _, err = execRekey(t, "rekey", "--password", testPassword)
		if err == nil || !strings.Contains(err.Error(), "new password cannot be empty") {
			t.Fatalf("expected empty new password error for whitespace env, got: %v", err)
		}

		// 5. Interactive empty new password.
		t.Setenv("OBSCURO_NEW_PASSWORD", "")
		withFakePassword(t, "   ")
		_, _, err = execRekey(t, "rekey", "--password", testPassword)
		if err == nil || !strings.Contains(err.Error(), "new password cannot be empty") {
			t.Fatalf("expected empty new password error for interactive prompt, got: %v", err)
		}

		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified despite empty password rejections")
		}
	})

	t.Run("reject_mismatched_interactive_confirmation", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		withFakePassword(t, "first-new-pw", "different-new-pw")
		_, _, err := execRekey(t, "rekey", "--password", testPassword)
		if err == nil || !strings.Contains(err.Error(), "passwords do not match") {
			t.Fatalf("expected mismatch error, got: %v", err)
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified despite mismatched confirmation")
		}
	})

	t.Run("interactive_confirmation_retries_on_mismatch_and_succeeds", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)

		withFakePassword(t, "typo-new-1", "typo-new-2", "retried-new-pw", "retried-new-pw")
		_, stderr, err := execRekey(t, "rekey", "--password", testPassword)
		if err != nil {
			t.Fatalf("rekey with confirmation retry failed: %v\nstderr: %s", err, stderr)
		}
		if !strings.Contains(stderr, "Passwords do not match — try again.") {
			t.Fatalf("expected retry hint in stderr, got:\n%s", stderr)
		}
		assertVaultVerified(t, "retried-new-pw", testPassword, "typo-new-1")
	})

	t.Run("reject_wrong_current_password", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		// Interactive new-password prompt must NOT be called if auth fails.
		origPrompt := promptPasswordFn
		promptPasswordFn = func(prompt string) (string, error) {
			t.Fatalf("promptPasswordFn must not be called after wrong --password (got %q)", prompt)
			return "", nil
		}
		t.Cleanup(func() { promptPasswordFn = origPrompt })

		_, _, err := execRekey(t, "rekey", "--password", "wrong-current-pw")
		if err == nil || !strings.Contains(err.Error(), "incorrect password") {
			t.Fatalf("expected incorrect password error, got: %v", err)
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified on wrong current password")
		}
	})

	t.Run("uninitialized_repo", func(t *testing.T) {
		setupRekeyTest(t)
		_, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err == nil || !strings.Contains(err.Error(), "not initialized") {
			t.Fatalf("expected not initialized error, got: %v", err)
		}
	})

	t.Run("empty_vault_rotates_salt_without_rewriting_secrets_json", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		oldCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		secretsPath := filepath.Join(".obscuro", "secrets.json")
		origSecrets := readFileBytes(t, secretsPath)

		_, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err != nil {
			t.Fatalf("rekey on empty vault failed: %v\nstderr: %s", err, stderr)
		}
		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if newCfg.Salt == oldCfg.Salt {
			t.Fatal("expected salt to rotate on empty vault")
		}
		if !bytes.Equal(readFileBytes(t, secretsPath), origSecrets) {
			t.Fatal("empty secrets.json was unnecessarily rewritten")
		}
		assertVaultVerified(t, testNewPassword, testPassword)
	})

	t.Run("same_password_salt_rotation_succeeds", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		if _, _, err := execRekey(t, "set", "TOKEN", "--password", testPassword, "--value", "same-pw-secret"); err != nil {
			t.Fatal(err)
		}
		oldCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		oldSecrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
		if err != nil {
			t.Fatal(err)
		}

		_, _, err = execRekey(t, "rekey", "--password", testPassword, "--new-password", testPassword)
		if err != nil {
			t.Fatalf("same-password rekey failed: %v", err)
		}
		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if newCfg.Salt == oldCfg.Salt {
			t.Fatal("expected fresh salt on same-password rekey")
		}
		newSecrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
		if err != nil {
			t.Fatal(err)
		}
		if newSecrets["TOKEN"] == oldSecrets["TOKEN"] {
			t.Fatal("expected rotated ciphertext on same-password rekey")
		}
		out, _, err := execRekey(t, "get", "TOKEN", "--password", testPassword)
		if err != nil || out != "same-pw-secret" {
			t.Fatalf("get after same-password rekey: out=%q err=%v", out, err)
		}
	})
}

func TestRekeyFileBackendAutoUpdate(t *testing.T) {
	t.Run("configured_file_backend_rotates_and_auto_unlocks", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)

		if _, _, err := execRekey(t, "set", "API_KEY", "--password", testPassword, "--value", "file-backend-secret"); err != nil {
			t.Fatal(err)
		}

		oldCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		oldSalt := oldCfg.Salt
		oldCfg.PasswordBackend = string(BackendFile)
		if err := store.SaveConfig(oldCfg); err != nil {
			t.Fatal(err)
		}
		if err := pwfile.Write(oldSalt, testPassword); err != nil {
			t.Fatalf("pwfile.Write: %v", err)
		}
		oldPwPath, err := pwfile.Path(oldSalt)
		if err != nil {
			t.Fatal(err)
		}

		// Forbid interactive prompts: current password must resolve via existing .pw file!
		origPrompt := promptPasswordFn
		promptPasswordFn = func(prompt string) (string, error) {
			return "", fmt.Errorf("unexpected interactive prompt: %q", prompt)
		}
		t.Cleanup(func() { promptPasswordFn = origPrompt })

		stdout, stderr, err := execRekey(t, "rekey", "--new-password", testNewPassword)
		if err != nil {
			t.Fatalf("rekey with file backend failed: %v\nstderr: %s", err, stderr)
		}
		if stdout != "" {
			t.Fatalf("expected empty stdout, got %q", stdout)
		}
		if !strings.Contains(stderr, "Stored credentials: updated managed password file.") {
			t.Fatalf("expected managed password file update notice in stderr, got:\n%s", stderr)
		}

		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if newCfg.PasswordBackend != string(BackendFile) {
			t.Fatalf("PasswordBackend = %q, want %q", newCfg.PasswordBackend, BackendFile)
		}
		if newCfg.Salt == oldSalt {
			t.Fatal("expected salt to change")
		}

		// Old .pw file must be deleted; new .pw file must exist with 0600 perms.
		if pwfile.Exists(oldSalt) {
			t.Fatalf("old password file %s was not deleted", oldPwPath)
		}
		if !pwfile.Exists(newCfg.Salt) {
			t.Fatal("new managed password file was not created")
		}
		newPwPath, err := pwfile.Path(newCfg.Salt)
		if err != nil {
			t.Fatal(err)
		}
		assertMode0600(t, newPwPath)
		storedPw, err := pwfile.Read(newCfg.Salt)
		if err != nil {
			t.Fatalf("pwfile.Read(newSalt): %v", err)
		}
		if storedPw != testNewPassword {
			t.Fatalf("stored password mismatch")
		}

		// Zero leakage check.
		for _, secret := range []string{testPassword, testNewPassword, oldSalt, newCfg.Salt, "file-backend-secret"} {
			if strings.Contains(stderr, secret) {
				t.Fatalf("stderr leaked %q:\n%s", secret, stderr)
			}
		}

		// Subsequent passwordless `obscuro get` must auto-unlock with the new password!
		out, _, err := execRekey(t, "get", "API_KEY")
		if err != nil {
			t.Fatalf("passwordless get after rekey failed: %v", err)
		}
		if out != "file-backend-secret" {
			t.Fatalf("passwordless get = %q, want %q", out, "file-backend-secret")
		}
	})

	t.Run("existing_pwfile_rotated_even_when_backend_unset", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		oldCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		oldSalt := oldCfg.Salt
		if err := pwfile.Write(oldSalt, testPassword); err != nil {
			t.Fatal(err)
		}

		_, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err != nil {
			t.Fatalf("rekey failed: %v\nstderr: %s", err, stderr)
		}
		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if pwfile.Exists(oldSalt) {
			t.Fatal("stale old .pw file was not deleted")
		}
		if !pwfile.Exists(newCfg.Salt) {
			t.Fatal("expected new .pw file to be written when old .pw file existed")
		}
		gotPw, err := pwfile.Read(newCfg.Salt)
		if err != nil || gotPw != testNewPassword {
			t.Fatalf("pwfile.Read(newSalt): err=%v match=%v", err, gotPw == testNewPassword)
		}
	})
}

func TestRekeyKeychainBackendAutoUpdate(t *testing.T) {
	t.Run("keychain_rotates_and_auto_unlocks", func(t *testing.T) {
		setupRekeyTest(t)
		useMockKeyring(t)
		initVault(t)

		if _, _, err := execRekey(t, "set", "KC_SECRET", "--password", testPassword, "--value", "kc-val"); err != nil {
			t.Fatal(err)
		}
		oldCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		oldSalt := oldCfg.Salt
		oldCfg.PasswordBackend = string(BackendKeychain)
		if err := store.SaveConfig(oldCfg); err != nil {
			t.Fatal(err)
		}
		if err := keychain.Store(oldSalt, testPassword); err != nil {
			t.Fatalf("keychain.Store: %v", err)
		}

		// Forbid interactive prompts: must auto-unlock from keychain before AND after rekey.
		origPrompt := promptPasswordFn
		promptPasswordFn = func(prompt string) (string, error) {
			return "", fmt.Errorf("unexpected interactive prompt: %q", prompt)
		}
		t.Cleanup(func() { promptPasswordFn = origPrompt })

		_, stderr, err := execRekey(t, "rekey", "--new-password", testNewPassword)
		if err != nil {
			t.Fatalf("rekey with keychain backend failed: %v\nstderr: %s", err, stderr)
		}
		if !strings.Contains(stderr, "Stored credentials: updated OS keychain.") {
			t.Fatalf("expected keychain update notice in stderr, got:\n%s", stderr)
		}

		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := keychain.Get(oldSalt); !errors.Is(err, keyring.ErrNotFound) {
			t.Fatalf("expected old keychain entry to be deleted, got err=%v", err)
		}
		gotPw, err := keychain.Get(newCfg.Salt)
		if err != nil || gotPw != testNewPassword {
			t.Fatalf("expected new keychain entry, err=%v match=%v", err, gotPw == testNewPassword)
		}

		out, _, err := execRekey(t, "get", "KC_SECRET")
		if err != nil || out != "kc-val" {
			t.Fatalf("passwordless get after keychain rekey: out=%q err=%v", out, err)
		}
	})

	t.Run("keychain_missing_old_entry_handled_gracefully", func(t *testing.T) {
		setupRekeyTest(t)
		useMockKeyring(t)
		initVault(t)

		cfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		cfg.PasswordBackend = string(BackendKeychain)
		if err := store.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		// Intentionally do NOT store oldSalt in keychain.
		_, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err != nil {
			t.Fatalf("rekey failed: %v\nstderr: %s", err, stderr)
		}
		if strings.Contains(stderr, "warning:") {
			t.Fatalf("unexpected warning when old keychain entry was absent:\n%s", stderr)
		}
		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		gotPw, err := keychain.Get(newCfg.Salt)
		if err != nil || gotPw != testNewPassword {
			t.Fatalf("expected new keychain entry stored, err=%v", err)
		}
	})

	t.Run("keychain_store_or_delete_error_warns_without_leaking", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			setErr    error
			deleteErr error
			wantWarn  string
		}{
			{
				name:     "store_error",
				setErr:   errors.New("dbus unavailable"),
				wantWarn: "warning: vault was rekeyed, but updating OS keychain failed",
			},
			{
				name:      "delete_error",
				deleteErr: errors.New("delete failed"),
				wantWarn:  "removing old keychain entry failed",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				setupRekeyTest(t)
				initVault(t)
				cfg, err := store.LoadConfig()
				if err != nil {
					t.Fatal(err)
				}
				oldSalt := cfg.Salt
				cfg.PasswordBackend = string(BackendKeychain)
				if err := store.SaveConfig(cfg); err != nil {
					t.Fatal(err)
				}
				withFakeKeychainBackend(t, tc.setErr, tc.deleteErr)

				_, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
				if err != nil {
					t.Fatalf("expected rekey to succeed with warning after vault rotated, got err=%v", err)
				}
				if !strings.Contains(stderr, tc.wantWarn) {
					t.Fatalf("stderr missing %q\ngot:\n%s", tc.wantWarn, stderr)
				}
				for _, secret := range []string{testPassword, testNewPassword, oldSalt} {
					if strings.Contains(stderr, secret) {
						t.Fatalf("stderr leaked %q:\n%s", secret, stderr)
					}
				}
				assertVaultVerified(t, testNewPassword, testPassword)
			})
		}
	})
}

func TestRekeyAllOrNothingAbort(t *testing.T) {
	t.Run("corrupt_secret_leaves_vault_and_pwfile_untouched", func(t *testing.T) {
		setupRekeyTest(t)
		xdgDir := setIsolatedXDG(t)
		initVault(t)

		if _, _, err := execRekey(t, "set", "GOOD_DEFAULT", "--password", testPassword, "--value", "keep-me"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := execRekey(t, "set", "-n", "staging", "GOOD_STAGING", "--password", testPassword, "--value", "keep-staging"); err != nil {
			t.Fatal(err)
		}

		// Corrupt one entry in staging.
		stagingMap, err := store.LoadNamespaceSecrets("staging")
		if err != nil {
			t.Fatal(err)
		}
		stagingMap["CORRUPT"] = "v2:" + base64.StdEncoding.EncodeToString([]byte("too-short-or-tampered-ciphertext-bytes"))
		if err := store.SaveNamespaceSecrets("staging", stagingMap); err != nil {
			t.Fatal(err)
		}

		cfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		cfg.PasswordBackend = string(BackendFile)
		if err := store.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		if err := pwfile.Write(cfg.Salt, testPassword); err != nil {
			t.Fatal(err)
		}
		oldPwPath, err := pwfile.Path(cfg.Salt)
		if err != nil {
			t.Fatal(err)
		}

		files := []string{
			filepath.Join(".obscuro", "config.json"),
			filepath.Join(".obscuro", "secrets.json"),
			filepath.Join(".obscuro", "namespaces", "staging.json"),
			oldPwPath,
		}
		snapshots := make(map[string][]byte, len(files))
		for _, f := range files {
			snapshots[f] = readFileBytes(t, f)
		}

		stdout, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err == nil {
			t.Fatal("expected error on corrupt secret, got nil")
		}
		if stdout != "" {
			t.Fatalf("expected empty stdout on failure, got %q", stdout)
		}

		// Every vault file and the managed .pw file must be byte-for-byte unchanged.
		for _, f := range files {
			if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
				t.Fatalf("all-or-nothing violated: %s was modified despite error", f)
			}
		}
		// No extra .pw file created in XDG vaults dir.
		entries, err := os.ReadDir(filepath.Join(xdgDir, "obscuro", "vaults"))
		if err != nil {
			t.Fatalf("ReadDir vaults: %v", err)
		}
		if len(entries) != 1 {
			t.Fatalf("expected exactly 1 .pw file after abort, found %d", len(entries))
		}
	})

	t.Run("unsupported_v3_secret_prefix_aborts_cleanly", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		if _, _, err := execRekey(t, "set", "GOOD", "--password", testPassword, "--value", "ok"); err != nil {
			t.Fatal(err)
		}
		if err := store.SaveNamespaceSecrets("staging", map[string]string{
			"FUTURE": "v3:YWJjZGVm",
		}); err != nil {
			t.Fatal(err)
		}

		files := []string{
			filepath.Join(".obscuro", "config.json"),
			filepath.Join(".obscuro", "secrets.json"),
			filepath.Join(".obscuro", "namespaces", "staging.json"),
		}
		snapshots := make(map[string][]byte, len(files))
		for _, f := range files {
			snapshots[f] = readFileBytes(t, f)
		}

		_, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err == nil || !strings.Contains(err.Error(), `unsupported ciphertext format version "v3"`) {
			t.Fatalf("expected unsupported v3 error, got: %v", err)
		}
		for _, f := range files {
			if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
				t.Fatalf("all-or-nothing violated: %s was modified despite v3 error", f)
			}
		}
	})

	t.Run("unsupported_v3_verification_token_aborts_cleanly", func(t *testing.T) {
		setupRekeyTest(t)
		initVault(t)
		cfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		cfg.VerificationToken = "v3:YWJjZGVm"
		if err := store.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}

		configPath := filepath.Join(".obscuro", "config.json")
		origConfig := readFileBytes(t, configPath)

		_, _, err = execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err == nil || !strings.Contains(err.Error(), `unsupported ciphertext format version "v3"`) {
			t.Fatalf("expected unsupported v3 error on verification_token, got: %v", err)
		}
		if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
			t.Fatal("config.json modified despite v3 verification_token error")
		}
	})
}

func TestRekeyStrictV2Policy(t *testing.T) {
	t.Run("rejects_legacy_v1_secret_leaves_vault_and_pwfile_untouched", func(t *testing.T) {
		for _, trigger := range strictV2Triggers() {
			t.Run(trigger.name, func(t *testing.T) {
				setupRekeyTest(t)
				xdgDir := setIsolatedXDG(t)
				initVault(t)

				if _, _, err := execRekey(t, "set", "GOOD_DEFAULT", "--password", testPassword, "--value", "keep-default"); err != nil {
					t.Fatal(err)
				}
				if _, _, err := execRekey(t, "set", "-n", "staging", "GOOD_STAGING", "--password", testPassword, "--value", "keep-staging"); err != nil {
					t.Fatal(err)
				}

				cfg, err := store.LoadConfig()
				if err != nil {
					t.Fatal(err)
				}
				salt, err := cfg.DecodeSalt()
				if err != nil {
					t.Fatal(err)
				}
				oldKey := crypto.DeriveKey(testPassword, salt)

				// Inject a legacy v1 secret into staging while verification_token remains v2.
				stagingMap, err := store.LoadNamespaceSecrets("staging")
				if err != nil {
					t.Fatal(err)
				}
				stagingMap["LEGACY_V1"] = encryptLegacyV1ForTest(t, oldKey, []byte("replayed-v1-secret"))
				if err := store.SaveNamespaceSecrets("staging", stagingMap); err != nil {
					t.Fatal(err)
				}

				cfg.PasswordBackend = string(BackendFile)
				if err := store.SaveConfig(cfg); err != nil {
					t.Fatal(err)
				}
				if err := pwfile.Write(cfg.Salt, testPassword); err != nil {
					t.Fatal(err)
				}
				oldPwPath, err := pwfile.Path(cfg.Salt)
				if err != nil {
					t.Fatal(err)
				}

				trigger.apply(t)

				files := []string{
					filepath.Join(".obscuro", "config.json"),
					filepath.Join(".obscuro", "secrets.json"),
					filepath.Join(".obscuro", "namespaces", "staging.json"),
					oldPwPath,
				}
				snapshots := make(map[string][]byte, len(files))
				for _, f := range files {
					snapshots[f] = readFileBytes(t, f)
				}

				stdout, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
				assertLegacyV1Rejected(t, "rekey with legacy v1 secret in staging", err)
				if stdout != "" {
					t.Fatalf("expected empty stdout on strict v2 abort, got %q", stdout)
				}

				for _, f := range files {
					if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
						t.Fatalf("all-or-nothing violated: %s was modified despite strict v2 rejection", f)
					}
				}
				entries, err := os.ReadDir(filepath.Join(xdgDir, "obscuro", "vaults"))
				if err != nil {
					t.Fatalf("ReadDir vaults: %v", err)
				}
				if len(entries) != 1 {
					t.Fatalf("expected exactly 1 .pw file after strict v2 abort, found %d", len(entries))
				}
			})
		}
	})

	t.Run("rejects_legacy_v1_secret_leaves_keychain_untouched", func(t *testing.T) {
		for _, trigger := range strictV2Triggers() {
			t.Run(trigger.name, func(t *testing.T) {
				setupRekeyTest(t)
				useMockKeyring(t)
				initVault(t)

				cfg, err := store.LoadConfig()
				if err != nil {
					t.Fatal(err)
				}
				salt, err := cfg.DecodeSalt()
				if err != nil {
					t.Fatal(err)
				}
				oldKey := crypto.DeriveKey(testPassword, salt)

				if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
					"LEGACY_V1": encryptLegacyV1ForTest(t, oldKey, []byte("legacy-default-secret")),
				}); err != nil {
					t.Fatal(err)
				}

				cfg.PasswordBackend = string(BackendKeychain)
				if err := store.SaveConfig(cfg); err != nil {
					t.Fatal(err)
				}
				if err := keychain.Store(cfg.Salt, testPassword); err != nil {
					t.Fatal(err)
				}

				trigger.apply(t)

				configPath := filepath.Join(".obscuro", "config.json")
				secretsPath := filepath.Join(".obscuro", "secrets.json")
				origConfig := readFileBytes(t, configPath)
				origSecrets := readFileBytes(t, secretsPath)

				_, _, err = execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
				assertLegacyV1Rejected(t, "rekey with legacy v1 secret in default", err)

				if !bytes.Equal(readFileBytes(t, configPath), origConfig) {
					t.Fatal("config.json modified despite strict v2 rejection")
				}
				if !bytes.Equal(readFileBytes(t, secretsPath), origSecrets) {
					t.Fatal("secrets.json modified despite strict v2 rejection")
				}
				gotPw, err := keychain.Get(cfg.Salt)
				if err != nil || gotPw != testPassword {
					t.Fatalf("keychain entry altered after strict v2 abort: err=%v match=%v", err, gotPw == testPassword)
				}
			})
		}
	})

	t.Run("rejects_legacy_v1_verification_token_leaves_vault_and_pwfile_untouched", func(t *testing.T) {
		for _, trigger := range strictV2Triggers() {
			t.Run(trigger.name, func(t *testing.T) {
				setupRekeyTest(t)
				xdgDir := setIsolatedXDG(t)

				oldKey, oldCfg := seedLegacyVault(t, string(BackendFile))
				v2Secret, err := crypto.EncryptSecret(oldKey, []byte("v2-val"), store.DefaultNamespace, "V2_ONLY")
				if err != nil {
					t.Fatal(err)
				}
				if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
					"V2_ONLY": v2Secret,
				}); err != nil {
					t.Fatal(err)
				}
				if err := pwfile.Write(oldCfg.Salt, testPassword); err != nil {
					t.Fatal(err)
				}
				oldPwPath, err := pwfile.Path(oldCfg.Salt)
				if err != nil {
					t.Fatal(err)
				}

				trigger.apply(t)

				files := []string{
					filepath.Join(".obscuro", "config.json"),
					filepath.Join(".obscuro", "secrets.json"),
					oldPwPath,
				}
				snapshots := make(map[string][]byte, len(files))
				for _, f := range files {
					snapshots[f] = readFileBytes(t, f)
				}

				stdout, _, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
				assertLegacyV1Rejected(t, "rekey with legacy v1 verification_token", err)
				if stdout != "" {
					t.Fatalf("expected empty stdout on strict v2 abort, got %q", stdout)
				}

				for _, f := range files {
					if !bytes.Equal(readFileBytes(t, f), snapshots[f]) {
						t.Fatalf("all-or-nothing violated: %s was modified despite legacy verification_token rejection", f)
					}
				}
				entries, err := os.ReadDir(filepath.Join(xdgDir, "obscuro", "vaults"))
				if err != nil {
					t.Fatalf("ReadDir vaults: %v", err)
				}
				if len(entries) != 1 {
					t.Fatalf("expected exactly 1 .pw file after abort, found %d", len(entries))
				}
			})
		}
	})

	t.Run("succeeds_on_all_v2_vault_under_strict_v2_and_preserves_policy", func(t *testing.T) {
		for _, trigger := range strictV2Triggers() {
			t.Run(trigger.name, func(t *testing.T) {
				setupRekeyTest(t)
				initVault(t)

				if _, _, err := execRekey(t, "set", "API_KEY", "--password", testPassword, "--value", "v2-api-secret"); err != nil {
					t.Fatal(err)
				}
				if _, _, err := execRekey(t, "set", "-n", "production", "DB_PASS", "--password", testPassword, "--value", "v2-prod-secret"); err != nil {
					t.Fatal(err)
				}

				trigger.apply(t)

				origCfg, err := store.LoadConfig()
				if err != nil {
					t.Fatal(err)
				}

				stdout, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
				if err != nil {
					t.Fatalf("rekey on all-v2 vault failed under strict v2: %v\nstderr: %s", err, stderr)
				}
				if stdout != "" {
					t.Fatalf("expected empty stdout, got %q", stdout)
				}

				newCfg, err := store.LoadConfig()
				if err != nil {
					t.Fatal(err)
				}
				if newCfg.Salt == origCfg.Salt {
					t.Fatal("expected salt to rotate")
				}
				if newCfg.MinCiphertextVersion != origCfg.MinCiphertextVersion {
					t.Fatalf("MinCiphertextVersion = %d, want %d", newCfg.MinCiphertextVersion, origCfg.MinCiphertextVersion)
				}
				if !strings.HasPrefix(newCfg.VerificationToken, crypto.CiphertextVersionPrefix) {
					t.Fatalf("expected v2 verification_token, got %q", newCfg.VerificationToken)
				}

				out, _, err := execRekey(t, "get", "API_KEY", "--password", testNewPassword)
				if err != nil || out != "v2-api-secret" {
					t.Fatalf("get API_KEY after strict v2 rekey: out=%q err=%v", out, err)
				}
				out, _, err = execRekey(t, "get", "-n", "production", "DB_PASS", "--password", testNewPassword)
				if err != nil || out != "v2-prod-secret" {
					t.Fatalf("get production DB_PASS after strict v2 rekey: out=%q err=%v", out, err)
				}
			})
		}
	})

	t.Run("non_strict_upgrades_legacy_v1_vault_to_v2", func(t *testing.T) {
		setupRekeyTest(t)
		t.Setenv("OBSCURO_STRICT_V2", "0")

		oldKey, _ := seedLegacyVault(t, "none")
		if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
			"LEGACY_DEFAULT": encryptLegacyV1ForTest(t, oldKey, []byte("legacy-default-val")),
		}); err != nil {
			t.Fatal(err)
		}
		if err := store.SaveNamespaceSecrets("production", map[string]string{
			"LEGACY_PROD": encryptLegacyV1ForTest(t, oldKey, []byte("legacy-prod-val")),
		}); err != nil {
			t.Fatal(err)
		}

		_, stderr, err := execRekey(t, "rekey", "--password", testPassword, "--new-password", testNewPassword)
		if err != nil {
			t.Fatalf("non-strict rekey on legacy v1 vault failed: %v\nstderr: %s", err, stderr)
		}

		newCfg, err := store.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(newCfg.VerificationToken, crypto.CiphertextVersionPrefix) {
			t.Fatalf("expected upgraded v2 verification_token, got %q", newCfg.VerificationToken)
		}

		for ns, key := range map[string]string{
			store.DefaultNamespace: "LEGACY_DEFAULT",
			"production":           "LEGACY_PROD",
		} {
			secrets, err := store.LoadNamespaceSecrets(ns)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(secrets[key], crypto.CiphertextVersionPrefix) {
				t.Fatalf("expected %s/%s upgraded to v2, got %q", ns, key, secrets[key])
			}
		}

		out, _, err := execRekey(t, "get", "LEGACY_DEFAULT", "--password", testNewPassword)
		if err != nil || out != "legacy-default-val" {
			t.Fatalf("get LEGACY_DEFAULT: out=%q err=%v", out, err)
		}
		out, _, err = execRekey(t, "get", "-n", "production", "LEGACY_PROD", "--password", testNewPassword)
		if err != nil || out != "legacy-prod-val" {
			t.Fatalf("get production LEGACY_PROD: out=%q err=%v", out, err)
		}
	})
}
