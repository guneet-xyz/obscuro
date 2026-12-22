package cmd

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// encryptLegacyV1ForTest produces a pre-AAD legacy v1 ciphertext:
// unprefixed base64.StdEncoding(nonce || ciphertext || tag) sealed with nil AAD.
func encryptLegacyV1ForTest(t *testing.T, key, plaintext []byte) string {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, crypto.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed)
}

// withFakeEditTTY swaps editOpenTTYFn to return os.DevNull so edit tests run
// deterministically in headless CI environments without /dev/tty.
func withFakeEditTTY(t *testing.T) {
	t.Helper()
	orig := editOpenTTYFn
	editOpenTTYFn = func() (*os.File, error) {
		return os.OpenFile(os.DevNull, os.O_RDWR, 0)
	}
	t.Cleanup(func() { editOpenTTYFn = orig })
}

// writeAADFakeEditor writes a small script that overwrites its target file ($1)
// with newValue and returns its path.
func writeAADFakeEditor(t *testing.T, newValue string) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		p := filepath.Join(dir, "fake-editor.cmd")
		body := "@echo off\r\n<nul set /p=\"" + newValue + "\" > \"%~1\"\r\n"
		if err := os.WriteFile(p, []byte(body), 0o700); err != nil {
			t.Fatalf("writing fake editor: %v", err)
		}
		return p
	}
	p := filepath.Join(dir, "fake-editor.sh")
	body := "#!/bin/sh\nprintf '%s' '" + strings.ReplaceAll(newValue, "'", `'\''`) + "' > \"$1\"\n"
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatalf("writing fake editor: %v", err)
	}
	return p
}

func TestKeySwapWithinNamespaceRejected(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	if _, _, err := execCmd(t, "set", "SECRET_A", "--password", testPassword, "--value", "alpha-secret"); err != nil {
		t.Fatalf("set SECRET_A: %v", err)
	}
	resetSetFlags()
	if _, _, err := execCmd(t, "set", "SECRET_B", "--password", testPassword, "--value", "beta-secret"); err != nil {
		t.Fatalf("set SECRET_B: %v", err)
	}
	resetSetFlags()

	secrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets: %v", err)
	}
	if !strings.HasPrefix(secrets["SECRET_A"], crypto.CiphertextVersionPrefix) || !strings.HasPrefix(secrets["SECRET_B"], crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2: prefix on stored secrets, got %+v", secrets)
	}

	// Swap ciphertexts of SECRET_A and SECRET_B in .obscuro/secrets.json.
	secrets["SECRET_A"], secrets["SECRET_B"] = secrets["SECRET_B"], secrets["SECRET_A"]
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, secrets); err != nil {
		t.Fatalf("SaveNamespaceSecrets: %v", err)
	}

	// get must fail for both keys and never print plaintext.
	for _, keyName := range []string{"SECRET_A", "SECRET_B"} {
		out, _, err := execCmd(t, "get", keyName, "--password", testPassword)
		if err == nil {
			t.Fatalf("expected get %s to fail after ciphertext swap", keyName)
		}
		if out != "" {
			t.Fatalf("expected empty stdout on failed get %s, got %q", keyName, out)
		}
		if strings.Contains(err.Error(), "alpha-secret") || strings.Contains(err.Error(), "beta-secret") {
			t.Fatalf("error leaked plaintext: %v", err)
		}
	}

	// run must fail and must NOT execute the child command.
	marker := filepath.Join(t.TempDir(), "started")
	out, _, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "marker", marker)...)...)
	if err == nil {
		t.Fatal("expected run to fail after ciphertext swap")
	}
	if out != "" {
		t.Fatalf("expected empty stdout on failed run, got %q", out)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("child command executed despite swapped ciphertext: %v", statErr)
	}

	// inject must fail and write nothing to stdout.
	rootCmd.SetIn(strings.NewReader("a=__SECRET_A__\n"))
	out, _, err = execCmd(t, "inject", "--password", testPassword)
	if err == nil {
		t.Fatal("expected inject to fail after ciphertext swap")
	}
	if out != "" {
		t.Fatalf("expected empty stdout on failed inject, got %q", out)
	}

	// edit must fail at decryption before invoking the editor.
	if _, _, err := execCmd(t, "edit", "SECRET_A", "--password", testPassword); err == nil {
		t.Fatal("expected edit to fail after ciphertext swap")
	}
}

func TestCrossNamespaceTransplantRejected(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	const prodValue = "prod-db-super-secret"
	if _, _, err := execCmd(t, "set", "-n", "production", "PROD_DB_PASSWORD", "--password", testPassword, "--value", prodValue); err != nil {
		t.Fatalf("set production secret: %v", err)
	}
	resetSetFlags()

	prodSecrets, err := store.LoadNamespaceSecrets("production")
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets(production): %v", err)
	}
	prodCT := prodSecrets["PROD_DB_PASSWORD"]
	if !strings.HasPrefix(prodCT, crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2: prefix on production ciphertext, got %q", prodCT)
	}

	// Transplant production ciphertext into dev and default under the SAME key name.
	for _, targetNS := range []string{"dev", store.DefaultNamespace} {
		if err := store.SaveNamespaceSecrets(targetNS, map[string]string{
			"PROD_DB_PASSWORD": prodCT,
		}); err != nil {
			t.Fatalf("SaveNamespaceSecrets(%s): %v", targetNS, err)
		}
	}

	for _, targetNS := range []string{"dev", store.DefaultNamespace} {
		t.Run("target_"+targetNS, func(t *testing.T) {
			// get
			out, _, err := execCmd(t, "get", "-n", targetNS, "PROD_DB_PASSWORD", "--password", testPassword)
			if err == nil || out != "" {
				t.Fatalf("get -n %s should fail: out=%q err=%v", targetNS, out, err)
			}
			if strings.Contains(err.Error(), prodValue) {
				t.Fatalf("error leaked production secret: %v", err)
			}

			// run (child must not start)
			marker := filepath.Join(t.TempDir(), "started")
			out, _, err = execCmd(t, append([]string{"run", "-n", targetNS, "--password", testPassword, "--"}, runHelperArgs(t, "marker", marker)...)...)
			if err == nil || out != "" {
				t.Fatalf("run -n %s should fail: out=%q err=%v", targetNS, out, err)
			}
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatalf("run -n %s executed child despite transplanted ciphertext", targetNS)
			}

			// inject
			rootCmd.SetIn(strings.NewReader("db=__PROD_DB_PASSWORD__\n"))
			out, _, err = execCmd(t, "inject", "-n", targetNS, "--password", testPassword)
			if err == nil || out != "" {
				t.Fatalf("inject -n %s should fail: out=%q err=%v", targetNS, out, err)
			}

			// edit
			if _, _, err := execCmd(t, "edit", "-n", targetNS, "PROD_DB_PASSWORD", "--password", testPassword); err == nil {
				t.Fatalf("edit -n %s should fail on transplanted ciphertext", targetNS)
			}
		})
	}

	// Original production namespace secret still decrypts cleanly.
	out, _, err := execCmd(t, "get", "-n", "production", "PROD_DB_PASSWORD", "--password", testPassword)
	if err != nil || out != prodValue {
		t.Fatalf("production get failed: out=%q err=%v", out, err)
	}
}

func TestVerificationTokenSecretTransplantRejected(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	if _, _, err := execCmd(t, "set", "LOOKALIKE", "--password", testPassword, "--value", "obscuro-verify"); err != nil {
		t.Fatalf("set LOOKALIKE: %v", err)
	}
	resetSetFlags()

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !strings.HasPrefix(cfg.VerificationToken, crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected v2: prefix on verification_token, got %q", cfg.VerificationToken)
	}

	origSecrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets: %v", err)
	}
	lookalikeCT := origSecrets["LOOKALIKE"]

	// Direction 1: verification_token transplanted into secrets.json.
	tamperedSecrets := map[string]string{
		"STOLEN_TOKEN": cfg.VerificationToken,
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, tamperedSecrets); err != nil {
		t.Fatalf("SaveNamespaceSecrets: %v", err)
	}

	if out, _, err := execCmd(t, "get", "STOLEN_TOKEN", "--password", testPassword); err == nil || out != "" {
		t.Fatalf("expected get on transplanted verification token to fail: out=%q err=%v", out, err)
	}
	marker := filepath.Join(t.TempDir(), "started")
	if out, _, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "marker", marker)...)...); err == nil || out != "" {
		t.Fatalf("expected run on transplanted verification token to fail: out=%q err=%v", out, err)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatalf("child executed despite transplanted verification token")
	}
	rootCmd.SetIn(strings.NewReader("t=__STOLEN_TOKEN__\n"))
	if out, _, err := execCmd(t, "inject", "--password", testPassword); err == nil || out != "" {
		t.Fatalf("expected inject on transplanted verification token to fail: out=%q err=%v", out, err)
	}
	if _, _, err := execCmd(t, "edit", "STOLEN_TOKEN", "--password", testPassword); err == nil {
		t.Fatal("expected edit on transplanted verification token to fail")
	}

	// Direction 2: secret ciphertext (whose plaintext is "obscuro-verify") transplanted into config.json.
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, origSecrets); err != nil {
		t.Fatalf("restore secrets: %v", err)
	}
	cfg.VerificationToken = lookalikeCT
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	_, _, err = execCmd(t, "get", "LOOKALIKE", "--password", testPassword)
	if err == nil || !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected incorrect password when secret ciphertext is used as verification_token, got: %v", err)
	}
}

func TestLegacyV1VaultBackwardCompatibilityAndUpgradeOnWrite(t *testing.T) {
	setup(t)
	resetSetFlags()
	withFakeEditTTY(t)
	useMockKeyring(t)
	t.Cleanup(func() { rootCmd.SetIn(nil) })

	// Seed a legacy v1 vault directly on disk: nil-AAD verification_token + nil-AAD secrets
	// in both default and production namespaces.
	salt, err := crypto.GenerateSalt()
	if err != nil {
		t.Fatalf("GenerateSalt: %v", err)
	}
	key := crypto.DeriveKey(testPassword, salt)
	v1Token := encryptLegacyV1ForTest(t, key, []byte("obscuro-verify"))

	if err := store.Init(salt, v1Token); err != nil {
		t.Fatalf("store.Init: %v", err)
	}

	v1Default := map[string]string{
		"KEEP_V1":  encryptLegacyV1ForTest(t, key, []byte("legacy-keep")),
		"VIA_SET":  encryptLegacyV1ForTest(t, key, []byte("legacy-set")),
		"VIA_EDIT": encryptLegacyV1ForTest(t, key, []byte("legacy-edit")),
		"VIA_IMP":  encryptLegacyV1ForTest(t, key, []byte("legacy-imp")),
		"SKIP_IMP": encryptLegacyV1ForTest(t, key, []byte("legacy-skip")),
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, v1Default); err != nil {
		t.Fatalf("SaveNamespaceSecrets(default): %v", err)
	}

	v1Prod := map[string]string{
		"PROD_KEEP": encryptLegacyV1ForTest(t, key, []byte("prod-legacy-keep")),
		"PROD_SET":  encryptLegacyV1ForTest(t, key, []byte("prod-legacy-set")),
	}
	if err := store.SaveNamespaceSecrets("production", v1Prod); err != nil {
		t.Fatalf("SaveNamespaceSecrets(production): %v", err)
	}

	configPath := filepath.Join(".obscuro", "config.json")
	origConfigBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("reading initial config.json: %v", err)
	}

	// 1. Verify read paths (get, run, inject) work on legacy v1 secrets in default & production.
	out, _, err := execCmd(t, "get", "KEEP_V1", "--password", testPassword)
	if err != nil || out != "legacy-keep" {
		t.Fatalf("get default v1: out=%q err=%v", out, err)
	}
	out, _, err = execCmd(t, "get", "-n", "production", "PROD_KEEP", "--password", testPassword)
	if err != nil || out != "prod-legacy-keep" {
		t.Fatalf("get production v1: out=%q err=%v", out, err)
	}

	out, _, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "env", "KEEP_V1", "VIA_SET")...)...)
	if err != nil {
		t.Fatalf("run default v1: %v", err)
	}
	var envGot map[string]string
	if err := json.Unmarshal([]byte(out), &envGot); err != nil {
		t.Fatalf("unmarshal run output: %v", err)
	}
	if envGot["KEEP_V1"] != "legacy-keep" || envGot["VIA_SET"] != "legacy-set" {
		t.Fatalf("unexpected run default v1 env: %+v", envGot)
	}

	out, _, err = execCmd(t, append([]string{"run", "-n", "production", "--password", testPassword, "--"}, runHelperArgs(t, "env", "PROD_KEEP")...)...)
	if err != nil {
		t.Fatalf("run production v1: %v", err)
	}
	envGot = nil
	if err := json.Unmarshal([]byte(out), &envGot); err != nil {
		t.Fatalf("unmarshal run prod output: %v", err)
	}
	if envGot["PROD_KEEP"] != "prod-legacy-keep" {
		t.Fatalf("unexpected run production v1 env: %+v", envGot)
	}

	rootCmd.SetIn(strings.NewReader("def=__KEEP_V1__\n"))
	out, _, err = execCmd(t, "inject", "--password", testPassword)
	if err != nil || out != "def=legacy-keep\n" {
		t.Fatalf("inject default v1: out=%q err=%v", out, err)
	}

	rootCmd.SetIn(strings.NewReader("prod=__PROD_KEEP__\n"))
	out, _, err = execCmd(t, "inject", "-n", "production", "--password", testPassword)
	if err != nil || out != "prod=prod-legacy-keep\n" {
		t.Fatalf("inject production v1: out=%q err=%v", out, err)
	}

	// 2. Upgrade individual keys lazily via set, edit, and import --on-conflict=overwrite.
	resetSetFlags()
	if _, _, err := execCmd(t, "set", "VIA_SET", "--password", testPassword, "--value", "upgraded-set"); err != nil {
		t.Fatalf("set VIA_SET: %v", err)
	}
	resetSetFlags()
	if _, _, err := execCmd(t, "set", "-n", "production", "PROD_SET", "--password", testPassword, "--value", "upgraded-prod-set"); err != nil {
		t.Fatalf("set -n production PROD_SET: %v", err)
	}
	resetSetFlags()

	editor := writeAADFakeEditor(t, "upgraded-edit")
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", editor)
	if _, _, err := execCmd(t, "edit", "VIA_EDIT", "--password", testPassword); err != nil {
		t.Fatalf("edit VIA_EDIT: %v", err)
	}

	// Import with --on-conflict=skip first to verify skipped v1 key stays untouched,
	// then --on-conflict=overwrite to upgrade VIA_IMP.
	envFileSkip := filepath.Join(t.TempDir(), "skip.env")
	if err := os.WriteFile(envFileSkip, []byte("SKIP_IMP=should-not-overwrite\n"), 0o600); err != nil {
		t.Fatalf("write skip.env: %v", err)
	}
	onConflict = "fail"
	if _, _, err := execCmd(t, "import", envFileSkip, "--on-conflict=skip", "--password", testPassword); err != nil {
		t.Fatalf("import --on-conflict=skip: %v", err)
	}

	envFileOverwrite := filepath.Join(t.TempDir(), "overwrite.env")
	if err := os.WriteFile(envFileOverwrite, []byte("VIA_IMP=upgraded-imp\n"), 0o600); err != nil {
		t.Fatalf("write overwrite.env: %v", err)
	}
	onConflict = "fail"
	if _, _, err := execCmd(t, "import", envFileOverwrite, "--on-conflict=overwrite", "--password", testPassword); err != nil {
		t.Fatalf("import --on-conflict=overwrite: %v", err)
	}

	// 3. Assert rewritten keys now have "v2:" prefix, untouched v1 keys remain unprefixed,
	// all decrypt cleanly, and config.json is byte-for-byte unmodified.
	afterDefault, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets(default): %v", err)
	}
	for _, upgraded := range []string{"VIA_SET", "VIA_EDIT", "VIA_IMP"} {
		if !strings.HasPrefix(afterDefault[upgraded], crypto.CiphertextVersionPrefix) {
			t.Fatalf("expected %s to be upgraded to v2:, got %q", upgraded, afterDefault[upgraded])
		}
	}
	for _, untouched := range []string{"KEEP_V1", "SKIP_IMP"} {
		if strings.HasPrefix(afterDefault[untouched], crypto.CiphertextVersionPrefix) {
			t.Fatalf("expected %s to remain legacy v1, got %q", untouched, afterDefault[untouched])
		}
		if afterDefault[untouched] != v1Default[untouched] {
			t.Fatalf("expected %s ciphertext to be unchanged", untouched)
		}
	}

	afterProd, err := store.LoadNamespaceSecrets("production")
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets(production): %v", err)
	}
	if !strings.HasPrefix(afterProd["PROD_SET"], crypto.CiphertextVersionPrefix) {
		t.Fatalf("expected PROD_SET to be upgraded to v2:, got %q", afterProd["PROD_SET"])
	}
	if strings.HasPrefix(afterProd["PROD_KEEP"], crypto.CiphertextVersionPrefix) || afterProd["PROD_KEEP"] != v1Prod["PROD_KEEP"] {
		t.Fatalf("expected PROD_KEEP to remain untouched legacy v1")
	}

	afterConfigBytes, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("reading config.json after writes: %v", err)
	}
	if !bytes.Equal(afterConfigBytes, origConfigBytes) {
		t.Fatalf("expected config.json to be unmodified by secret writes:\n got: %s\nwant: %s", afterConfigBytes, origConfigBytes)
	}

	// Verify all default and production secrets (both upgraded v2 and untouched v1) decrypt cleanly.
	wantDefault := map[string]string{
		"KEEP_V1":  "legacy-keep",
		"VIA_SET":  "upgraded-set",
		"VIA_EDIT": "upgraded-edit",
		"VIA_IMP":  "upgraded-imp",
		"SKIP_IMP": "legacy-skip",
	}
	for k, want := range wantDefault {
		got, _, err := execCmd(t, "get", k, "--password", testPassword)
		if err != nil || got != want {
			t.Fatalf("get %s after upgrade: got=%q err=%v; want %q", k, got, err, want)
		}
	}
	for k, want := range map[string]string{"PROD_KEEP": "prod-legacy-keep", "PROD_SET": "upgraded-prod-set"} {
		got, _, err := execCmd(t, "get", "-n", "production", k, "--password", testPassword)
		if err != nil || got != want {
			t.Fatalf("get -n production %s after upgrade: got=%q err=%v; want %q", k, got, err, want)
		}
	}

	// 4. Verify auth store works against the legacy v1 verification_token.
	_, stderr, err := execCmd(t, "auth", "store", "--backend=keychain", "--password", testPassword)
	if err != nil {
		t.Fatalf("auth store on legacy v1 vault failed: %v\nstderr: %s", err, stderr)
	}
	t.Cleanup(func() { _, _, _ = execCmd(t, "auth", "clear") })
	cfgAfterAuth, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig after auth store: %v", err)
	}
	if cfgAfterAuth.VerificationToken != v1Token {
		t.Fatalf("auth store unexpectedly changed verification_token")
	}
}
