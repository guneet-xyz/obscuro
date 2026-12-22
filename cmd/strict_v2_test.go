package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

type strictTrigger struct {
	name  string
	apply func(t *testing.T)
}

func strictV2Triggers() []strictTrigger {
	return []strictTrigger{
		{
			name: "config_min_ciphertext_version_2",
			apply: func(t *testing.T) {
				t.Helper()
				t.Setenv("OBSCURO_STRICT_V2", "")
				cfg, err := store.LoadConfig()
				if err != nil {
					t.Fatalf("LoadConfig: %v", err)
				}
				cfg.MinCiphertextVersion = 2
				if err := store.SaveConfig(cfg); err != nil {
					t.Fatalf("SaveConfig: %v", err)
				}
			},
		},
		{
			name: "env_OBSCURO_STRICT_V2_1",
			apply: func(t *testing.T) {
				t.Helper()
				t.Setenv("OBSCURO_STRICT_V2", "1")
			},
		},
	}
}

func assertLegacyV1Rejected(t *testing.T, context string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected error rejecting legacy v1 ciphertext, got nil", context)
	}
	if !errors.Is(err, crypto.ErrLegacyCiphertextRejected) {
		t.Fatalf("%s: error = %v, want errors.Is(err, crypto.ErrLegacyCiphertextRejected)", context, err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "obscuro migrate") {
		t.Fatalf("%s: error missing 'obscuro migrate' guidance: %v", context, err)
	}
	if strings.Contains(msg, "incorrect password") {
		t.Fatalf("%s: policy rejection must not report misleading 'incorrect password': %v", context, err)
	}
}

// seedV2AuthWithMixedSecrets initializes a vault with a v2 verification token
// (so authentication succeeds under strict v2) and seeds both a legacy v1
// secret and a v2 secret in default and production namespaces.
func seedV2AuthWithMixedSecrets(t *testing.T) []byte {
	t.Helper()
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	salt, err := cfg.DecodeSalt()
	if err != nil {
		t.Fatalf("DecodeSalt: %v", err)
	}
	key := crypto.DeriveKey(testPassword, salt)

	v2Default, err := crypto.EncryptSecret(key, []byte("v2-default-val"), store.DefaultNamespace, "V2_KEY")
	if err != nil {
		t.Fatalf("EncryptSecret default: %v", err)
	}
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"V1_KEY": encryptLegacyV1ForTest(t, key, []byte("v1-default-val")),
		"V2_KEY": v2Default,
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets default: %v", err)
	}

	v2Prod, err := crypto.EncryptSecret(key, []byte("v2-prod-val"), "production", "PROD_V2")
	if err != nil {
		t.Fatalf("EncryptSecret production: %v", err)
	}
	if err := store.SaveNamespaceSecrets("production", map[string]string{
		"PROD_V1": encryptLegacyV1ForTest(t, key, []byte("v1-prod-val")),
		"PROD_V2": v2Prod,
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets production: %v", err)
	}

	v2Clean, err := crypto.EncryptSecret(key, []byte("v2-clean-val"), "clean", "CLEAN_V2")
	if err != nil {
		t.Fatalf("EncryptSecret clean: %v", err)
	}
	if err := store.SaveNamespaceSecrets("clean", map[string]string{
		"CLEAN_V2": v2Clean,
	}); err != nil {
		t.Fatalf("SaveNamespaceSecrets clean: %v", err)
	}

	return key
}

func TestStrictV2RejectsLegacyVerificationToken(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			t.Cleanup(func() { rootCmd.SetIn(nil) })
			useMockKeyring(t)

			key, _ := seedLegacyVault(t, "")
			v2Secret, err := crypto.EncryptSecret(key, []byte("v2-val"), store.DefaultNamespace, "KEY")
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
				"KEY": v2Secret,
			}); err != nil {
				t.Fatal(err)
			}

			trigger.apply(t)

			// get
			_, _, err = execCmd(t, "get", "KEY", "--password", testPassword)
			assertLegacyV1Rejected(t, "get", err)

			// edit
			withFakeEditTTY(t)
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", writeAADFakeEditor(t, "should-not-run"))
			_, _, err = execCmd(t, "edit", "KEY", "--password", testPassword)
			assertLegacyV1Rejected(t, "edit", err)

			// inject
			rootCmd.SetIn(strings.NewReader("v=__KEY__\n"))
			stdout, _, err := execCmd(t, "inject", "--password", testPassword)
			assertLegacyV1Rejected(t, "inject", err)
			if stdout != "" {
				t.Fatalf("inject wrote stdout on rejected auth: %q", stdout)
			}

			// run
			_, _, err = execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "env", "KEY")...)...)
			assertLegacyV1Rejected(t, "run", err)

			// auth store
			_, _, err = execCmd(t, "auth", "store", "--backend=keychain", "--password", testPassword)
			assertLegacyV1Rejected(t, "auth store", err)

			// set (also gated by authenticate())
			_, _, err = execCmd(t, "set", "OTHER", "--value", "v", "--password", testPassword)
			assertLegacyV1Rejected(t, "set", err)
		})
	}
}

func TestStrictV2WrongPasswordOnV2TokenStillReportsIncorrectPassword(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			useMockKeyring(t)
			initVault(t)
			trigger.apply(t)

			_, _, err := execCmd(t, "get", "ANY", "--password", "wrong-password")
			if err == nil || !strings.Contains(err.Error(), "incorrect password") || errors.Is(err, crypto.ErrLegacyCiphertextRejected) {
				t.Fatalf("get wrong password under strict v2: got %v, want incorrect password", err)
			}

			_, _, err = execCmd(t, "auth", "store", "--backend=keychain", "--password", "wrong-password")
			if err == nil || !strings.Contains(err.Error(), "incorrect password") || errors.Is(err, crypto.ErrLegacyCiphertextRejected) {
				t.Fatalf("auth store wrong password under strict v2: got %v, want incorrect password", err)
			}
		})
	}
}

func TestStrictV2GetRejectsLegacyAndAcceptsV2(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			seedV2AuthWithMixedSecrets(t)
			trigger.apply(t)

			// Legacy v1 secrets rejected in both default and named namespaces.
			stdout, _, err := execCmd(t, "get", "V1_KEY", "--password", testPassword)
			assertLegacyV1Rejected(t, "get default V1_KEY", err)
			if stdout != "" {
				t.Fatalf("expected empty stdout on rejected get, got %q", stdout)
			}

			stdout, _, err = execCmd(t, "get", "-n", "production", "PROD_V1", "--password", testPassword)
			assertLegacyV1Rejected(t, "get production PROD_V1", err)
			if stdout != "" {
				t.Fatalf("expected empty stdout on rejected named get, got %q", stdout)
			}

			// v2 secrets succeed cleanly.
			got, _, err := execCmd(t, "get", "V2_KEY", "--password", testPassword)
			if err != nil || got != "v2-default-val" {
				t.Fatalf("get default V2_KEY: got=%q err=%v", got, err)
			}
			got, _, err = execCmd(t, "get", "-n", "production", "PROD_V2", "--password", testPassword)
			if err != nil || got != "v2-prod-val" {
				t.Fatalf("get production PROD_V2: got=%q err=%v", got, err)
			}
		})
	}
}

func TestStrictV2EditRejectsLegacyAndAcceptsV2(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			withFakeEditTTY(t)
			seedV2AuthWithMixedSecrets(t)
			trigger.apply(t)

			// Editor must NOT be invoked when legacy v1 secret is rejected.
			marker := filepath.Join(t.TempDir(), "editor-ran")
			spyEditor := filepath.Join(t.TempDir(), "spy-editor.sh")
			if err := os.WriteFile(spyEditor, []byte("#!/bin/sh\ntouch '"+marker+"'\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", spyEditor)

			_, _, err := execCmd(t, "edit", "V1_KEY", "--password", testPassword)
			assertLegacyV1Rejected(t, "edit V1_KEY", err)
			if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
				t.Fatal("editor was unexpectedly invoked on rejected legacy v1 secret")
			}

			// v2 secret can be edited normally.
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", writeAADFakeEditor(t, "v2-edited-val"))
			if _, _, err := execCmd(t, "edit", "V2_KEY", "--password", testPassword); err != nil {
				t.Fatalf("edit V2_KEY failed under strict v2: %v", err)
			}
			got, _, err := execCmd(t, "get", "V2_KEY", "--password", testPassword)
			if err != nil || got != "v2-edited-val" {
				t.Fatalf("get edited V2_KEY: got=%q err=%v", got, err)
			}
		})
	}
}

func TestStrictV2InjectRejectsLegacyAndAcceptsV2(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			t.Cleanup(func() { rootCmd.SetIn(nil) })
			seedV2AuthWithMixedSecrets(t)
			trigger.apply(t)

			// Referencing a legacy v1 secret fails and writes nothing to stdout.
			rootCmd.SetIn(strings.NewReader("a=__V2_KEY__ b=__V1_KEY__\n"))
			stdout, _, err := execCmd(t, "inject", "--password", testPassword)
			assertLegacyV1Rejected(t, "inject referencing V1_KEY", err)
			if stdout != "" {
				t.Fatalf("inject wrote stdout on legacy v1 rejection: %q", stdout)
			}

			// Referencing only v2 secrets succeeds even if another legacy v1 secret exists in the namespace.
			rootCmd.SetIn(strings.NewReader("a=__V2_KEY__\n"))
			stdout, _, err = execCmd(t, "inject", "--password", testPassword)
			if err != nil || stdout != "a=v2-default-val\n" {
				t.Fatalf("inject V2_KEY only: stdout=%q err=%v", stdout, err)
			}
		})
	}
}

func TestStrictV2RunRejectsLegacyAndAcceptsV2(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			seedV2AuthWithMixedSecrets(t)
			trigger.apply(t)

			// Namespace containing a legacy v1 secret fails before spawning child.
			stdout, _, err := execCmd(t, append([]string{"run", "--password", testPassword, "--"}, runHelperArgs(t, "env", "V2_KEY")...)...)
			assertLegacyV1Rejected(t, "run default namespace with V1_KEY", err)
			if stdout != "" {
				t.Fatalf("run wrote stdout despite legacy v1 rejection: %q", stdout)
			}

			// Namespace containing only v2 secrets runs cleanly.
			stdout, _, err = execCmd(t, append([]string{"run", "-n", "clean", "--password", testPassword, "--"}, runHelperArgs(t, "env", "CLEAN_V2")...)...)
			if err != nil {
				t.Fatalf("run clean namespace failed under strict v2: %v", err)
			}
			var got map[string]string
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("unmarshal run output: %v\nraw: %q", err, stdout)
			}
			if got["CLEAN_V2"] != "v2-clean-val" {
				t.Fatalf("unexpected CLEAN_V2: %+v", got)
			}
		})
	}
}

func TestStrictV2AuthStoreSucceedsOnV2TokenAndPreservesPolicy(t *testing.T) {
	for _, trigger := range strictV2Triggers() {
		t.Run(trigger.name, func(t *testing.T) {
			setup(t)
			t.Cleanup(resetMigrateFlags)
			useMockKeyring(t)
			initVault(t)
			trigger.apply(t)

			origCfg, err := store.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}

			_, stderr, err := execCmd(t, "auth", "store", "--backend=keychain", "--password", testPassword)
			if err != nil {
				t.Fatalf("auth store on v2 vault failed under strict v2: %v\nstderr: %s", err, stderr)
			}
			t.Cleanup(func() { _, _, _ = execCmd(t, "auth", "clear") })

			afterCfg, err := store.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if afterCfg.MinCiphertextVersion != origCfg.MinCiphertextVersion {
				t.Fatalf("auth store altered MinCiphertextVersion: got %d, want %d", afterCfg.MinCiphertextVersion, origCfg.MinCiphertextVersion)
			}
		})
	}
}

func TestStrictV2DowngradeStripPrefixRejected(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)
	initVault(t)

	if _, _, err := execCmd(t, "set", "API_KEY", "--value", "top-secret", "--password", testPassword); err != nil {
		t.Fatal(err)
	}
	// Enable min_ciphertext_version=2 via migrate --enforce-v2.
	if _, _, err := execMigrate(t, "migrate", "--enforce-v2", "--password", testPassword); err != nil {
		t.Fatal(err)
	}

	// Simulate an attacker stripping "v2:" from the stored secret.
	secrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatal(err)
	}
	secrets["API_KEY"] = strings.TrimPrefix(secrets["API_KEY"], crypto.CiphertextVersionPrefix)
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, secrets); err != nil {
		t.Fatal(err)
	}

	_, _, err = execCmd(t, "get", "API_KEY", "--password", testPassword)
	assertLegacyV1Rejected(t, "stripped v2 prefix secret", err)

	// Simulate an attacker stripping "v2:" from verification_token.
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.VerificationToken = strings.TrimPrefix(cfg.VerificationToken, crypto.CiphertextVersionPrefix)
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	_, _, err = execCmd(t, "get", "API_KEY", "--password", testPassword)
	assertLegacyV1Rejected(t, "stripped v2 prefix verification_token", err)
}

func TestNonStrictDefaultStillAcceptsLegacyV1(t *testing.T) {
	setup(t)
	t.Cleanup(resetMigrateFlags)
	t.Setenv("OBSCURO_STRICT_V2", "0")

	key, _ := seedLegacyVault(t, "")
	if err := store.SaveNamespaceSecrets(store.DefaultNamespace, map[string]string{
		"LEGACY": encryptLegacyV1ForTest(t, key, []byte("still-readable")),
	}); err != nil {
		t.Fatal(err)
	}

	got, _, err := execCmd(t, "get", "LEGACY", "--password", testPassword)
	if err != nil || got != "still-readable" {
		t.Fatalf("non-strict get LEGACY: got=%q err=%v", got, err)
	}
}
