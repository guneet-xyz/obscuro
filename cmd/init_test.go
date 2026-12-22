package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// setupInitTest wraps setup(t) with clean environment/flag state and cleanup
// hooks so init tests never leak password globals or repo root state.
func setupInitTest(t *testing.T) {
	t.Helper()
	setup(t)
	t.Setenv("OBSCURO_PASSWORD", "")
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "1")
	resetInitFlags()
	t.Cleanup(func() {
		resetInitFlags()
		store.ResetRoot()
	})
}

func resetInitFlags() {
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	secretValue = ""
	secretValueFile = ""
	if f := rootCmd.PersistentFlags().Lookup("password"); f != nil {
		f.Changed = false
	}
	if f := rootCmd.PersistentFlags().Lookup("password-file"); f != nil {
		f.Changed = false
	}
	if f := rootCmd.PersistentFlags().Lookup("namespace"); f != nil {
		f.Changed = false
	}
}

// forbidInteractiveInit stubs interactive seams (password prompt, keychain
// confirmation, and backend selector TUI) to fail the test if invoked.
func forbidInteractiveInit(t *testing.T) {
	t.Helper()

	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Errorf("unexpected interactive password prompt: %q", prompt)
		return "", fmt.Errorf("unexpected interactive prompt")
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	origConfirm := offerKeychainConfirmFn
	offerKeychainConfirmFn = func(prompt string) (string, bool) {
		t.Errorf("unexpected interactive backend confirmation prompt: %q", prompt)
		return "", false
	}
	t.Cleanup(func() { offerKeychainConfirmFn = origConfirm })

	origSelector := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		t.Errorf("unexpected interactive backend selector TUI invocation")
		return backendChoice{}, ErrNonInteractive
	}
	t.Cleanup(func() { runBackendSelectorFn = origSelector })
}

// assertVaultVerified loads .obscuro/config.json, checks that the verification
// token uses the v2 format, and verifies it against wantPassword (and rejects
// any wrongPasswords).
func assertVaultVerified(t *testing.T, wantPassword string, wrongPasswords ...string) {
	t.Helper()

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !strings.HasPrefix(cfg.VerificationToken, "v2:") {
		t.Fatalf("expected v2 verification token prefix %q, got %q", "v2:", cfg.VerificationToken)
	}
	salt, err := cfg.DecodeSalt()
	if err != nil {
		t.Fatalf("DecodeSalt: %v", err)
	}
	key := crypto.DeriveKey(wantPassword, salt)
	if !crypto.VerifyKey(key, cfg.VerificationToken) {
		t.Fatalf("verification token failed to validate with expected password %q", wantPassword)
	}
	for _, wrong := range wrongPasswords {
		wrongKey := crypto.DeriveKey(wrong, salt)
		if crypto.VerifyKey(wrongKey, cfg.VerificationToken) {
			t.Fatalf("verification token unexpectedly validated with wrong password %q", wrong)
		}
	}
}

// withFakeStdin replaces os.Stdin with a pipe containing input for the test.
func withFakeStdin(t *testing.T, input string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	if _, err := w.WriteString(input); err != nil {
		_ = w.Close()
		_ = r.Close()
		t.Fatalf("writing fake stdin: %v", err)
	}
	if err := w.Close(); err != nil {
		_ = r.Close()
		t.Fatalf("closing fake stdin writer: %v", err)
	}
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = origStdin
		_ = r.Close()
	})
}

func TestInitPasswordFile(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)

	pwPath := filepath.Join(t.TempDir(), "master.pw")
	if err := os.WriteFile(pwPath, []byte("file-master-pw\n"), 0o600); err != nil {
		t.Fatalf("writing password file: %v", err)
	}

	_, stderr, err := execCmd(t, "init", "--password-file", pwPath)
	if err != nil {
		t.Fatalf("init --password-file failed: %v\nstderr: %s", err, stderr)
	}

	assertVaultVerified(t, "file-master-pw", "file-master-pw\n", "wrong-pw")

	// Verify subsequent set/get round-trip works with the same password file.
	resetInitFlags()
	if _, stderr, err := execCmd(t, "set", "API_KEY", "--password-file", pwPath, "--value", "secret-val"); err != nil {
		t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
	}
	resetInitFlags()
	stdout, stderr, err := execCmd(t, "get", "API_KEY", "--password-file", pwPath)
	if err != nil {
		t.Fatalf("get failed: %v\nstderr: %s", err, stderr)
	}
	if stdout != "secret-val" {
		t.Fatalf("expected %q, got %q", "secret-val", stdout)
	}
}

func TestInitPasswordFileStdin(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)
	withFakeStdin(t, "stdin-master-pw\r\n")

	_, stderr, err := execCmd(t, "init", "--password-file", "-")
	if err != nil {
		t.Fatalf("init --password-file - failed: %v\nstderr: %s", err, stderr)
	}

	assertVaultVerified(t, "stdin-master-pw", "stdin-master-pw\r\n", "wrong-pw")

	// Verify subsequent set/get work using the resolved password.
	resetInitFlags()
	if _, stderr, err := execCmd(t, "set", "DB_PASS", "--password", "stdin-master-pw", "--value", "db-secret"); err != nil {
		t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
	}
	resetInitFlags()
	stdout, stderr, err := execCmd(t, "get", "DB_PASS", "--password", "stdin-master-pw")
	if err != nil {
		t.Fatalf("get failed: %v\nstderr: %s", err, stderr)
	}
	if stdout != "db-secret" {
		t.Fatalf("expected %q, got %q", "db-secret", stdout)
	}
}

func TestInitEnvPassword(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)
	t.Setenv("OBSCURO_PASSWORD", "env-master-pw")

	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init via OBSCURO_PASSWORD failed: %v\nstderr: %s", err, stderr)
	}

	assertVaultVerified(t, "env-master-pw", "wrong-pw")

	// Verify subsequent set/get work with OBSCURO_PASSWORD.
	resetInitFlags()
	if _, stderr, err := execCmd(t, "set", "TOKEN", "--value", "tok-123"); err != nil {
		t.Fatalf("set failed: %v\nstderr: %s", err, stderr)
	}
	resetInitFlags()
	stdout, stderr, err := execCmd(t, "get", "TOKEN")
	if err != nil {
		t.Fatalf("get failed: %v\nstderr: %s", err, stderr)
	}
	if stdout != "tok-123" {
		t.Fatalf("expected %q, got %q", "tok-123", stdout)
	}
}

func TestInitPasswordPrecedence_FlagBeatsFileAndEnv(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)

	pwPath := filepath.Join(t.TempDir(), "master.pw")
	if err := os.WriteFile(pwPath, []byte("file-pw\n"), 0o600); err != nil {
		t.Fatalf("writing password file: %v", err)
	}
	t.Setenv("OBSCURO_PASSWORD", "env-pw")

	_, stderr, err := execCmd(t, "init", "-p", "flag-pw", "--password-file", pwPath)
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}

	assertVaultVerified(t, "flag-pw", "file-pw", "env-pw")
}

func TestInitPasswordPrecedence_FileBeatsEnv(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)

	pwPath := filepath.Join(t.TempDir(), "master.pw")
	if err := os.WriteFile(pwPath, []byte("file-pw\n"), 0o600); err != nil {
		t.Fatalf("writing password file: %v", err)
	}
	t.Setenv("OBSCURO_PASSWORD", "env-pw")

	_, stderr, err := execCmd(t, "init", "--password-file", pwPath)
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}

	assertVaultVerified(t, "file-pw", "env-pw")
}

func TestInitPasswordFileMissing(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)
	// Even when OBSCURO_PASSWORD is set, a missing --password-file must error
	// rather than silently falling through.
	t.Setenv("OBSCURO_PASSWORD", "fallback-env-pw")

	missingPath := filepath.Join(t.TempDir(), "does-not-exist.pw")
	_, _, err := execCmd(t, "init", "--password-file", missingPath)
	if err == nil {
		t.Fatal("expected error for missing --password-file")
	}
	if !strings.Contains(err.Error(), "reading password file") {
		t.Fatalf("expected error containing 'reading password file', got: %v", err)
	}
	if store.IsInitialized() {
		t.Fatal("vault must not be initialized when --password-file is missing")
	}
}

func TestInitEmptyPasswordRejected_table(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(t *testing.T) []string
		wantErr string
	}{
		{
			name: "empty password file",
			setup: func(t *testing.T) []string {
				t.Setenv("OBSCURO_PASSWORD", "fallback-env-pw")
				p := filepath.Join(t.TempDir(), "empty.pw")
				if err := os.WriteFile(p, []byte(""), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"init", "--password-file", p}
			},
			wantErr: "password cannot be empty",
		},
		{
			name: "newline-only password file",
			setup: func(t *testing.T) []string {
				t.Setenv("OBSCURO_PASSWORD", "fallback-env-pw")
				p := filepath.Join(t.TempDir(), "newline.pw")
				if err := os.WriteFile(p, []byte("\r\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"init", "--password-file", p}
			},
			wantErr: "password cannot be empty",
		},
		{
			name: "whitespace-only password file",
			setup: func(t *testing.T) []string {
				t.Setenv("OBSCURO_PASSWORD", "fallback-env-pw")
				p := filepath.Join(t.TempDir(), "spaces.pw")
				if err := os.WriteFile(p, []byte("   \t\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"init", "--password-file", p}
			},
			wantErr: "password cannot be empty",
		},
		{
			name: "empty stdin password file",
			setup: func(t *testing.T) []string {
				t.Setenv("OBSCURO_PASSWORD", "fallback-env-pw")
				withFakeStdin(t, "\n")
				return []string{"init", "--password-file", "-"}
			},
			wantErr: "password cannot be empty",
		},
		{
			name: "whitespace-only flag password",
			setup: func(t *testing.T) []string {
				return []string{"init", "-p", "   "}
			},
			wantErr: "password cannot be empty",
		},
		{
			name: "whitespace-only OBSCURO_PASSWORD",
			setup: func(t *testing.T) []string {
				t.Setenv("OBSCURO_PASSWORD", "   ")
				return []string{"init"}
			},
			wantErr: "password cannot be empty",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupInitTest(t)
			forbidInteractiveInit(t)

			args := tc.setup(t)
			_, _, err := execCmd(t, args...)
			if err == nil {
				t.Fatalf("expected error %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantErr, err)
			}
			if store.IsInitialized() {
				t.Fatal("vault must not be initialized on empty password error")
			}
		})
	}
}

func TestInitAlreadyInitializedHeadless(t *testing.T) {
	setupInitTest(t)
	forbidInteractiveInit(t)

	pwPath := filepath.Join(t.TempDir(), "master.pw")
	if err := os.WriteFile(pwPath, []byte("first-pw\n"), 0o600); err != nil {
		t.Fatalf("writing password file: %v", err)
	}

	if _, stderr, err := execCmd(t, "init", "--password-file", pwPath); err != nil {
		t.Fatalf("initial init failed: %v\nstderr: %s", err, stderr)
	}

	// Re-init via --password-file must fail cleanly.
	resetInitFlags()
	_, _, err := execCmd(t, "init", "--password-file", pwPath)
	if err == nil {
		t.Fatal("expected error for already-initialized repo with --password-file")
	}
	if !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("expected 'already initialized' error, got: %v", err)
	}

	// Re-init via OBSCURO_PASSWORD must also fail cleanly.
	resetInitFlags()
	t.Setenv("OBSCURO_PASSWORD", "second-pw")
	_, _, err = execCmd(t, "init")
	if err == nil {
		t.Fatal("expected error for already-initialized repo with OBSCURO_PASSWORD")
	}
	if !strings.Contains(err.Error(), "already initialized") {
		t.Fatalf("expected 'already initialized' error, got: %v", err)
	}
}

func TestInitInteractiveStillOffersBackendSelector(t *testing.T) {
	setupInitTest(t)
	withFakePassword(t, "interactive-pw", "interactive-pw")

	confirmCalls := 0
	origConfirm := offerKeychainConfirmFn
	offerKeychainConfirmFn = func(prompt string) (string, bool) {
		confirmCalls++
		return "n", true
	}
	t.Cleanup(func() { offerKeychainConfirmFn = origConfirm })

	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("interactive init failed: %v\nstderr: %s", err, stderr)
	}
	if confirmCalls != 1 {
		t.Fatalf("expected interactive init to offer backend selector once, got %d calls", confirmCalls)
	}
	assertVaultVerified(t, "interactive-pw", "wrong-pw")
}

func TestInitInteractiveRetriesOnMismatch(t *testing.T) {
	setupInitTest(t)
	withFakePassword(t, "typo-1", "typo-2", "retry-ok-pw", "retry-ok-pw")
	withFakeKeychainConfirm(t, "n", true)

	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("interactive init with retry failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Passwords do not match — try again.") {
		t.Fatalf("expected retry hint in stderr, got:\n%s", stderr)
	}
	assertVaultVerified(t, "retry-ok-pw", "typo-1", "typo-2")
}

func TestInitConfirmKeychainStore_WritesPromptAndReadsAnswer(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe in: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe out: %v", err)
	}
	if _, err := inW.WriteString("  YES \n"); err != nil {
		t.Fatalf("write fake tty in: %v", err)
	}
	_ = inW.Close()

	origOpen := openTTYIOFn
	openTTYIOFn = func() (*os.File, *os.File, func(), error) {
		return inR, outW, func() {
			_ = inR.Close()
			_ = outW.Close()
		}, nil
	}
	t.Cleanup(func() { openTTYIOFn = origOpen })

	prompt := "Store password for future use? [Y/n] "
	ans, hasTTY := confirmKeychainStore(prompt)
	if !hasTTY {
		t.Fatal("expected hasTTY=true")
	}
	if ans != "yes" {
		t.Fatalf("answer = %q, want %q", ans, "yes")
	}
	written, err := io.ReadAll(outR)
	_ = outR.Close()
	if err != nil {
		t.Fatalf("read fake tty out: %v", err)
	}
	if string(written) != prompt {
		t.Fatalf("prompt written = %q, want %q", string(written), prompt)
	}
}
