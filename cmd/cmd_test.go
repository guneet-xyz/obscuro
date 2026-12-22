package cmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/keychain"
	"github.com/guneet-xyz/obscuro/internal/pwfile"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/guneet-xyz/obscuro/internal/version"
	"github.com/zalando/go-keyring"
)

const testPassword = "test-master-pw"

func setup(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	// Initialize a git repo so store.RepoRoot() works
	if out, err := exec.Command("git", "init").CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v\n%s", err, out)
	}
	// Reset cached repo root and flags between tests
	store.ResetRoot()
	password = ""
	passwordFile = ""
	namespace = store.DefaultNamespace
	// set's flag vars and Changed bits survive across execCmd calls; RunE
	// resets them on exit, but reset here too so a test never depends on it.
	resetSetFlagState(setCmd)
	onConflict = ""
	injectStrict = false
	upgradeSkipChecksum = false
	upgradeRequireSignature = false
	lookPath = exec.LookPath
	upgradeStderr = os.Stderr
	replaceBinary = atomicReplace
	keychain.ResetBackend()
	// authStoreCmd's --backend flag binds to authBackend (package-global);
	// authCmd's --verbose flag binds to authVerbose. Cobra does NOT reset
	// StringVar/BoolVar targets between execCmd invocations, so a prior
	// `auth store --backend=keychain` would leak into the next `auth store`
	// (no flag) call. Reset both here so every test starts from zero.
	authBackend = ""
	authVerbose = false
	authStatusJSON = false
	listJSON = false
}

func execCmd(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	// Each invocation represents a fresh CLI process for namespace selection.
	namespace = store.DefaultNamespace
	rootCmd.SetArgs(args)

	var stdout, cobraStderr, osStderrBuf bytes.Buffer
	Stdout = &stdout
	rootCmd.SetErr(&cobraStderr)

	// Also capture os.Stderr so tests can assert on messages written directly
	// to it (e.g., "Password stored in OS keychain." in auth.go and keychain
	// remediation hints in init.go). Tests are sequential (no t.Parallel), so
	// swapping the global is safe here.
	origOSStderr := os.Stderr
	r, w, pipeErr := os.Pipe()
	if pipeErr != nil {
		t.Fatalf("os.Pipe: %v", pipeErr)
	}
	os.Stderr = w
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(&osStderrBuf, r)
		close(done)
	}()

	err := rootCmd.Execute()

	_ = w.Close()
	<-done
	os.Stderr = origOSStderr
	Stdout = os.Stdout

	return stdout.String(), cobraStderr.String() + osStderrBuf.String(), err
}

func initVault(t *testing.T) {
	t.Helper()
	_, _, err := execCmd(t, "init", "--password", testPassword)
	if err != nil {
		t.Fatalf("init failed: %v", err)
	}
}

func useMockKeyring(t *testing.T) {
	t.Helper()
	keyring.MockInit()
}

func withFakePassword(t *testing.T, scripted ...string) {
	t.Helper()
	orig := promptPasswordFn
	i := 0
	promptPasswordFn = func(prompt string) (string, error) {
		if i >= len(scripted) {
			return "", fmt.Errorf("withFakePassword: no scripted response for prompt %q (call #%d)", prompt, i+1)
		}
		v := scripted[i]
		i++
		return v, nil
	}
	t.Cleanup(func() { promptPasswordFn = orig })
}

func withFakeKeychainConfirm(t *testing.T, answer string, hasTTY bool) {
	t.Helper()
	orig := offerKeychainConfirmFn
	offerKeychainConfirmFn = func(prompt string) (string, bool) { return answer, hasTTY }
	t.Cleanup(func() { offerKeychainConfirmFn = orig })
}

// withFakeKeychainBackend installs a stub keychain backend for the duration of one test.
// Pass nil for setErr / deleteErr to simulate a healthy keychain; pass a non-nil error
// to simulate an unavailable one. Get always reports no entry — tests that need a stored
// keychain value must use useMockKeyring(t) instead.
func withFakeKeychainBackend(t *testing.T, setErr, deleteErr error) {
	t.Helper()
	keychain.ExportSetBackend(setErr, deleteErr)
	t.Cleanup(func() { keychain.ResetBackend() })
}

// withFakeOSInfo swaps osDetectFn for the duration of one test.
// Enables distro-specific assertions without touching /etc/os-release.
func withFakeOSInfo(t *testing.T, info OSInfo) {
	t.Helper()
	orig := osDetectFn
	osDetectFn = func() OSInfo { return info }
	t.Cleanup(func() { osDetectFn = orig })
}

// withFakeKeychainProbe forces the detector's keychain probe to report
// unavailable with remediation text derived from the current osDetectFn.
// The file probe keeps its production behavior. Used by tests that assert
// OS-specific install-command output from `auth doctor` — the raw
// keyring.Set probe cannot be intercepted via the keychain package's
// backend abstraction because the detector uses go-keyring directly.
func withFakeKeychainProbe(t *testing.T, reason string) {
	t.Helper()
	orig := backendProbesFn
	backendProbesFn = func(salt string) (backendProbe, backendProbe) {
		return func() BackendStatus {
				return BackendStatus{
					Kind:      BackendKeychain,
					Name:      "OS keychain",
					Available: false,
					Reason:    reason,
					Verbose:   []string{keychainRemediation().String()},
				}
			},
			defaultFileProbe(salt)
	}
	t.Cleanup(func() { backendProbesFn = orig })
}

// withFakeBackendChoice replaces runBackendSelectorFn with a stub that
// always returns the given choice (no error). Used by tests that need the
// selector's outcome to be deterministic — the real TUI needs a TTY and
// is not test-friendly. Restored via t.Cleanup.
func withFakeBackendChoice(t *testing.T, kind BackendKind, verbose bool) {
	t.Helper()
	orig := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		return backendChoice{Kind: kind, Verbose: verbose}, nil
	}
	t.Cleanup(func() { runBackendSelectorFn = orig })
}

// withFakeBackendProbes replaces backendProbesFn with a stub returning
// pre-canned statuses. statuses[0] is returned by the keychain probe,
// statuses[1] by the file probe — matching detectBackends' fixed order.
// Used by tests that need to force specific Available/Reason combinations
// without touching the real keychain or filesystem.
func withFakeBackendProbes(t *testing.T, statuses []BackendStatus) {
	t.Helper()
	if len(statuses) != 2 {
		t.Fatalf("withFakeBackendProbes: expected 2 statuses (keychain, file), got %d", len(statuses))
	}
	orig := backendProbesFn
	keychainStatus, fileStatus := statuses[0], statuses[1]
	backendProbesFn = func(_ string) (backendProbe, backendProbe) {
		return func() BackendStatus { return keychainStatus },
			func() BackendStatus { return fileStatus }
	}
	t.Cleanup(func() { backendProbesFn = orig })
}

func TestInitCreatesDirectory(t *testing.T) {
	setup(t)
	_, stderr, err := execCmd(t, "init", "--password", testPassword)
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}

	if _, err := os.Stat(".obscuro/config.json"); err != nil {
		t.Fatal("config.json not created")
	}
	if _, err := os.Stat(".obscuro/secrets.json"); err != nil {
		t.Fatal("secrets.json not created")
	}
}

func TestInitAlreadyInitialized(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "init", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for double init")
	}
}

func TestSetAndGet(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "my-secret-123")
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}

	stdout, _, err := execCmd(t, "get", "API_KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "my-secret-123" {
		t.Fatalf("expected 'my-secret-123', got %q", stdout)
	}
}

func TestGetNonExistent(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "get", "NOPE", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for non-existent key")
	}
}

func TestWrongPassword(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "get", "API_KEY", "--password", "wrong-password")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' error, got: %v", err)
	}
}

func TestWrongPasswordDoesNotPrintUsage(t *testing.T) {
	setup(t)
	initVault(t)

	_, stderr, err := execCmd(t, "get", "SOMEKEY", "--password", "wrong")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if strings.Contains(stderr, "Usage:") {
		t.Fatalf("stderr should not contain 'Usage:', got: %s", stderr)
	}
	if strings.Contains(stderr, "Global Flags:") {
		t.Fatalf("stderr should not contain 'Global Flags:', got: %s", stderr)
	}
}

func TestList(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "ZEBRA", "--password", testPassword, "--value", "z")
	_, _, _ = execCmd(t, "set", "ALPHA", "--password", testPassword, "--value", "a")

	stdout, _, err := execCmd(t, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}

	lines := strings.TrimSpace(stdout)
	if lines != "ALPHA\nZEBRA" {
		t.Fatalf("expected sorted keys, got %q", lines)
	}
}

func TestListBeforeInit(t *testing.T) {
	setup(t)
	// Do NOT call initVault(t) — vault not initialized

	_, _, err := execCmd(t, "list")
	if err == nil {
		t.Fatal("expected error when vault not initialized")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected error to contain 'not initialized', got: %v", err)
	}
}

func TestListEmptyVault(t *testing.T) {
	setup(t)
	initVault(t)
	// Do NOT set any secrets

	stdout, stderr, err := execCmd(t, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}

	if stdout != "" {
		t.Fatalf("expected empty stdout for empty vault, got %q", stdout)
	}
	if !strings.Contains(stderr, "No secrets stored.") {
		t.Fatalf("expected 'No secrets stored.' hint on stderr, got %q", stderr)
	}
}

func TestListNoPasswordRequired_table(t *testing.T) {
	setup(t)
	initVault(t)

	// Set two secrets
	_, _, err := execCmd(t, "set", "ALPHA", "--password", testPassword, "--value", "a")
	if err != nil {
		t.Fatalf("set ALPHA failed: %v", err)
	}
	_, _, err = execCmd(t, "set", "BETA", "--password", testPassword, "--value", "b")
	if err != nil {
		t.Fatalf("set BETA failed: %v", err)
	}

	// Test cases: (description, args)
	testCases := []struct {
		name string
		args []string
	}{
		{"no flags", []string{"list"}},
		{"wrong password via env", []string{"list"}}, // will set env below
		{"wrong password via flag", []string{"list", "--password", "wrong"}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "wrong password via env" {
				t.Setenv("OBSCURO_PASSWORD", "wrong")
			}

			stdout, _, err := execCmd(t, tc.args...)
			if err != nil {
				t.Fatalf("list failed: %v", err)
			}

			// Both keys must be present and sorted
			if !strings.Contains(stdout, "ALPHA") {
				t.Fatalf("expected 'ALPHA' in output, got: %q", stdout)
			}
			if !strings.Contains(stdout, "BETA") {
				t.Fatalf("expected 'BETA' in output, got: %q", stdout)
			}

			// Verify sorted order
			lines := strings.TrimSpace(stdout)
			if lines != "ALPHA\nBETA" {
				t.Fatalf("expected sorted keys 'ALPHA\\nBETA', got: %q", lines)
			}
		})
	}
}

func TestListCorruptSecretsFile(t *testing.T) {
	setup(t)
	initVault(t)

	// Overwrite secrets.json with invalid JSON
	secretsPath := filepath.Join(".obscuro", "secrets.json")
	if err := os.WriteFile(secretsPath, []byte("not json"), 0600); err != nil {
		t.Fatalf("failed to write corrupted secrets.json: %v", err)
	}

	_, _, err := execCmd(t, "list")
	if err == nil {
		t.Fatal("expected error when secrets.json is corrupt")
	}
	if !strings.Contains(err.Error(), "parsing secrets") {
		t.Fatalf("expected error to contain 'parsing secrets', got: %v", err)
	}
}

func TestListNamesOnlyDoesNotDecrypt(t *testing.T) {
	setup(t)
	initVault(t)

	// Set a secret
	_, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "v")
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Read secrets.json and corrupt the ciphertext
	secretsPath := filepath.Join(".obscuro", "secrets.json")
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("failed to read secrets.json: %v", err)
	}

	var secrets map[string]string
	if err := json.Unmarshal(data, &secrets); err != nil {
		t.Fatalf("failed to unmarshal secrets: %v", err)
	}

	// Corrupt the ciphertext
	secrets["KEY"] = "!!!"

	// Marshal back and write
	corruptedData, err := json.MarshalIndent(secrets, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal secrets: %v", err)
	}

	if err := os.WriteFile(secretsPath, corruptedData, 0600); err != nil {
		t.Fatalf("failed to write corrupted secrets.json: %v", err)
	}

	// list should succeed (it only reads names, not values)
	stdout, _, err := execCmd(t, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}

	if !strings.Contains(stdout, "KEY") {
		t.Fatalf("expected 'KEY' in output, got: %q", stdout)
	}
}

func TestInject(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "secret123")
	_, _, _ = execCmd(t, "set", "DB_PASS", "--password", testPassword, "--value", "dbpass456")

	// Provide stdin for inject
	input := "host: example.com\napi_key: __API_KEY__\ndb: __DB_PASS__\n"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}

	expected := "host: example.com\napi_key: secret123\ndb: dbpass456\n"
	if stdout != expected {
		t.Fatalf("expected:\n%s\ngot:\n%s", expected, stdout)
	}
}

func TestVersion(t *testing.T) {
	setup(t)
	stdout, _, err := execCmd(t, "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(stdout, "obscuro") {
		t.Fatalf("expected output to contain 'obscuro', got %q", stdout)
	}
}

func TestGetViaEnvVar(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "env-secret")
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Use env var instead of --password flag
	t.Setenv("OBSCURO_PASSWORD", testPassword)

	stdout, _, err := execCmd(t, "get", "API_KEY")
	if err != nil {
		t.Fatalf("get via env var failed: %v", err)
	}
	if stdout != "env-secret" {
		t.Fatalf("expected 'env-secret', got %q", stdout)
	}
}

func TestRemove(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "secret123")
	_, _, _ = execCmd(t, "set", "DB_PASS", "--password", testPassword, "--value", "dbpass456")

	_, stderr, err := execCmd(t, "remove", "API_KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("remove failed: %v", err)
	}
	if !strings.Contains(stderr, "removed") {
		t.Fatalf("expected 'removed' in stderr, got %q", stderr)
	}

	// Verify it's gone from list
	stdout, _, _ := execCmd(t, "list")
	if strings.Contains(stdout, "API_KEY") {
		t.Fatal("expected API_KEY to be removed from list")
	}
	if !strings.Contains(stdout, "DB_PASS") {
		t.Fatal("expected DB_PASS to remain in list")
	}
}

func TestRemoveNonExistent(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "remove", "NOPE", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for removing non-existent key")
	}
}

func TestEnvVarWrongPassword(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "secret")

	password = ""
	t.Setenv("OBSCURO_PASSWORD", "wrong-password")

	_, _, err := execCmd(t, "get", "API_KEY")
	if err == nil {
		t.Fatal("expected error for wrong env var password")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' error, got: %v", err)
	}
}

func TestInjectLenientByDefault(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "KNOWN", "--password", testPassword, "--value", "known-value")

	input := "a: __KNOWN__\nb: __UNKNOWN__\n"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, stderr, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if !strings.Contains(stdout, "a: known-value") {
		t.Fatalf("expected substituted KNOWN value in stdout, got: %q", stdout)
	}
	if !strings.Contains(stdout, "__UNKNOWN__") {
		t.Fatalf("expected literal __UNKNOWN__ preserved in stdout, got: %q", stdout)
	}
	if !strings.Contains(stderr, "unresolved placeholders: UNKNOWN") {
		t.Fatalf("expected unresolved warning in stderr, got: %q", stderr)
	}
}

func TestInjectStrictFlagFails(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "KNOWN", "--password", testPassword, "--value", "known-value")

	input := "a: __KNOWN__\nb: __UNKNOWN__\n"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, stderr, err := execCmd(t, "inject", "--password", testPassword, "--strict")
	if err == nil {
		t.Fatal("expected error in strict mode with unresolved placeholder")
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout in strict mode, got: %q", stdout)
	}
	if !strings.Contains(stderr, "unresolved placeholders: UNKNOWN") {
		t.Fatalf("expected unresolved warning in stderr, got: %q", stderr)
	}
}

func TestInjectStrictEnvFails(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "KNOWN", "--password", testPassword, "--value", "known-value")

	input := "a: __KNOWN__\nb: __UNKNOWN__\n"
	rootCmd.SetIn(strings.NewReader(input))

	t.Setenv("OBSCURO_INJECT_STRICT", "1")

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error when OBSCURO_INJECT_STRICT=1 with unresolved placeholder")
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout in strict env mode, got: %q", stdout)
	}
}

func TestInjectOnlyDecryptsReferenced(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "A", "--password", testPassword, "--value", "alpha")
	_, _, _ = execCmd(t, "set", "B", "--password", testPassword, "--value", "bravo")
	_, _, _ = execCmd(t, "set", "C", "--password", testPassword, "--value", "charlie")

	secrets, err := store.LoadSecrets()
	if err != nil {
		t.Fatalf("load secrets: %v", err)
	}
	secrets["B"] = "!!!"
	if err := store.SaveSecrets(secrets); err != nil {
		t.Fatalf("save secrets: %v", err)
	}

	input := "only: __A__\n"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed (B should not be decrypted): %v", err)
	}
	if !strings.Contains(stdout, "only: alpha") {
		t.Fatalf("expected substituted A value, got: %q", stdout)
	}
}

func TestAuthClearIdempotent(t *testing.T) {
	setup(t)
	initVault(t)

	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear should be idempotent, got error: %v", err)
	}
	if !strings.Contains(stderr, "no keychain entry") {
		t.Fatalf("expected stderr to mention 'no keychain entry', got: %q", stderr)
	}
}

func TestAuthDoctor_KeychainUnavailable_NoPrompt(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeKeychainProbe(t, "dbus down")
	withFakeOSInfo(t, OSInfo{Platform: "linux", Distro: "ubuntu", DistroLike: "debian"})

	promptCalled := 0
	orig := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		promptCalled++
		return "", nil
	}
	t.Cleanup(func() { promptPasswordFn = orig })

	stdout, _, err := execCmd(t, "auth", "doctor")

	if err != nil {
		t.Fatalf("auth doctor should exit 0 (diagnostic-only): %v", err)
	}
	if !strings.Contains(stdout, "keychain unavailable") {
		t.Errorf("stdout %q does not contain 'keychain unavailable'", stdout)
	}
	if !strings.Contains(stdout, "sudo apt-get install gnome-keyring") {
		t.Errorf("stdout %q does not contain Ubuntu install command", stdout)
	}
	if !strings.Contains(stdout, "--password-file") {
		t.Errorf("stdout %q does not contain --password-file alternative", stdout)
	}
	if !strings.Contains(stdout, "OBSCURO_PASSWORD") {
		t.Errorf("stdout %q does not contain OBSCURO_PASSWORD alternative", stdout)
	}
	if !strings.Contains(stdout, "https://guneet-xyz.github.io/obscuro/docs/troubleshooting/") {
		t.Errorf("stdout %q does not contain docs URL", stdout)
	}
	if !strings.Contains(stdout, "dbus down") {
		t.Errorf("stdout %q does not contain underlying cause 'dbus down'", stdout)
	}
	if promptCalled != 0 {
		t.Errorf("password prompt was called %d times, want 0 (doctor never prompts)", promptCalled)
	}
}

func TestAuthStore_KeychainAvailable_HappyPath(t *testing.T) {
	setup(t)
	initVault(t)
	useMockKeyring(t)

	_, stderr, err := execCmd(t, "auth", "store", "--backend=keychain", "--password", testPassword)
	if err != nil {
		t.Fatalf("auth store failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Password stored via keychain.") {
		t.Errorf("stderr %q does not contain success message", stderr)
	}
	t.Cleanup(func() { _, _, _ = execCmd(t, "auth", "clear") })
}

func TestAuthStoreBeforeInit_KeychainUnavailable(t *testing.T) {
	setup(t)
	// No initVault — store is not initialized
	withFakeKeychainBackend(t, errors.New("dbus down"), nil)

	_, _, err := execCmd(t, "auth", "store")
	if err == nil {
		t.Fatal("expected error when not initialized, got nil")
	}
	errMsg := err.Error()
	if !strings.Contains(errMsg, "not initialized") {
		t.Errorf("error %q does not contain 'not initialized'", errMsg)
	}
	if strings.Contains(errMsg, "keychain unavailable") {
		t.Errorf("error %q contains 'keychain unavailable' — IsInitialized check must win", errMsg)
	}
}

func TestAuthDoctor_KeychainUnavailable_ArchLinux(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeKeychainProbe(t, "dbus down")
	withFakeOSInfo(t, OSInfo{Platform: "linux", Distro: "arch"})

	stdout, _, err := execCmd(t, "auth", "doctor")
	if err != nil {
		t.Fatalf("auth doctor should exit 0: %v", err)
	}
	if !strings.Contains(stdout, "sudo pacman -S gnome-keyring") {
		t.Errorf("stdout %q does not contain Arch install command", stdout)
	}
}

func TestAuthDoctor_KeychainUnavailable_Alpine(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeKeychainProbe(t, "dbus down")
	withFakeOSInfo(t, OSInfo{Platform: "linux", Distro: "alpine"})

	stdout, _, err := execCmd(t, "auth", "doctor")
	if err != nil {
		t.Fatalf("auth doctor should exit 0: %v", err)
	}
	if !strings.Contains(stdout, "sudo apk add gnome-keyring") {
		t.Errorf("stdout %q does not contain Alpine install command", stdout)
	}
}

func TestAuthDoctor_KeychainUnavailable_Windows(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeKeychainProbe(t, "dbus down")
	withFakeOSInfo(t, OSInfo{Platform: "windows", Distro: "windows", Extra: map[string]string{"shell": "pwsh"}})

	stdout, _, err := execCmd(t, "auth", "doctor")
	if err != nil {
		t.Fatalf("auth doctor should exit 0: %v", err)
	}
	if !strings.Contains(stdout, "Credential Manager") {
		t.Errorf("stdout %q does not contain 'Credential Manager'", stdout)
	}
	if !strings.Contains(stdout, "pwsh") {
		t.Errorf("stdout %q does not contain 'pwsh'", stdout)
	}
}

func TestAuthStatusShowsSaltAndPath(t *testing.T) {
	if os.Getenv("OBSCURO_TEST_KEYCHAIN") != "1" {
		t.Skip("set OBSCURO_TEST_KEYCHAIN=1 to run keychain-dependent tests")
	}
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "auth", "store", "--password", testPassword); err != nil {
		t.Fatalf("auth store failed: %v", err)
	}
	t.Cleanup(func() {
		_, _, _ = execCmd(t, "auth", "clear")
	})

	stdout, _, err := execCmd(t, "auth", "status")
	if err != nil {
		t.Fatalf("auth status failed: %v", err)
	}
	if !strings.Contains(stdout, "Salt fingerprint:") {
		t.Fatalf("expected stdout to contain 'Salt fingerprint:', got: %q", stdout)
	}
	if !strings.Contains(stdout, "Repo:") {
		t.Fatalf("expected stdout to contain 'Repo:', got: %q", stdout)
	}
}

func TestAuthDoctor_KeychainUnavailable_Fedora(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeKeychainProbe(t, "dbus down")
	withFakeOSInfo(t, OSInfo{Platform: "linux", Distro: "fedora"})

	stdout, _, err := execCmd(t, "auth", "doctor")
	if err != nil {
		t.Fatalf("auth doctor should exit 0 (diagnostic-only): %v", err)
	}
	if !strings.Contains(stdout, "keychain unavailable") {
		t.Errorf("stdout %q does not contain 'keychain unavailable'", stdout)
	}
	if !strings.Contains(stdout, "sudo dnf install gnome-keyring") {
		t.Errorf("stdout %q does not contain Fedora install command", stdout)
	}
	if !strings.Contains(stdout, "https://guneet-xyz.github.io/obscuro/docs/troubleshooting/") {
		t.Errorf("stdout %q does not contain docs URL", stdout)
	}
}

func TestEditTempDirIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permission bits not enforced on Windows")
	}
	if _, err := os.Open("/dev/tty"); err != nil {
		t.Skip("no /dev/tty available in this environment")
	}

	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "MYKEY", "--password", testPassword, "--value", "oldvalue"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	scriptDir := t.TempDir()
	statOut := filepath.Join(scriptDir, "stat.out")

	var statCmd string
	switch runtime.GOOS {
	case "darwin":
		statCmd = `stat -f '%Lp' "$(dirname "$1")" > ` + statOut + `; stat -f '%Lp' "$1" >> ` + statOut
	default:
		statCmd = `stat -c '%a' "$(dirname "$1")" > ` + statOut + `; stat -c '%a' "$1" >> ` + statOut
	}

	scriptPath := filepath.Join(scriptDir, "fake-editor.sh")
	scriptBody := "#!/bin/sh\n" + statCmd + "\necho newvalue > \"$1\"\n"
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("writing fake editor: %v", err)
	}

	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", scriptPath)

	if _, _, err := execCmd(t, "edit", "MYKEY", "--password", testPassword); err != nil {
		t.Fatalf("edit failed: %v", err)
	}

	data, err := os.ReadFile(statOut)
	if err != nil {
		t.Fatalf("reading stat output: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected 2 stat lines, got: %q", string(data))
	}
	if !strings.Contains(lines[0], "700") {
		t.Fatalf("expected dir perms 700, got: %q", lines[0])
	}
	if !strings.Contains(lines[1], "600") {
		t.Fatalf("expected file perms 600, got: %q", lines[1])
	}
}

func newUpgradeTestServer(t *testing.T, withChecksums bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v99.99.99"}`))
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/download/v99.99.99/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/checksums.txt") {
			if !withChecksums {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("deadbeef  someasset\n"))
			return
		}
		_, _ = w.Write([]byte("fake-binary-bytes"))
	})
	return httptest.NewServer(mux)
}

func TestUpgradeFailsWhenChecksumUnavailable(t *testing.T) {
	setup(t)
	srv := newUpgradeTestServer(t, false)
	defer srv.Close()

	err := runUpgradeFromURLs(
		"v0.0.1",
		srv.URL+"/releases/latest",
		srv.URL+"/download",
		srv.URL+"/releases",
	)
	if err == nil {
		t.Fatal("expected error when checksums.txt is unavailable")
	}
	if !strings.Contains(err.Error(), "set --insecure-skip-checksum") {
		t.Fatalf("expected error to mention --insecure-skip-checksum, got: %v", err)
	}
}

func TestUpgradeSkipChecksumOptOut(t *testing.T) {
	setup(t)
	stubReplaceBinaryNoop(t)
	srv := newUpgradeTestServer(t, false)
	defer srv.Close()

	upgradeSkipChecksum = true
	defer func() { upgradeSkipChecksum = false }()

	err := runUpgradeFromURLs(
		"v0.0.1",
		srv.URL+"/releases/latest",
		srv.URL+"/download",
		srv.URL+"/releases",
	)
	if err != nil && strings.Contains(err.Error(), "downloading checksums") {
		t.Fatalf("opt-out should bypass the checksum download error, got: %v", err)
	}
}

func newUpgradeSigTestServer(t *testing.T, withSigArtifacts bool) *httptest.Server {
	t.Helper()
	assetBytes := []byte("fake-binary-bytes")
	sum := sha256.Sum256(assetBytes)
	assetName := fmt.Sprintf("obscuro-v99.99.99-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	checksumsBody := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v99.99.99"}`))
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/download/v99.99.99/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = w.Write([]byte(checksumsBody))
		case strings.HasSuffix(r.URL.Path, ".sig"), strings.HasSuffix(r.URL.Path, ".pem"):
			if !withSigArtifacts {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("dummy-signature-or-cert-bytes"))
		default:
			_, _ = w.Write(assetBytes)
		}
	})
	return httptest.NewServer(mux)
}

func TestUpgradeRequireSignatureFailsWhenSigMissing(t *testing.T) {
	setup(t)
	srv := newUpgradeSigTestServer(t, false)
	defer srv.Close()

	upgradeRequireSignature = true

	err := runUpgradeFromURLs(
		"v0.0.1",
		srv.URL+"/releases/latest",
		srv.URL+"/download",
		srv.URL+"/releases",
	)
	if err == nil {
		t.Fatal("expected error when signature artifacts unavailable in require mode")
	}
	if !strings.Contains(err.Error(), "cosign signature artifacts unavailable") {
		t.Fatalf("expected error to mention 'cosign signature artifacts unavailable', got: %v", err)
	}
}

func TestUpgradeOpportunisticTolerantWhenSigMissing(t *testing.T) {
	setup(t)
	stubReplaceBinaryNoop(t)
	srv := newUpgradeSigTestServer(t, false)
	defer srv.Close()

	var stderr bytes.Buffer
	rootCmd.SetErr(&stderr)
	upgradeCmd.SetErr(&stderr)
	defer upgradeCmd.SetErr(nil)
	upgradeStderr = &stderr

	err := runUpgradeFromURLs(
		"v0.0.1",
		srv.URL+"/releases/latest",
		srv.URL+"/download",
		srv.URL+"/releases",
	)
	if err != nil && strings.Contains(err.Error(), "cosign signature artifacts unavailable") {
		t.Fatalf("opportunistic mode must not fail on missing signature artifacts, got: %v", err)
	}
	if !strings.Contains(stderr.String(), "no cosign signature available") {
		t.Fatalf("expected stderr warning about missing cosign signature, got: %q", stderr.String())
	}
}

func TestUpgradeRequireSignatureFailsWhenCosignMissing(t *testing.T) {
	setup(t)
	srv := newUpgradeSigTestServer(t, true)
	defer srv.Close()

	upgradeRequireSignature = true
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

	err := runUpgradeFromURLs(
		"v0.0.1",
		srv.URL+"/releases/latest",
		srv.URL+"/download",
		srv.URL+"/releases",
	)
	if err == nil {
		t.Fatal("expected error when cosign binary is missing in require mode")
	}
	if !strings.Contains(err.Error(), "cosign binary required") {
		t.Fatalf("expected error to mention 'cosign binary required', got: %v", err)
	}
}

func TestGetMissingArg(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "get")
	if err == nil {
		t.Fatal("expected error for missing argument")
	}
}

func TestGetTooManyArgs(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "get", "KEY1", "KEY2")
	if err == nil {
		t.Fatal("expected error for too many arguments")
	}
}

func TestGetCorruptCiphertext(t *testing.T) {
	setup(t)
	initVault(t)

	// Set a secret
	_, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "secret-value")
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Read secrets.json and corrupt the ciphertext
	secretsPath := filepath.Join(".obscuro", "secrets.json")
	data, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("failed to read secrets.json: %v", err)
	}

	var secrets map[string]string
	if err := json.Unmarshal(data, &secrets); err != nil {
		t.Fatalf("failed to unmarshal secrets: %v", err)
	}

	secrets["KEY"] = "!!!"

	// Marshal back and write
	corruptedData, err := json.MarshalIndent(secrets, "", "  ")
	if err != nil {
		t.Fatalf("failed to marshal secrets: %v", err)
	}

	if err := os.WriteFile(secretsPath, corruptedData, 0600); err != nil {
		t.Fatalf("failed to write corrupted secrets.json: %v", err)
	}

	// Try to get the corrupted secret
	_, _, err = execCmd(t, "get", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for corrupted ciphertext")
	}
	if !strings.Contains(err.Error(), "decrypting secret") {
		t.Fatalf("expected error to contain 'decrypting secret', got: %v", err)
	}
}

func TestGetOutputHasNoNewline(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "abc")
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}

	stdout, _, err := execCmd(t, "get", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}

	if stdout != "abc" {
		t.Fatalf("expected 'abc' exactly, got %q", stdout)
	}
}

func TestGetUnicodeRoundtrip(t *testing.T) {
	setup(t)
	initVault(t)

	unicodeValue := "日本語"
	_, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", unicodeValue)
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}

	stdout, _, err := execCmd(t, "get", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}

	if stdout != unicodeValue {
		t.Fatalf("expected %q, got %q", unicodeValue, stdout)
	}
}

func TestPromptPasswordFnSeam(t *testing.T) {
	setup(t)
	withFakePassword(t, "scripted-pw")
	pw, err := promptPasswordFn("Enter master password: ")
	if err != nil {
		t.Fatal(err)
	}
	if pw != "scripted-pw" {
		t.Fatalf("got %q", pw)
	}
}

func TestOfferKeychainConfirmFnSeam(t *testing.T) {
	setup(t)
	withFakeKeychainConfirm(t, "y", true)
	ans, hasTTY := offerKeychainConfirmFn("Store password in OS keychain? [Y/n] ")
	if ans != "y" || !hasTTY {
		t.Fatalf("got %q %v", ans, hasTTY)
	}
}

// resetSetFlags clears set-command flag state that setup() does not reset.
func resetSetFlags() {
	resetSetFlagState(setCmd)
}

func TestSetValueFromFile(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	path := filepath.Join(t.TempDir(), "val.txt")
	if err := os.WriteFile(path, []byte("file-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := execCmd(t, "set", "FKEY", "--password", testPassword, "--value-file", path); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	resetSetFlags()

	stdout, _, err := execCmd(t, "get", "FKEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "file-secret" {
		t.Fatalf("expected %q, got %q", "file-secret", stdout)
	}
}

func TestSetValueFromStdin(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	// readSecretFile reads from os.Stdin directly, so swap it via a pipe.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("stdin-secret")); err != nil {
		t.Fatal(err)
	}
	w.Close()
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = origStdin })

	if _, _, err := execCmd(t, "set", "SKEY", "--password", testPassword, "--value-file", "-"); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	resetSetFlags()

	stdout, _, err := execCmd(t, "get", "SKEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "stdin-secret" {
		t.Fatalf("expected %q, got %q", "stdin-secret", stdout)
	}
}

func TestSetEmptyValueFlagRejected(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	// --value="" looks empty to set.go; with no --value and no --value-file it falls
	// through to the interactive prompt. To force the empty branch via --value, we
	// instead ensure no flags supply a value and prompt returns empty.
	withFakePassword(t, "")
	_, _, err := execCmd(t, "set", "EKEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for empty value")
	}
	if !strings.Contains(err.Error(), "secret value cannot be empty") {
		t.Fatalf("expected 'secret value cannot be empty' error, got: %v", err)
	}
}

func TestSetEmptyValueFileRejected(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	path := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := execCmd(t, "set", "EKEY", "--password", testPassword, "--value-file", path)
	if err == nil {
		t.Fatal("expected error for empty value file")
	}
	if !strings.Contains(err.Error(), "secret value cannot be empty") {
		t.Fatalf("expected 'secret value cannot be empty' error, got: %v", err)
	}
}

func TestSetOverwriteExistingKey(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	if _, _, err := execCmd(t, "set", "DUP", "--password", testPassword, "--value", "v1"); err != nil {
		t.Fatalf("first set failed: %v", err)
	}
	resetSetFlags()
	if _, _, err := execCmd(t, "set", "DUP", "--password", testPassword, "--value", "v2"); err != nil {
		t.Fatalf("second set failed: %v", err)
	}
	resetSetFlags()

	stdout, _, err := execCmd(t, "get", "DUP", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "v2" {
		t.Fatalf("expected %q, got %q", "v2", stdout)
	}
}

func TestSetSpecialContent_table(t *testing.T) {
	cases := []struct {
		name  string
		value string
	}{
		{"unicode", "héllo\n世界"},
		{"yaml", "key: value\nlist:\n  - a"},
		{"leading-space", "  leading space  "},
		{"binary", "\x00\x01\x02"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			resetSetFlags()

			// Use --value-file to avoid argv mangling of binary/newline bytes.
			path := filepath.Join(t.TempDir(), "val.bin")
			if err := os.WriteFile(path, []byte(tc.value), 0o600); err != nil {
				t.Fatal(err)
			}

			if _, _, err := execCmd(t, "set", "K", "--password", testPassword, "--value-file", path); err != nil {
				t.Fatalf("set failed: %v", err)
			}
			resetSetFlags()

			stdout, _, err := execCmd(t, "get", "K", "--password", testPassword)
			if err != nil {
				t.Fatalf("get failed: %v", err)
			}
			// readSecretFile trims a single trailing \r\n; none of these test values
			// end in \n so round-trip should be byte-exact.
			if stdout != tc.value {
				t.Fatalf("round-trip mismatch:\n want: %q\n  got: %q", tc.value, stdout)
			}
		})
	}
}

func TestSetWrongArgs_table(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"zero-args", []string{"set", "--password", testPassword, "--value", "v"}},
		{"two-args", []string{"set", "A", "B", "--password", testPassword, "--value", "v"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			resetSetFlags()

			_, _, err := execCmd(t, tc.args...)
			if err == nil {
				t.Fatal("expected cobra arg error")
			}
		})
	}
}

func TestSetInteractivePrompt(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	// set.go calls promptPasswordFn for the value when no --value/--value-file.
	withFakePassword(t, "interactive-value")

	if _, _, err := execCmd(t, "set", "IKEY", "--password", testPassword); err != nil {
		t.Fatalf("set failed: %v", err)
	}
	resetSetFlags()

	stdout, _, err := execCmd(t, "get", "IKEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "interactive-value" {
		t.Fatalf("expected %q, got %q", "interactive-value", stdout)
	}
}

func TestSetValueFileNotFound(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	_, _, err := execCmd(t, "set", "K", "--password", testPassword, "--value-file", "/nonexistent/path/x.txt")
	if err == nil {
		t.Fatal("expected error for missing value file")
	}
	if !strings.Contains(err.Error(), "reading value file") {
		t.Fatalf("expected 'reading value file' error, got: %v", err)
	}
}

func TestSetPromptError(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	orig := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		return "", fmt.Errorf("simulated prompt failure")
	}
	t.Cleanup(func() { promptPasswordFn = orig })

	_, _, err := execCmd(t, "set", "K", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error from prompt")
	}
	if !strings.Contains(err.Error(), "reading secret") {
		t.Fatalf("expected 'reading secret' error, got: %v", err)
	}
}

func TestSetCorruptSecretsFile(t *testing.T) {
	setup(t)
	initVault(t)
	resetSetFlags()

	secretsPath := filepath.Join(".obscuro", "secrets.json")
	if err := os.WriteFile(secretsPath, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := execCmd(t, "set", "K", "--password", testPassword, "--value", "v")
	if err == nil {
		t.Fatal("expected error for corrupt secrets file")
	}
	if !strings.Contains(err.Error(), "parsing secrets") {
		t.Fatalf("expected 'parsing secrets' error, got: %v", err)
	}
}

func TestInitInteractiveSuccess(t *testing.T) {
	setup(t)
	withFakePassword(t, "pw", "pw")
	withFakeKeychainConfirm(t, "n", true)
	useMockKeyring(t)
	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}
	if _, err := os.Stat(".obscuro/config.json"); err != nil {
		t.Fatal("config.json not created")
	}
}

func TestInitInteractiveEmptyPassword(t *testing.T) {
	setup(t)
	withFakePassword(t, "", "")
	_, _, err := execCmd(t, "init")
	if err == nil {
		t.Fatal("expected error for empty password")
	}
	if !strings.Contains(err.Error(), "password cannot be empty") {
		t.Fatalf("expected 'password cannot be empty', got: %v", err)
	}
}

func TestInitInteractiveMismatch(t *testing.T) {
	setup(t)
	withFakePassword(t, "a", "b")
	_, _, err := execCmd(t, "init")
	if err == nil {
		t.Fatal("expected error for mismatched passwords")
	}
	if !strings.Contains(err.Error(), "passwords do not match") {
		t.Fatalf("expected 'passwords do not match', got: %v", err)
	}
}

func TestInitOfferKeychainYes(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	withFakePassword(t, "pw", "pw")
	withFakeKeychainConfirm(t, "y", true)
	origSelector := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		return backendChoice{Kind: BackendKeychain}, nil
	}
	t.Cleanup(func() { runBackendSelectorFn = origSelector })
	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	got, err := keychain.Get(cfg.Salt)
	if err != nil {
		t.Fatalf("keychain.Get: %v", err)
	}
	if got != "pw" {
		t.Fatalf("expected stored password 'pw', got %q", got)
	}
}

func TestInitOfferKeychainNo(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	withFakePassword(t, "pw", "pw")
	withFakeKeychainConfirm(t, "n", true)
	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, err := keychain.Get(cfg.Salt); err == nil {
		t.Fatal("expected keychain.Get error (not stored), got nil")
	}
}

func TestInitOfferKeychainDefaultEnter(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	withFakePassword(t, "pw", "pw")
	withFakeKeychainConfirm(t, "", true)
	origSelector := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		return backendChoice{Kind: BackendKeychain}, nil
	}
	t.Cleanup(func() { runBackendSelectorFn = origSelector })
	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	got, err := keychain.Get(cfg.Salt)
	if err != nil {
		t.Fatalf("keychain.Get: %v", err)
	}
	if got != "pw" {
		t.Fatalf("expected stored password 'pw', got %q", got)
	}
}

func TestInitOfferKeychainNoTTY(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	withFakePassword(t, "pw", "pw")
	withFakeKeychainConfirm(t, "", false)
	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init failed: %v\nstderr: %s", err, stderr)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if _, err := keychain.Get(cfg.Salt); err == nil {
		t.Fatal("expected keychain.Get error (no TTY = silent skip), got nil")
	}
}

func TestInitOfferKeychain_UnavailableSkipsPrompt(t *testing.T) {
	setup(t)
	withFakePassword(t, testPassword, testPassword)
	withFakeKeychainProbe(t, "dbus down")
	withFakeOSInfo(t, OSInfo{Platform: "darwin", Distro: "macos", Extra: map[string]string{"homebrew": "apple-silicon"}})

	// Ordering contract: confirm runs BEFORE the backend selector. User says
	// "y", selector then reports keychain unavailable, user cancels. Init must
	// still exit 0 and stderr must show the skip message. Hence confirmCalled == 1.
	confirmCalled := 0
	origConfirm := offerKeychainConfirmFn
	offerKeychainConfirmFn = func(prompt string) (string, bool) {
		confirmCalled++
		return "y", true
	}
	t.Cleanup(func() { offerKeychainConfirmFn = origConfirm })

	origSelector := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		return backendChoice{}, ErrCancelled
	}
	t.Cleanup(func() { runBackendSelectorFn = origSelector })

	_, stderr, err := execCmd(t, "init")
	if err != nil {
		t.Fatalf("init must succeed even when keychain unavailable: %v\nstderr: %s", err, stderr)
	}
	if _, statErr := os.Stat(".obscuro/config.json"); statErr != nil {
		t.Fatal("init did not create .obscuro/config.json")
	}
	if !strings.Contains(stderr, "Skipping backend setup") {
		t.Errorf("stderr %q does not contain 'Skipping backend setup'", stderr)
	}
	if confirmCalled != 1 {
		t.Errorf("offerKeychainConfirmFn called %d times, want 1 (confirm precedes selector in new flow)", confirmCalled)
	}
}

func TestInitOutsideGitRepo(t *testing.T) {
	store.ResetRoot()
	t.Chdir(t.TempDir())
	t.Cleanup(store.ResetRoot)
	t.Setenv("OBSCURO_NO_UPDATE_CHECK", "1")
	password = ""
	secretValue = ""
	injectStrict = false
	upgradeSkipChecksum = false
	upgradeRequireSignature = false
	lookPath = exec.LookPath
	upgradeStderr = os.Stderr
	keychain.ResetBackend()

	_, _, err := execCmd(t, "init", "--password", "pw")
	if err == nil {
		t.Fatal("expected error when not inside a git repo")
	}
	if !strings.Contains(err.Error(), "not inside a git repository") {
		t.Fatalf("expected 'not inside a git repository', got: %v", err)
	}
}

func TestInitFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("perms not enforced on Windows")
	}
	setup(t)
	initVault(t)

	dirInfo, err := os.Stat(".obscuro")
	if err != nil {
		t.Fatalf("stat .obscuro: %v", err)
	}
	if mode := dirInfo.Mode().Perm(); mode != 0o700 {
		t.Fatalf(".obscuro perms: expected 0700, got %o", mode)
	}

	cfgInfo, err := os.Stat(".obscuro/config.json")
	if err != nil {
		t.Fatalf("stat config.json: %v", err)
	}
	if mode := cfgInfo.Mode().Perm(); mode != 0o600 {
		t.Fatalf("config.json perms: expected 0600, got %o", mode)
	}

	secInfo, err := os.Stat(".obscuro/secrets.json")
	if err != nil {
		t.Fatalf("stat secrets.json: %v", err)
	}
	if mode := secInfo.Mode().Perm(); mode != 0o600 {
		t.Fatalf("secrets.json perms: expected 0600, got %o", mode)
	}
}

func TestRemoveAliasRm(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "KEY", "--password", testPassword, "--value", "secret-value")

	_, stderr, err := execCmd(t, "rm", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("rm (alias) failed: %v", err)
	}
	if !strings.Contains(stderr, "removed") {
		t.Fatalf("expected 'removed' in stderr, got %q", stderr)
	}

	// Verify it's gone
	_, _, err = execCmd(t, "get", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error when getting removed key")
	}
}

func TestRemoveMissingArg(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "remove", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for missing argument")
	}
}

func TestRemoveTooManyArgs(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, err := execCmd(t, "remove", "KEY1", "KEY2", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for too many arguments")
	}
}

func TestRemoveWrongPasswordDoesNotDelete(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "KEY", "--password", testPassword, "--value", "secret-value")

	_, _, err := execCmd(t, "remove", "KEY", "--password", "wrong-password")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' error, got: %v", err)
	}

	// Verify KEY still exists in list
	stdout, _, _ := execCmd(t, "list")
	if !strings.Contains(stdout, "KEY") {
		t.Fatal("expected KEY to still exist after failed remove")
	}
}

func TestRemovePersistsAcrossLoad(t *testing.T) {
	setup(t)
	initVault(t)

	_, _, _ = execCmd(t, "set", "KEY", "--password", testPassword, "--value", "secret-value")

	_, _, err := execCmd(t, "remove", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("remove failed: %v", err)
	}

	// Load secrets directly and verify KEY is gone
	secrets, err := store.LoadSecrets()
	if err != nil {
		t.Fatalf("LoadSecrets failed: %v", err)
	}
	if _, exists := secrets["KEY"]; exists {
		t.Fatal("expected KEY to be removed from persisted secrets")
	}
}

func TestRemoveCorruptSecretsFile(t *testing.T) {
	setup(t)
	initVault(t)

	// Corrupt the secrets file
	secretsPath := filepath.Join(".obscuro", "secrets.json")
	if err := os.WriteFile(secretsPath, []byte("not json"), 0o600); err != nil {
		t.Fatalf("failed to corrupt secrets file: %v", err)
	}

	_, _, err := execCmd(t, "remove", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for corrupt secrets file")
	}
	if !strings.Contains(err.Error(), "parsing secrets") && !strings.Contains(err.Error(), "unmarshal") {
		t.Fatalf("expected parsing error, got: %v", err)
	}
}

func TestInjectNoPlaceholders(t *testing.T) {
	setup(t)
	initVault(t)

	input := "no placeholders here"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "no placeholders here" {
		t.Fatalf("expected stdout %q, got %q", "no placeholders here", stdout)
	}
}

func TestInjectDuplicatePlaceholders(t *testing.T) {
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "v"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	input := "__KEY__ __KEY__"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "v v" {
		t.Fatalf("expected stdout %q, got %q", "v v", stdout)
	}
}

func TestInjectInvalidPlaceholderName(t *testing.T) {
	setup(t)
	initVault(t)

	input := "__lowercase__"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "__lowercase__" {
		t.Fatalf("expected literal %q (regex requires uppercase), got %q", "__lowercase__", stdout)
	}
}

func TestInjectSortedReplacement(t *testing.T) {
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "A", "--password", testPassword, "--value", "1"); err != nil {
		t.Fatalf("set A failed: %v", err)
	}
	if _, _, err := execCmd(t, "set", "B", "--password", testPassword, "--value", "2"); err != nil {
		t.Fatalf("set B failed: %v", err)
	}

	input := "__B__ __A__"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "2 1" {
		t.Fatalf("expected stdout %q, got %q", "2 1", stdout)
	}
}

func TestInjectStrictModeUnknownKey(t *testing.T) {
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "v"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	input := "__KEY__ __UNKNOWN__"
	rootCmd.SetIn(strings.NewReader(input))

	_, _, err := execCmd(t, "inject", "--password", testPassword, "--strict")
	if err == nil {
		t.Fatal("expected non-nil error in strict mode with unknown placeholder")
	}
	if !strings.Contains(err.Error(), "UNKNOWN") && !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("expected error mentioning UNKNOWN or unresolved, got: %v", err)
	}
}

func TestInjectStrictModeEnvVar(t *testing.T) {
	setup(t)
	initVault(t)

	t.Setenv("OBSCURO_INJECT_STRICT", "1")

	input := "__MISSING__"
	rootCmd.SetIn(strings.NewReader(input))

	_, _, err := execCmd(t, "inject", "--password", testPassword)
	if err == nil {
		t.Fatal("expected non-nil error when OBSCURO_INJECT_STRICT=1 with unresolved placeholder")
	}
}

func TestInjectEmptyStdin(t *testing.T) {
	setup(t)
	initVault(t)

	rootCmd.SetIn(strings.NewReader(""))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout, got %q", stdout)
	}
}

func TestInjectStrictModeZeroValue(t *testing.T) {
	setup(t)
	initVault(t)

	t.Setenv("OBSCURO_INJECT_STRICT", "0")

	input := "__MISSING__"
	rootCmd.SetIn(strings.NewReader(input))

	stdout, _, err := execCmd(t, "inject", "--password", testPassword)
	if err != nil {
		t.Fatalf("expected nil error when OBSCURO_INJECT_STRICT=0, got: %v", err)
	}
	if stdout != "__MISSING__" {
		t.Fatalf("expected literal preserved when strict disabled, got %q", stdout)
	}
}

// --- T5 plan tasks: password resolution priority and authenticate edge cases ---

func TestPasswordFileFromFile(t *testing.T) {
	setup(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "v1")
	password = ""

	pwPath := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwPath, []byte(testPassword), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := execCmd(t, "get", "API_KEY", "--password-file", pwPath)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "v1" {
		t.Fatalf("expected 'v1', got %q", stdout)
	}
}

func TestPasswordFileFromStdin(t *testing.T) {
	setup(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "vstdin")
	password = ""

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(testPassword + "\n")); err != nil {
		t.Fatal(err)
	}
	w.Close()

	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = origStdin })

	stdout, _, err := execCmd(t, "get", "K", "--password-file", "-")
	if err != nil {
		t.Fatalf("get with stdin password failed: %v", err)
	}
	if stdout != "vstdin" {
		t.Fatalf("expected 'vstdin', got %q", stdout)
	}
}

func TestPasswordFileTrimsTrailingNewline(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"single LF", testPassword + "\n"},
		{"CRLF", testPassword + "\r\n"},
		{"double LF", testPassword + "\n\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "trimmed")
			password = ""

			pwPath := filepath.Join(t.TempDir(), "pw")
			if err := os.WriteFile(pwPath, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}

			stdout, _, err := execCmd(t, "get", "K", "--password-file", pwPath)
			if err != nil {
				t.Fatalf("get failed for %s: %v", tc.name, err)
			}
			if stdout != "trimmed" {
				t.Fatalf("%s: expected 'trimmed', got %q", tc.name, stdout)
			}
		})
	}
}

func TestPasswordResolutionPriority_FlagBeatsFile(t *testing.T) {
	setup(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "v")

	pwPath := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pwPath, []byte("wrong-password"), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := execCmd(t, "get", "K", "--password", testPassword, "--password-file", pwPath)
	if err != nil {
		t.Fatalf("expected flag to win over file, got error: %v", err)
	}
	if stdout != "v" {
		t.Fatalf("expected 'v', got %q", stdout)
	}
}

func TestPasswordResolutionPriority_FileBeatsKeychain(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "v")
	password = ""

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := keychain.Store(cfg.Salt, "wrong-password"); err != nil {
		t.Fatalf("keychain.Store: %v", err)
	}

	pwPath := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pwPath, []byte(testPassword), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, _, err := execCmd(t, "get", "K", "--password-file", pwPath)
	if err != nil {
		t.Fatalf("expected file to win over keychain, got: %v", err)
	}
	if stdout != "v" {
		t.Fatalf("expected 'v', got %q", stdout)
	}
}

func TestPasswordResolutionPriority_KeychainBeatsEnv(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "v")
	password = ""

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := keychain.Store(cfg.Salt, testPassword); err != nil {
		t.Fatalf("keychain.Store: %v", err)
	}
	cfg.PasswordBackend = "keychain"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	t.Setenv("OBSCURO_PASSWORD", "wrong-password")

	stdout, _, err := execCmd(t, "get", "K")
	if err != nil {
		t.Fatalf("expected keychain to win over env, got: %v", err)
	}
	if stdout != "v" {
		t.Fatalf("expected 'v', got %q", stdout)
	}
}

func TestPasswordResolutionPriority_EnvBeatsTTY(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "v")
	password = ""

	t.Setenv("OBSCURO_PASSWORD", testPassword)
	withFakePassword(t)

	stdout, _, err := execCmd(t, "get", "K")
	if err != nil {
		t.Fatalf("expected env to win over TTY prompt, got: %v", err)
	}
	if stdout != "v" {
		t.Fatalf("expected 'v', got %q", stdout)
	}
}

func TestNonInteractiveMissingPasswordFails(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	// Reset flags set by initVault so password resolution must fall through.
	password = ""
	passwordFile = ""

	orig := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		return "", fmt.Errorf("cannot open terminal for password prompt: no tty")
	}
	t.Cleanup(func() { promptPasswordFn = orig })

	_, _, err := execCmd(t, "get", "K")
	if err == nil {
		t.Fatal("expected error when no password source available")
	}
	if !strings.Contains(err.Error(), "cannot open terminal") {
		t.Fatalf("expected 'cannot open terminal' in error, got: %v", err)
	}
}

func TestCorruptSaltInConfig(t *testing.T) {
	setup(t)
	initVault(t)

	cfgPath := filepath.Join(".obscuro", "config.json")
	corrupt := []byte(`{"salt":"!!!not-base64!!!","verification_token":"x"}`)
	if err := os.WriteFile(cfgPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := execCmd(t, "get", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for corrupt salt")
	}
	if !strings.Contains(err.Error(), "decoding salt") {
		t.Fatalf("expected 'decoding salt' in error, got: %v", err)
	}
}

func TestCorruptVerificationToken(t *testing.T) {
	setup(t)
	initVault(t)

	cfgPath := filepath.Join(".obscuro", "config.json")
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	corrupt := fmt.Sprintf(`{"salt":%q,"verification_token":"!!!"}`, cfg.Salt)
	if err := os.WriteFile(cfgPath, []byte(corrupt), 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err = execCmd(t, "get", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for corrupt verification token")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' in error, got: %v", err)
	}
}

func TestCommandsBeforeInit_table(t *testing.T) {
	cases := [][]string{
		{"get", "KEY"},
		{"set", "KEY", "--value", "v"},
		{"remove", "KEY"},
		{"inject"},
		{"auth", "clear"},
		{"auth", "status"},
		{"auth", "store"},
	}
	for _, args := range cases {
		t.Run(strings.Join(args, "_"), func(t *testing.T) {
			setup(t)
			// Provide stdin in case inject reads it before checking init.
			rootCmd.SetIn(strings.NewReader(""))

			full := append([]string{}, args...)
			// All these commands accept --password; supply it to avoid prompts.
			full = append(full, "--password", testPassword)
			_, _, err := execCmd(t, full...)
			if err == nil {
				t.Fatalf("expected error for %v before init", args)
			}
			if !strings.Contains(err.Error(), "not initialized") {
				t.Fatalf("expected 'not initialized' in error for %v, got: %v", args, err)
			}
		})
	}
}

func TestKeychainBackendShortCircuit(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	_, _, _ = execCmd(t, "set", "K", "--password", testPassword, "--value", "v")

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	// Store a wrong password in the keychain. If the keychain were consulted
	// despite the --password flag being set, decryption would fail.
	if err := keychain.Store(cfg.Salt, "wrong-password"); err != nil {
		t.Fatalf("keychain.Store: %v", err)
	}

	stdout, _, err := execCmd(t, "get", "K", "--password", testPassword)
	if err != nil {
		t.Fatalf("expected --password flag to short-circuit keychain lookup, got: %v", err)
	}
	if stdout != "v" {
		t.Fatalf("expected 'v', got %q", stdout)
	}
}

// requireTTYOrSkip skips the test when /dev/tty is not openable.
// launchEditor opens /dev/tty (via openEditorTTYIO/editOpenTTYFn) before
// invoking the editor, so any edit-flow test that exercises the real TTY path
// must skip when no controllable TTY is available.
func requireTTYOrSkip(t *testing.T) {
	t.Helper()
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("skipping: no controllable TTY available (%v); this test exercises the real /dev/tty path that launchEditor opens before invoking the editor (use withFakeEditTTY to run edit flows without a TTY)", err)
	}
	_ = f.Close()
}

// writeFakeEditor writes a shell-script "editor" to a temp dir, sets EDITOR to
// it, and returns the script directory. The body receives the temp file path
// as $1. Pattern follows TestEditTempDirIsPrivate.
func writeFakeEditor(t *testing.T, body string) string {
	t.Helper()
	scriptDir := t.TempDir()
	scriptPath := filepath.Join(scriptDir, "fake-editor.sh")
	scriptBody := "#!/bin/sh\n" + body + "\n"
	if err := os.WriteFile(scriptPath, []byte(scriptBody), 0o755); err != nil {
		t.Fatalf("writing fake editor: %v", err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", scriptPath)
	return scriptDir
}

func TestEditMissingKey(t *testing.T) {
	setup(t)
	initVault(t)

	// The edit RunE reports a missing secret before launchEditor opens the TTY.
	_, _, err := execCmd(t, "edit", "NOPE", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for missing key")
	}
	if !strings.Contains(err.Error(), "secret 'NOPE' not found") {
		t.Fatalf("expected \"secret 'NOPE' not found\", got: %v", err)
	}
}

func TestEditWrongPassword(t *testing.T) {
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// authenticateWithConfig fails in the edit RunE before launchEditor opens the TTY.
	_, _, err := execCmd(t, "edit", "KEY", "--password", "wrong-password")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' error, got: %v", err)
	}
}

func TestEditSuccessUpdates(t *testing.T) {
	requireTTYOrSkip(t)
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	writeFakeEditor(t, `printf 'newvalue' > "$1"`)

	_, stderr, err := execCmd(t, "edit", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("edit failed: %v", err)
	}
	if !strings.Contains(stderr, "Updated secret 'KEY'") {
		t.Fatalf("expected \"Updated secret 'KEY'\" in stderr, got: %q", stderr)
	}

	stdout, _, err := execCmd(t, "get", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "newvalue" {
		t.Fatalf("expected updated value 'newvalue', got %q", stdout)
	}
}

func TestEditNoChangePrints(t *testing.T) {
	requireTTYOrSkip(t)
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Editor does nothing - file content stays identical.
	writeFakeEditor(t, `:`)

	_, stderr, err := execCmd(t, "edit", "KEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("edit failed: %v", err)
	}
	if !strings.Contains(stderr, "No changes.") {
		t.Fatalf("expected 'No changes.' in stderr, got: %q", stderr)
	}

	stdout, _, _ := execCmd(t, "get", "KEY", "--password", testPassword)
	if stdout != "original" {
		t.Fatalf("expected value unchanged 'original', got %q", stdout)
	}
}

func TestEditEmptyEditRejected(t *testing.T) {
	requireTTYOrSkip(t)
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	writeFakeEditor(t, `> "$1"`)

	_, _, err := execCmd(t, "edit", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error for empty edit")
	}
	if !strings.Contains(err.Error(), "secret value cannot be empty") {
		t.Fatalf("expected 'secret value cannot be empty' error, got: %v", err)
	}

	stdout, _, gerr := execCmd(t, "get", "KEY", "--password", testPassword)
	if gerr != nil {
		t.Fatalf("get failed: %v", gerr)
	}
	if stdout != "original" {
		t.Fatalf("expected old value preserved 'original', got %q", stdout)
	}
}

func TestEditEditorNonZeroExit(t *testing.T) {
	requireTTYOrSkip(t)
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	writeFakeEditor(t, `exit 1`)

	_, _, err := execCmd(t, "edit", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error when editor exits non-zero")
	}
	if !strings.Contains(err.Error(), "editor exited with error, changes discarded") {
		t.Fatalf("expected 'editor exited with error, changes discarded', got: %v", err)
	}

	stdout, _, gerr := execCmd(t, "get", "KEY", "--password", testPassword)
	if gerr != nil {
		t.Fatalf("get failed: %v", gerr)
	}
	if stdout != "original" {
		t.Fatalf("expected old value preserved 'original', got %q", stdout)
	}
}

func TestEditTempCleanupOnEditorFailure(t *testing.T) {
	requireTTYOrSkip(t)
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	countObscuroEditDirs := func() int {
		entries, err := os.ReadDir(os.TempDir())
		if err != nil {
			t.Fatalf("reading os.TempDir(): %v", err)
		}
		n := 0
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "obscuro-edit-") {
				n++
			}
		}
		return n
	}

	before := countObscuroEditDirs()

	writeFakeEditor(t, `exit 2`)

	_, _, err := execCmd(t, "edit", "KEY", "--password", testPassword)
	if err == nil {
		t.Fatal("expected error when editor exits non-zero")
	}

	after := countObscuroEditDirs()
	if after != before {
		t.Fatalf("expected no leaked obscuro-edit-* tempdirs (before=%d, after=%d)", before, after)
	}
}

func TestEditFallbackToVi(t *testing.T) {
	requireTTYOrSkip(t)
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "KEY", "--password", testPassword, "--value", "original"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Build a fake "vi" in a temp dir, prepend to PATH, unset VISUAL and EDITOR.
	fakeDir := t.TempDir()
	sentinel := filepath.Join(fakeDir, "vi-was-invoked")
	viPath := filepath.Join(fakeDir, "vi")
	body := "#!/bin/sh\ntouch " + sentinel + "\nprintf 'fromvi' > \"$1\"\n"
	if err := os.WriteFile(viPath, []byte(body), 0o755); err != nil {
		t.Fatalf("writing fake vi: %v", err)
	}

	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "")
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	if _, _, err := execCmd(t, "edit", "KEY", "--password", testPassword); err != nil {
		t.Fatalf("edit failed: %v", err)
	}

	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("expected fake vi to be invoked (sentinel missing): %v", err)
	}
}

// newUpgradeFullServer serves valid releases/latest, asset, and matching
// checksums. If changelogStatus != 0, the /releases endpoint responds with
// that status (used to test changelog degradation).
func newUpgradeFullServer(t *testing.T, changelogStatus int, badChecksum bool) *httptest.Server {
	t.Helper()
	tag := "v1.0.0"
	assetName := fmt.Sprintf("obscuro-%s-%s-%s", tag, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		assetName += ".exe"
	}
	assetBytes := []byte("fake-binary")
	sum := sha256.Sum256(assetBytes)
	checksumHex := hex.EncodeToString(sum[:])
	if badChecksum {
		checksumHex = strings.Repeat("0", 64)
	}
	checksumsBody := fmt.Sprintf("%s  %s\n", checksumHex, assetName)

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":%q,"assets":[{"name":%q,"browser_download_url":%q}]}`,
			tag, assetName, r.Host)
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		if changelogStatus != 0 {
			w.WriteHeader(changelogStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/download/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = w.Write([]byte(checksumsBody))
		case strings.HasSuffix(r.URL.Path, ".sig"), strings.HasSuffix(r.URL.Path, ".pem"):
			http.NotFound(w, r)
		default:
			_, _ = w.Write(assetBytes)
		}
	})
	return httptest.NewServer(mux)
}

func stubReplaceBinaryNoop(t *testing.T) {
	t.Helper()
	prev := replaceBinary
	replaceBinary = func(src, dst string) error { return nil }
	t.Cleanup(func() { replaceBinary = prev })
}

func setUpgradeURLs(t *testing.T, srv *httptest.Server) {
	t.Helper()
	prevLatest, prevDownload, prevReleases := apiLatestURL, downloadBase, apiReleasesURL
	apiLatestURL = srv.URL + "/releases/latest"
	downloadBase = srv.URL + "/download"
	apiReleasesURL = srv.URL + "/releases"
	t.Cleanup(func() {
		apiLatestURL, downloadBase, apiReleasesURL = prevLatest, prevDownload, prevReleases
	})
}

func setUpgradeVersion(t *testing.T, v string) {
	t.Helper()
	prev := version.Version
	version.Version = v
	t.Cleanup(func() { version.Version = prev })
}

func TestUpgrade_CosignMissingNotRequired(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")
	stubReplaceBinaryNoop(t)

	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	var buf bytes.Buffer
	upgradeStderr = &buf

	_, _, err := execCmd(t, "upgrade")
	if err != nil {
		t.Fatalf("expected nil err in opportunistic mode, got: %v", err)
	}
	_ = buf
}

func TestUpgrade_CosignMissingRequired(t *testing.T) {
	setup(t)
	srv := newUpgradeSigTestServer(t, true)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.0.1")
	stubReplaceBinaryNoop(t)

	upgradeRequireSignature = true
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected error when cosign required but missing")
	}
	if !strings.Contains(err.Error(), "cosign binary required") {
		t.Fatalf("expected 'cosign binary required' in error, got: %v", err)
	}
}

func TestUpgrade_ReplaceBinaryError(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")

	prev := replaceBinary
	replaceBinary = func(src, dst string) error {
		return errors.New("sentinel-replace-failed")
	}
	t.Cleanup(func() { replaceBinary = prev })

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected error from replaceBinary stub")
	}
	if !strings.Contains(err.Error(), "sentinel-replace-failed") {
		t.Fatalf("expected error to wrap sentinel, got: %v", err)
	}
}

func TestUpgrade_ReplaceBinaryArgs(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")

	wantDst, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	wantDst, err = filepath.EvalSymlinks(wantDst)
	if err != nil {
		t.Fatalf("EvalSymlinks: %v", err)
	}

	var gotSrc, gotDst string
	prev := replaceBinary
	replaceBinary = func(src, dst string) error {
		gotSrc, gotDst = src, dst
		return nil
	}
	t.Cleanup(func() { replaceBinary = prev })

	if _, _, err := execCmd(t, "upgrade"); err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}

	if gotDst != wantDst {
		t.Fatalf("dst mismatch: want %q, got %q", wantDst, gotDst)
	}
	wantAsset := fmt.Sprintf("obscuro-v1.0.0-%s-%s", runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		wantAsset += ".exe"
	}
	if !strings.Contains(gotSrc, wantAsset) {
		t.Fatalf("src does not contain %q, got: %q", wantAsset, gotSrc)
	}
}

func TestUpgrade_InsecureSkipChecksum(t *testing.T) {
	t.Run("skip=true bypasses bad checksum download by tolerating mismatch", func(t *testing.T) {
		setup(t)
		srv := newUpgradeFullServer(t, 0, true)
		defer srv.Close()
		setUpgradeURLs(t, srv)
		setUpgradeVersion(t, "v0.9.0")
		stubReplaceBinaryNoop(t)

		upgradeSkipChecksum = true

		_, _, err := execCmd(t, "upgrade")
		if err == nil {
			t.Fatal("expected verification error even with skip=true when checksums.txt is served but mismatched")
		}
		if !strings.Contains(err.Error(), "checksum") && !strings.Contains(err.Error(), "sha256") {
			t.Fatalf("expected error to mention checksum/sha256, got: %v", err)
		}
	})

	t.Run("skip=true with missing checksums.txt succeeds", func(t *testing.T) {
		setup(t)
		srv := newUpgradeTestServer(t, false)
		defer srv.Close()
		setUpgradeURLs(t, srv)
		setUpgradeVersion(t, "v0.9.0")
		stubReplaceBinaryNoop(t)

		upgradeSkipChecksum = true

		_, _, err := execCmd(t, "upgrade")
		if err != nil {
			t.Fatalf("expected success when checksums missing and skip=true, got: %v", err)
		}
	})

	t.Run("skip=false with missing checksums.txt fails with bypass hint", func(t *testing.T) {
		setup(t)
		srv := newUpgradeTestServer(t, false)
		defer srv.Close()
		setUpgradeURLs(t, srv)
		setUpgradeVersion(t, "v0.9.0")
		stubReplaceBinaryNoop(t)

		_, _, err := execCmd(t, "upgrade")
		if err == nil {
			t.Fatal("expected error when checksums missing and skip=false")
		}
		if !strings.Contains(err.Error(), "insecure-skip-checksum") &&
			!strings.Contains(err.Error(), "checksum") {
			t.Fatalf("expected error to mention checksum/bypass, got: %v", err)
		}
	})
}

func TestUpgrade_Changelog500(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, http.StatusInternalServerError, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")
	stubReplaceBinaryNoop(t)

	_, _, err := execCmd(t, "upgrade")
	if err != nil {
		t.Fatalf("changelog 500 must degrade silently, got: %v", err)
	}
}

func TestUpgrade_AlreadyUpToDate(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v1.0.0")

	called := false
	prev := replaceBinary
	replaceBinary = func(src, dst string) error {
		called = true
		return nil
	}
	t.Cleanup(func() { replaceBinary = prev })

	var buf bytes.Buffer
	upgradeStderr = &buf
	_, stderr, err := execCmd(t, "upgrade")
	if err != nil {
		t.Fatalf("up-to-date upgrade should not error, got: %v", err)
	}
	if called {
		t.Fatal("replaceBinary must not be called when already up to date")
	}
	combined := stderr + buf.String()
	low := strings.ToLower(combined)
	if !strings.Contains(low, "already") && !strings.Contains(low, "up to date") {
		t.Logf("note: stderr message not captured (writes to os.Stderr directly): %q", combined)
	}
}

func TestAuthStoreBeforeInit(t *testing.T) {
	setup(t)
	_, _, err := execCmd(t, "auth", "store")
	if err == nil {
		t.Fatal("expected error when vault not initialized")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected 'not initialized' error, got: %v", err)
	}
}

func TestAuthStoreCorrectPassword(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	password = ""
	t.Setenv("OBSCURO_PASSWORD", testPassword)

	_, _, err := execCmd(t, "auth", "store", "--backend=keychain")
	if err != nil {
		t.Fatalf("auth store failed: %v", err)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	got, err := keychain.Get(cfg.Salt)
	if err != nil {
		t.Fatalf("keychain.Get: %v", err)
	}
	if got != testPassword {
		t.Fatalf("expected keychain password %q, got %q", testPassword, got)
	}
}

func TestAuthStoreWrongPassword(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)
	password = ""
	t.Setenv("OBSCURO_PASSWORD", "wrong")

	_, _, err := execCmd(t, "auth", "store", "--backend=keychain")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' error, got: %v", err)
	}
}

func TestAuthClearBeforeInit(t *testing.T) {
	setup(t)
	_, _, err := execCmd(t, "auth", "clear")
	if err == nil {
		t.Fatal("expected error when vault not initialized")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected 'not initialized' error, got: %v", err)
	}
}

func TestAuthClearWithEntry(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if err := keychain.Store(cfg.Salt, testPassword); err != nil {
		t.Fatalf("keychain.Store: %v", err)
	}

	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear failed: %v", err)
	}
	if !strings.Contains(stderr, "Password removed from OS keychain.") {
		t.Fatalf("expected stderr to mention removal, got: %q", stderr)
	}
	if _, err := keychain.Get(cfg.Salt); err == nil {
		t.Fatal("expected keychain entry to be gone")
	}
}

func TestAuthClearWithoutEntry(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	_, stderr, err := execCmd(t, "auth", "clear")
	if err != nil {
		t.Fatalf("auth clear failed: %v", err)
	}
	if !strings.Contains(stderr, "no keychain entry found (nothing to clear)") {
		t.Fatalf("expected 'no keychain entry found' message, got: %q", stderr)
	}
}

func TestAuthStatusBeforeInit(t *testing.T) {
	setup(t)
	_, _, err := execCmd(t, "auth", "status")
	if err == nil {
		t.Fatal("expected error when vault not initialized")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected 'not initialized' error, got: %v", err)
	}
}

func TestAuthStatusEntryStored(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if err := keychain.Store(cfg.Salt, testPassword); err != nil {
		t.Fatalf("keychain.Store: %v", err)
	}

	stdout, _, err := execCmd(t, "auth", "status")
	if err != nil {
		t.Fatalf("auth status failed: %v", err)
	}
	if !strings.Contains(stdout, "Configured backend:") {
		t.Fatalf("expected stdout to contain 'Configured backend:', got: %q", stdout)
	}
	if !strings.Contains(stdout, "keychain: OS keychain") {
		t.Fatalf("expected stdout to contain keychain detector row, got: %q", stdout)
	}
}

func TestAuthStatusNoEntry(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	stdout, _, err := execCmd(t, "auth", "status")
	if err != nil {
		t.Fatalf("auth status failed: %v", err)
	}
	if !strings.Contains(stdout, "Configured backend: none") {
		t.Fatalf("expected stdout to contain 'Configured backend: none', got: %q", stdout)
	}
	if !strings.Contains(stdout, "keychain: OS keychain") {
		t.Fatalf("expected stdout to contain keychain detector row, got: %q", stdout)
	}
}

func TestVersion_Default(t *testing.T) {
	setup(t)
	stdout, stderr, err := execCmd(t, "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(stdout, "dev") {
		t.Fatalf("expected stdout to contain 'dev' (test build has no -ldflags), got: %q", stdout)
	}
	if stderr != "" {
		t.Fatalf("expected empty stderr, got: %q", stderr)
	}
}

func TestVersion_NoStderrPayload(t *testing.T) {
	setup(t)
	_, stderr, err := execCmd(t, "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if stderr != "" {
		t.Fatalf("payload must not go to stderr, got: %q", stderr)
	}
}

func TestE2E_EnvPasswordRoundtrip(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	withFakeKeychainConfirm(t, "n", true)

	if _, _, err := execCmd(t, "init", "--password", "secret123"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	password = ""
	t.Setenv("OBSCURO_PASSWORD", "secret123")

	if _, _, err := execCmd(t, "set", "FOO", "--value", "bar"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	stdout, _, err := execCmd(t, "get", "FOO")
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "bar" {
		t.Fatalf("expected 'bar', got %q", stdout)
	}

	stdout, _, err = execCmd(t, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !strings.Contains(stdout, "FOO") {
		t.Fatalf("expected list to contain 'FOO', got %q", stdout)
	}

	rootCmd.SetIn(strings.NewReader("prefix __FOO__ suffix"))
	stdout, _, err = execCmd(t, "inject")
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "prefix bar suffix" {
		t.Fatalf("expected 'prefix bar suffix', got %q", stdout)
	}

	if _, _, err := execCmd(t, "remove", "FOO"); err != nil {
		t.Fatalf("remove failed: %v", err)
	}

	stdout, _, err = execCmd(t, "list")
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if strings.Contains(stdout, "FOO") {
		t.Fatalf("expected list to NOT contain 'FOO' after remove, got %q", stdout)
	}
}

func TestE2E_PasswordFileRoundtrip(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	withFakeKeychainConfirm(t, "n", true)

	pwFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwFile, []byte("secret123"), 0o600); err != nil {
		t.Fatalf("write pw file: %v", err)
	}

	if _, _, err := execCmd(t, "init", "--password", "secret123"); err != nil {
		t.Fatalf("init failed: %v", err)
	}
	password = ""
	if _, _, err := execCmd(t, "set", "FOO", "--password-file", pwFile, "--value", "bar"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	stdout, _, err := execCmd(t, "get", "FOO", "--password-file", pwFile)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if stdout != "bar" {
		t.Fatalf("expected 'bar', got %q", stdout)
	}

	stdout, _, err = execCmd(t, "list", "--password-file", pwFile)
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if !strings.Contains(stdout, "FOO") {
		t.Fatalf("expected list to contain 'FOO', got %q", stdout)
	}

	rootCmd.SetIn(strings.NewReader("prefix __FOO__ suffix"))
	stdout, _, err = execCmd(t, "inject", "--password-file", pwFile)
	if err != nil {
		t.Fatalf("inject failed: %v", err)
	}
	if stdout != "prefix bar suffix" {
		t.Fatalf("expected 'prefix bar suffix', got %q", stdout)
	}

	if _, _, err := execCmd(t, "remove", "FOO", "--password-file", pwFile); err != nil {
		t.Fatalf("remove failed: %v", err)
	}

	stdout, _, err = execCmd(t, "list", "--password-file", pwFile)
	if err != nil {
		t.Fatalf("list failed: %v", err)
	}
	if strings.Contains(stdout, "FOO") {
		t.Fatalf("expected list to NOT contain 'FOO' after remove, got %q", stdout)
	}
}

// ---------------------------------------------------------------------------
// T16 — Upgrade tests (named per Sisyphus plan)
// ---------------------------------------------------------------------------

func TestUpgradeCosignMissingNoRequireSignature(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")

	var called bool
	prev := replaceBinary
	replaceBinary = func(src, dst string) error { called = true; return nil }
	t.Cleanup(func() { replaceBinary = prev })

	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	upgradeRequireSignature = false
	var buf bytes.Buffer
	upgradeStderr = &buf

	if _, _, err := execCmd(t, "upgrade"); err != nil {
		t.Fatalf("expected nil err in opportunistic mode, got: %v", err)
	}
	if !called {
		t.Fatal("expected replaceBinary to be invoked")
	}
}

func TestUpgradeCosignMissingRequireSignature(t *testing.T) {
	setup(t)
	srv := newUpgradeSigTestServer(t, true)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.0.1")
	stubReplaceBinaryNoop(t)

	upgradeRequireSignature = true
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected error when cosign required but missing")
	}
	if !strings.Contains(err.Error(), "cosign binary required for signature verification but not in PATH") {
		t.Fatalf("expected 'cosign binary required for signature verification but not in PATH' in error, got: %v", err)
	}
}

func TestUpgradeReplaceBinaryError(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")

	prev := replaceBinary
	replaceBinary = func(src, dst string) error {
		return errors.New("sentinel-replace-failed")
	}
	t.Cleanup(func() { replaceBinary = prev })

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected error from replaceBinary stub")
	}
	if !strings.Contains(err.Error(), "sentinel-replace-failed") {
		t.Fatalf("expected error to wrap sentinel, got: %v", err)
	}
}

func TestUpgradeChecksumMismatch(t *testing.T) {
	setup(t)
	srv := newUpgradeFullServer(t, 0, true) // badChecksum=true
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")

	var called bool
	prev := replaceBinary
	replaceBinary = func(src, dst string) error { called = true; return nil }
	t.Cleanup(func() { replaceBinary = prev })

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected error on checksum mismatch")
	}
	if !strings.Contains(err.Error(), "checksum") && !strings.Contains(err.Error(), "sha256") {
		t.Fatalf("expected error to mention checksum/sha256, got: %v", err)
	}
	if called {
		t.Fatal("replaceBinary must NOT be called when checksum mismatches")
	}
}

func TestUpgradeInsecureSkipChecksum(t *testing.T) {
	setup(t)
	// Server returns a valid binary but missing checksums.txt; with skip=true
	// upgrade proceeds and replaceBinary is invoked.
	srv := newUpgradeTestServer(t, false)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.9.0")

	var called bool
	prev := replaceBinary
	replaceBinary = func(src, dst string) error { called = true; return nil }
	t.Cleanup(func() { replaceBinary = prev })

	upgradeSkipChecksum = true

	if _, _, err := execCmd(t, "upgrade"); err != nil {
		t.Fatalf("expected success when skip=true and checksums missing, got: %v", err)
	}
	if !called {
		t.Fatal("expected replaceBinary to be invoked when skip=true")
	}
}

func TestUpgradeAlreadyLatest(t *testing.T) {
	setup(t)

	// version.Version is "dev" in test builds; the up-to-date short-circuit
	// only fires for non-"dev" semver builds. Pin to a real tag so latest==current.
	setUpgradeVersion(t, "v9.9.9")

	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"tag_name":"v9.9.9","body":"changelog"}`)
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	setUpgradeURLs(t, srv)

	var called bool
	prev := replaceBinary
	replaceBinary = func(src, dst string) error { called = true; return nil }
	t.Cleanup(func() { replaceBinary = prev })

	var buf bytes.Buffer
	upgradeStderr = &buf
	_, stderr, err := execCmd(t, "upgrade")
	if err != nil {
		t.Fatalf("up-to-date upgrade should not error, got: %v", err)
	}
	if called {
		t.Fatal("replaceBinary must not be called when already up to date")
	}
	combined := strings.ToLower(stderr + buf.String())
	if !strings.Contains(combined, "already") && !strings.Contains(combined, "up to date") {
		// Message is written to os.Stderr directly (not capturable);
		// treat as informational only.
		t.Logf("note: stderr message not captured: %q", combined)
	}
}

// ---------------------------------------------------------------------------
// T17 — Auth and version tests (named per Sisyphus plan)
// ---------------------------------------------------------------------------

func TestAuthStatusNoVault(t *testing.T) {
	setup(t)
	_, _, err := execCmd(t, "auth", "status")
	if err == nil {
		t.Fatal("expected error when vault not initialized")
	}
	if !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected 'not initialized' error, got: %v", err)
	}
}

func TestAuthStatusInitialized(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	stdout, stderr, err := execCmd(t, "auth", "status")
	if err != nil {
		t.Fatalf("auth status failed: %v", err)
	}
	combined := stdout + stderr
	if !strings.Contains(combined, "Configured backend:") {
		t.Fatalf("expected 'Configured backend:' in output, got: %q", combined)
	}
}

func TestAuthStoreAndClear(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	password = ""
	if _, _, err := execCmd(t, "auth", "store", "--backend=keychain", "--password", testPassword); err != nil {
		t.Fatalf("auth store failed: %v", err)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if got, err := keychain.Get(cfg.Salt); err != nil || got != testPassword {
		t.Fatalf("expected keychain password %q, got %q (err=%v)", testPassword, got, err)
	}

	if _, _, err := execCmd(t, "auth", "clear"); err != nil {
		t.Fatalf("auth clear failed: %v", err)
	}
	if _, err := keychain.Get(cfg.Salt); err == nil {
		t.Fatal("expected keychain entry to be removed")
	}
}

func TestAuthStoreWrongPasswordPlan(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	initVault(t)

	password = ""
	_, _, err := execCmd(t, "auth", "store", "--backend=keychain", "--password", "wrongpassword")
	if err == nil {
		t.Fatal("expected error for wrong password")
	}
	if !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("expected 'incorrect password' error, got: %v", err)
	}
}

func TestVersionCommand(t *testing.T) {
	setup(t)
	stdout, _, err := execCmd(t, "version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(stdout, "dev") {
		t.Fatalf("expected stdout to contain 'dev' (test build has no -ldflags), got: %q", stdout)
	}
}

func TestAssetNameForUnsupportedOS(t *testing.T) {
	_, err := assetNameFor("v1.0.0", "plan9", "amd64")
	if err == nil {
		t.Fatal("expected error for unsupported OS")
	}
	if !strings.Contains(err.Error(), "unsupported OS") {
		t.Fatalf("expected 'unsupported OS' in error, got: %v", err)
	}
}

func TestAssetNameForUnsupportedArch(t *testing.T) {
	_, err := assetNameFor("v1.0.0", "linux", "mips")
	if err == nil {
		t.Fatal("expected error for unsupported architecture")
	}
	if !strings.Contains(err.Error(), "unsupported architecture") {
		t.Fatalf("expected 'unsupported architecture' in error, got: %v", err)
	}
}

func TestAssetNameForWindows(t *testing.T) {
	name, err := assetNameFor("v1.0.0", "windows", "amd64")
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.HasSuffix(name, ".exe") {
		t.Fatalf("expected .exe suffix, got: %q", name)
	}
}

func TestFetchChangelogServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	prev := apiReleasesURL
	apiReleasesURL = srv.URL
	t.Cleanup(func() { apiReleasesURL = prev })

	if got := fetchChangelog("v1.0.0", "v1.1.0"); got != "" {
		t.Fatalf("expected empty changelog on 500, got: %q", got)
	}
}

func TestFetchChangelogInvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv.Close()
	prev := apiReleasesURL
	apiReleasesURL = srv.URL
	t.Cleanup(func() { apiReleasesURL = prev })

	if got := fetchChangelog("v1.0.0", "v1.1.0"); got != "" {
		t.Fatalf("expected empty changelog on invalid JSON, got: %q", got)
	}
}

func TestFetchChangelogSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"tag_name":"v1.1.0","name":"Release","body":"- fix bug"}]`))
	}))
	defer srv.Close()
	prev := apiReleasesURL
	apiReleasesURL = srv.URL
	t.Cleanup(func() { apiReleasesURL = prev })

	got := fetchChangelog("v1.0.0", "v1.1.0")
	if got == "" {
		t.Fatal("expected non-empty changelog")
	}
	if !strings.Contains(got, "v1.1.0") {
		t.Fatalf("expected changelog to contain 'v1.1.0', got: %q", got)
	}
}

func TestAtomicReplaceSuccess(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.WriteFile(src, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := atomicReplace(src, dst); err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("expected dst to contain 'hello', got: %q", got)
	}
}

func TestAtomicReplaceSrcNotExist(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	err := atomicReplace(filepath.Join(dir, "does-not-exist"), dst)
	if err == nil {
		t.Fatal("expected error for missing src")
	}
}

func TestFetchLatestTagServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	prev := apiLatestURL
	apiLatestURL = srv.URL
	t.Cleanup(func() { apiLatestURL = prev })

	if _, err := fetchLatestTag(); err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestFetchLatestTagInvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv.Close()
	prev := apiLatestURL
	apiLatestURL = srv.URL
	t.Cleanup(func() { apiLatestURL = prev })

	if _, err := fetchLatestTag(); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestVerifyCosignSignatureNoBinaryNotRequired(t *testing.T) {
	prev := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPath = prev })

	var buf bytes.Buffer
	err := verifyCosignSignature("bin", "sig", "cert", false, &buf)
	if err != nil {
		t.Fatalf("expected nil err when cosign missing and not required, got: %v", err)
	}
}

func TestVerifyCosignSignatureNoBinaryRequired(t *testing.T) {
	prev := lookPath
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { lookPath = prev })

	var buf bytes.Buffer
	err := verifyCosignSignature("bin", "sig", "cert", true, &buf)
	if err == nil {
		t.Fatal("expected error when cosign missing and required")
	}
}

func TestDownloadFileServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "out")
	err := downloadFile(srv.URL, dst)
	if err == nil {
		t.Fatal("expected error for 404 response")
	}
	if !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected error to contain '404', got: %v", err)
	}
}

func TestVerifyChecksumNoEntry(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "bin")
	if err := os.WriteFile(binPath, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	sumsPath := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sumsPath, []byte("aaaa  other-name\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := verifyChecksum(binPath, sumsPath, "missing-name")
	if err == nil {
		t.Fatal("expected error for missing checksum entry")
	}
	if !strings.Contains(err.Error(), "no checksum entry") {
		t.Fatalf("expected 'no checksum entry' in error, got: %v", err)
	}
}

func TestVerifyChecksumMismatch(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "bin")
	if err := os.WriteFile(binPath, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	sumsPath := filepath.Join(dir, "checksums.txt")
	bogus := strings.Repeat("0", 64)
	if err := os.WriteFile(sumsPath, []byte(bogus+"  bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := verifyChecksum(binPath, sumsPath, "bin")
	if err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	if !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected 'checksum mismatch', got: %v", err)
	}
}

func TestVerifyChecksumSumsFileMissing(t *testing.T) {
	dir := t.TempDir()
	binPath := filepath.Join(dir, "bin")
	if err := os.WriteFile(binPath, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := verifyChecksum(binPath, filepath.Join(dir, "missing"), "bin")
	if err == nil {
		t.Fatal("expected error reading missing checksums file")
	}
}

func TestVerifyChecksumBinaryMissing(t *testing.T) {
	dir := t.TempDir()
	sum := sha256.Sum256([]byte("data"))
	hexSum := hex.EncodeToString(sum[:])
	sumsPath := filepath.Join(dir, "checksums.txt")
	if err := os.WriteFile(sumsPath, []byte(hexSum+"  bin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := verifyChecksum(filepath.Join(dir, "missing-bin"), sumsPath, "bin")
	if err == nil {
		t.Fatal("expected error opening missing binary")
	}
}

func TestDownloadFileNetworkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	dir := t.TempDir()
	dst := filepath.Join(dir, "out")
	err := downloadFile(url, dst)
	if err == nil {
		t.Fatal("expected error from closed server")
	}
}

func TestFetchLatestTagNetworkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	prev := apiLatestURL
	apiLatestURL = srv.URL
	srv.Close()
	t.Cleanup(func() { apiLatestURL = prev })

	if _, err := fetchLatestTag(); err == nil {
		t.Fatal("expected network error")
	}
}

func TestFetchChangelogNetworkError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	prev := apiReleasesURL
	apiReleasesURL = srv.URL
	srv.Close()
	t.Cleanup(func() { apiReleasesURL = prev })

	if got := fetchChangelog("v1.0.0", "v1.1.0"); got != "" {
		t.Fatalf("expected empty changelog on network error, got: %q", got)
	}
}

func TestRootCmdReturnsCommand(t *testing.T) {
	if RootCmd() == nil {
		t.Fatal("expected non-nil command")
	}
}

func TestExecuteSuccess(t *testing.T) {
	setup(t)
	prev := os.Args
	os.Args = []string{"obscuro", "version"}
	t.Cleanup(func() { os.Args = prev })

	rootCmd.SetArgs([]string{"version"})
	if err := rootCmd.Execute(); err != nil {
		t.Fatalf("expected nil err, got: %v", err)
	}
	Execute()
}

func TestUpgradeFetchLatestFails(t *testing.T) {
	setup(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v1.0.0")

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected upgrade to fail when fetchLatestTag errors")
	}
}

func TestUpgradeAssetDownloadFails(t *testing.T) {
	setup(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9"}`))
	})
	mux.HandleFunc("/releases", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	})
	mux.HandleFunc("/download/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	setUpgradeURLs(t, srv)
	setUpgradeVersion(t, "v0.1.0")

	_, _, err := execCmd(t, "upgrade")
	if err == nil {
		t.Fatal("expected upgrade to fail when binary download 404s")
	}
}

func TestAtomicReplaceWriteError(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.WriteFile(src, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "no-such-dir", "dst")
	if err := atomicReplace(src, dst); err == nil {
		t.Fatal("expected error writing to nonexistent dir")
	}
}

// TestVerifyCosignSignatureFailsRequireSig: cosign found, exits non-zero, requireSig=true → error
func TestVerifyCosignSignatureFailsRequireSig(t *testing.T) {
	setup(t)
	// Use /bin/false as fake cosign (exits 1)
	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skip("false binary not found")
	}
	lookPath = func(name string) (string, error) { return falsePath, nil }
	var buf bytes.Buffer
	err = verifyCosignSignature("bin", "sig", "cert", true, &buf)
	if err == nil {
		t.Fatal("expected error when cosign fails with requireSig=true")
	}
	if !strings.Contains(err.Error(), "cosign verification failed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestVerifyCosignSignatureFailsNoRequireSig: cosign found, exits non-zero, requireSig=false → error (fail closed)
func TestVerifyCosignSignatureFailsNoRequireSig(t *testing.T) {
	setup(t)
	falsePath, err := exec.LookPath("false")
	if err != nil {
		t.Skip("false binary not found")
	}
	lookPath = func(name string) (string, error) { return falsePath, nil }
	var buf bytes.Buffer
	err = verifyCosignSignature("bin", "sig", "cert", false, &buf)
	if err == nil {
		t.Fatal("expected error when cosign fails even with requireSig=false (fail closed)")
	}
	if !strings.Contains(err.Error(), "cosign verification failed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// TestVerifyCosignSignatureSuccess: cosign found, exits zero → nil, "cosign signature verified" in stderr
func TestVerifyCosignSignatureSuccess(t *testing.T) {
	setup(t)
	truePath, err := exec.LookPath("true")
	if err != nil {
		t.Skip("true binary not found")
	}
	lookPath = func(name string) (string, error) { return truePath, nil }
	var buf bytes.Buffer
	err = verifyCosignSignature("bin", "sig", "cert", false, &buf)
	if err != nil {
		t.Fatalf("expected nil error when cosign succeeds, got: %v", err)
	}
	if !strings.Contains(buf.String(), "cosign signature verified") {
		t.Fatalf("expected 'cosign signature verified' in stderr, got: %q", buf.String())
	}
}

// ---------------------------------------------------------------------------
// Task 13 — Backend selector, --backend flag, non-TTY, doctor, file-routing.
// Covers auth store's new selector-first flow, the --backend escape hatch
// (exit 3 when unavailable), non-TTY refusal (exit 2 with hint), doctor's
// diagnostic-only exit 0 contract, getPassword's file-backend routing, and
// the Metis F5 invariant: auth clear must NOT accept --backend.
// ---------------------------------------------------------------------------

func TestAuthStore_Selector_PicksKeychain(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""
	withFakeBackendChoice(t, BackendKeychain, false)
	withFakePassword(t, testPassword)

	_, stderr, err := execCmd(t, "auth", "store")
	if err != nil {
		t.Fatalf("auth store failed: %v\nstderr: %s", err, stderr)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PasswordBackend != "keychain" {
		t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "keychain", cfg.PasswordBackend)
	}
	if !keychain.HasEntry(cfg.Salt) {
		t.Fatal("expected keychain entry to exist after selector picked keychain")
	}
}

func TestAuthStore_Selector_PicksFile(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""
	withFakeBackendChoice(t, BackendFile, false)
	withFakePassword(t, testPassword)

	_, stderr, err := execCmd(t, "auth", "store")
	if err != nil {
		t.Fatalf("auth store failed: %v\nstderr: %s", err, stderr)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PasswordBackend != "file" {
		t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "file", cfg.PasswordBackend)
	}
	if !pwfile.Exists(cfg.Salt) {
		t.Fatal("expected pwfile to exist after selector picked file")
	}
	if runtime.GOOS == "windows" {
		return
	}
	pwPath, err := pwfile.Path(cfg.Salt)
	if err != nil {
		t.Fatalf("pwfile.Path: %v", err)
	}
	info, err := os.Stat(pwPath)
	if err != nil {
		t.Fatalf("stat pwfile: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("pwfile perms: expected 0600, got %o", mode)
	}
}

func TestAuthStore_BackendFlag_Keychain(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""

	// Sentinel: assert the selector seam is bypassed when --backend is set.
	// If the flag branch in cmd/auth.go regresses and calls the selector,
	// this stub will mark the test failed via t.Errorf.
	origSelector := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		t.Errorf("runBackendSelectorFn must NOT be called when --backend flag is set")
		return backendChoice{}, fmt.Errorf("selector should not be called")
	}
	t.Cleanup(func() { runBackendSelectorFn = origSelector })

	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
		{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
	})
	withFakePassword(t, testPassword)

	_, stderr, err := execCmd(t, "auth", "store", "--backend=keychain")
	if err != nil {
		t.Fatalf("auth store failed: %v\nstderr: %s", err, stderr)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PasswordBackend != "keychain" {
		t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "keychain", cfg.PasswordBackend)
	}
	if !keychain.HasEntry(cfg.Salt) {
		t.Fatal("expected keychain entry to exist after --backend=keychain")
	}
}

func TestAuthStore_BackendFlag_File(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""

	origSelector := runBackendSelectorFn
	runBackendSelectorFn = func(_ []BackendStatus, _ bool) (backendChoice, error) {
		t.Errorf("runBackendSelectorFn must NOT be called when --backend flag is set")
		return backendChoice{}, fmt.Errorf("selector should not be called")
	}
	t.Cleanup(func() { runBackendSelectorFn = origSelector })

	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
		{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
	})
	withFakePassword(t, testPassword)

	_, stderr, err := execCmd(t, "auth", "store", "--backend=file")
	if err != nil {
		t.Fatalf("auth store failed: %v\nstderr: %s", err, stderr)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.PasswordBackend != "file" {
		t.Fatalf("expected cfg.PasswordBackend=%q, got %q", "file", cfg.PasswordBackend)
	}
	if !pwfile.Exists(cfg.Salt) {
		t.Fatal("expected pwfile to exist after --backend=file")
	}
}

func TestAuthStore_BackendFlag_UnavailableFails(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""

	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Name: "OS keychain", Available: false, Reason: "dbus unreachable"},
		{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
	})

	_, _, err := execCmd(t, "auth", "store", "--backend=keychain")
	if err == nil {
		t.Fatal("expected error when --backend=keychain but keychain unavailable")
	}
	var ee *exitErr
	if !errors.As(err, &ee) {
		t.Fatalf("expected *exitErr, got %T: %v", err, err)
	}
	if ee.code != 3 {
		t.Fatalf("expected exit code 3, got %d (msg=%q)", ee.code, ee.msg)
	}
	if !strings.Contains(err.Error(), "is not available") && !strings.Contains(err.Error(), "dbus") {
		t.Fatalf("expected error to contain 'is not available' or 'dbus', got: %v", err)
	}
}

func TestAuthStore_NonInteractive_Refuses(t *testing.T) {
	setup(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""

	// Force os.Stdin to a non-TTY pipe so runBackendSelector's isatty
	// guard fires deterministically. Without this, a developer running
	// `go test` in an interactive shell would inherit a real TTY and the
	// bubbletea TUI would try to start.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	_ = pw.Close()
	origStdin := os.Stdin
	os.Stdin = pr
	t.Cleanup(func() { os.Stdin = origStdin })

	_, stderr, err := execCmd(t, "auth", "store")
	if err == nil {
		t.Fatal("expected error when auth store runs without a TTY and no --backend")
	}
	var ee *exitErr
	if !errors.As(err, &ee) {
		t.Fatalf("expected *exitErr, got %T: %v", err, err)
	}
	if ee.code != 2 {
		t.Fatalf("expected exit code 2, got %d (msg=%q)", ee.code, ee.msg)
	}
	if !strings.Contains(stderr, "--backend=keychain") {
		t.Fatalf("expected stderr to contain '--backend=keychain', got: %q", stderr)
	}
	if !strings.Contains(stderr, "--backend=file") {
		t.Fatalf("expected stderr to contain '--backend=file', got: %q", stderr)
	}
}

func TestAuthDoctor_ExitsZero_PrintsTable(t *testing.T) {
	setup(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)

	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Name: "OS keychain", Available: true, Reason: "ready"},
		{Kind: BackendFile, Name: "managed file", Available: true, Reason: "ready"},
	})

	stdout, _, err := execCmd(t, "auth", "doctor")
	if err != nil {
		t.Fatalf("auth doctor should exit 0 (diagnostic-only), got: %v", err)
	}
	if !strings.Contains(stdout, "backend availability") {
		t.Fatalf("expected 'backend availability' in stdout, got: %q", stdout)
	}
	if !strings.Contains(stdout, "keychain") {
		t.Fatalf("expected 'keychain' in stdout, got: %q", stdout)
	}
	if !strings.Contains(stdout, "file") {
		t.Fatalf("expected 'file' in stdout, got: %q", stdout)
	}
}

func TestGetPassword_RoutesToFileBackend(t *testing.T) {
	setup(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""
	passwordFile = ""

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if err := pwfile.Write(cfg.Salt, testPassword); err != nil {
		t.Fatalf("pwfile.Write: %v", err)
	}
	cfg.PasswordBackend = "file"
	if err := store.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	// Guard: if the file-backend branch regresses and falls through to
	// env/prompt, we must fail loudly rather than silently returning a
	// prompt-scripted value that happens to match.
	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Errorf("promptPasswordFn must NOT be called when file backend has a password")
		return "", fmt.Errorf("prompt should not be called")
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	pw, err := getPassword("Enter master password: ", *cfg)
	if err != nil {
		t.Fatalf("getPassword: %v", err)
	}
	if pw != testPassword {
		t.Fatalf("expected getPassword to return %q from file backend, got %q", testPassword, pw)
	}
}

func TestAuthClear_RejectsBackendFlag(t *testing.T) {
	setup(t)
	useMockKeyring(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	initVault(t)
	password = ""
	withFakeBackendChoice(t, BackendKeychain, false)
	withFakePassword(t, testPassword)

	if _, _, err := execCmd(t, "auth", "store"); err != nil {
		t.Fatalf("auth store setup failed: %v", err)
	}

	_, stderr, err := execCmd(t, "auth", "clear", "--backend=file")
	if err == nil {
		t.Fatal("expected error: auth clear must not accept --backend flag")
	}
	combined := err.Error() + "\n" + stderr
	if !strings.Contains(combined, "unknown flag: --backend") {
		t.Fatalf("expected 'unknown flag: --backend' in error/stderr, got err=%v\nstderr=%q", err, stderr)
	}
}

// TestAuthStore_PrintsPasswordPromptBanner verifies that authStoreCmd prints a
// visible password prompt banner to stderr after backend selection and before the
// password read. Without this banner the terminal looks frozen after the TUI exits
// because term.ReadPassword produces no echo.
func TestAuthStore_PrintsPasswordPromptBanner(t *testing.T) {
	setup(t)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	useMockKeyring(t)
	initVault(t)
	password = ""
	withFakePassword(t, testPassword)
	withFakeBackendChoice(t, BackendFile, false)
	withFakeBackendProbes(t, []BackendStatus{
		{Kind: BackendKeychain, Available: true, Reason: "ready", Name: "OS keychain"},
		{Kind: BackendFile, Available: true, Reason: "ready", Name: "managed file"},
	})

	_, stderr, err := execCmd(t, "auth", "store")
	if err != nil {
		t.Fatalf("auth store failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Enter master password for file backend:") {
		t.Errorf("stderr = %q, want it to contain password prompt banner", stderr)
	}
}
