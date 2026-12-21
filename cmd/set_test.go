package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"regexp"
	"strings"
	"testing"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// resetAllSetFlags clears all set-command flag variables and their pflag
// Changed bits so tests never leak state across execCmd invocations.
func resetAllSetFlags() {
	resetSetFlags()
	resetSetFlagState(setCmd)
}

func execSet(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	t.Cleanup(resetAllSetFlags)
	resetAllSetFlags()
	return execCmd(t, args...)
}

func TestSet_printsConfirmation_whenValueFlagSuppliesSecret(t *testing.T) {
	setup(t)
	initVault(t)

	_, stderr, err := execSet(t, "set", "API_KEY", "--password", testPassword, "--value", "my-secret-123")
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}
	if !strings.Contains(stderr, "Created secret 'API_KEY'\n") {
		t.Fatalf("expected set confirmation in stderr, got %q", stderr)
	}
}

func TestSet_printsEntryNotice_whenPromptingForSecret(t *testing.T) {
	setup(t)
	initVault(t)
	withFakePassword(t, "interactive-value")

	_, stderr, err := execSet(t, "set", "IKEY", "--password", testPassword)
	if err != nil {
		t.Fatalf("set failed: %v", err)
	}
	if !strings.Contains(stderr, "Enter the secret value for 'IKEY'.") {
		t.Fatalf("expected interactive entry notice in stderr, got %q", stderr)
	}
	if !strings.Contains(stderr, "Created secret 'IKEY'\n") {
		t.Fatalf("expected set confirmation in stderr, got %q", stderr)
	}
}

func TestSetGenerate_defaultBase64URL(t *testing.T) {
	setup(t)
	initVault(t)

	stdout, stderr, err := execSet(t, "set", "GEN_DEFAULT", "--generate", "--password", testPassword)
	if err != nil {
		t.Fatalf("set --generate failed: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout, got %q", stdout)
	}
	wantStderr := "Created secret 'GEN_DEFAULT'\n"
	if stderr != wantStderr {
		t.Fatalf("expected stderr %q, got %q", wantStderr, stderr)
	}

	got, _, err := execCmd(t, "get", "GEN_DEFAULT", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if strings.Contains(stderr, got) {
		t.Fatalf("generated secret leaked into stderr")
	}
	if strings.ContainsAny(got, "+/=") {
		t.Fatalf("base64url value %q must not contain '+', '/', or '='", got)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(got)
	if err != nil {
		t.Fatalf("base64url decode failed for %q: %v", got, err)
	}
	if len(decoded) != 32 {
		t.Fatalf("expected 32 decoded bytes, got %d", len(decoded))
	}

	// Verify v2 AAD ciphertext format on disk.
	secrets, err := store.LoadNamespaceSecrets(store.DefaultNamespace)
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets: %v", err)
	}
	format, err := crypto.ClassifyCiphertext(secrets["GEN_DEFAULT"])
	if err != nil {
		t.Fatalf("ClassifyCiphertext: %v", err)
	}
	if format != crypto.FormatV2 {
		t.Fatalf("expected v2 ciphertext format, got %v", format)
	}
}

func TestSetGenerate_formats(t *testing.T) {
	hexRe := regexp.MustCompile(`^[0-9a-f]+$`)
	alnumRe := regexp.MustCompile(`^[A-Za-z0-9]+$`)

	tests := []struct {
		name   string
		format string
		bytes  string
		check  func(t *testing.T, got string)
	}{
		{
			name:   "base64url default 32 bytes",
			format: "base64url",
			check: func(t *testing.T, got string) {
				if strings.ContainsAny(got, "+/=") {
					t.Fatalf("base64url %q contains non-url-safe or padding chars", got)
				}
				decoded, err := base64.RawURLEncoding.DecodeString(got)
				if err != nil {
					t.Fatalf("RawURLEncoding.DecodeString(%q): %v", got, err)
				}
				if len(decoded) != 32 {
					t.Fatalf("expected 32 decoded bytes, got %d", len(decoded))
				}
			},
		},
		{
			name:   "base64 default 32 bytes",
			format: "base64",
			check: func(t *testing.T, got string) {
				if len(got) != 44 {
					t.Fatalf("expected 44 base64 chars for 32 bytes, got %d (%q)", len(got), got)
				}
				decoded, err := base64.StdEncoding.DecodeString(got)
				if err != nil {
					t.Fatalf("StdEncoding.DecodeString(%q): %v", got, err)
				}
				if len(decoded) != 32 {
					t.Fatalf("expected 32 decoded bytes, got %d", len(decoded))
				}
			},
		},
		{
			name:   "hex default 32 bytes",
			format: "hex",
			check: func(t *testing.T, got string) {
				if len(got) != 64 {
					t.Fatalf("expected 64 hex chars for 32 bytes, got %d", len(got))
				}
				if !hexRe.MatchString(got) {
					t.Fatalf("expected lowercase hex, got %q", got)
				}
				decoded, err := hex.DecodeString(got)
				if err != nil {
					t.Fatalf("hex.DecodeString(%q): %v", got, err)
				}
				if len(decoded) != 32 {
					t.Fatalf("expected 32 decoded bytes, got %d", len(decoded))
				}
			},
		},
		{
			name:   "alphanumeric default 32 bytes",
			format: "alphanumeric",
			check: func(t *testing.T, got string) {
				wantLen := alphanumericLength(32)
				if len(got) != wantLen {
					t.Fatalf("expected %d alphanumeric chars for 32 bytes, got %d", wantLen, len(got))
				}
				if !alnumRe.MatchString(got) {
					t.Fatalf("expected [A-Za-z0-9] only, got %q", got)
				}
			},
		},
		{
			name:   "custom bytes 16 base64url",
			format: "base64url",
			bytes:  "16",
			check: func(t *testing.T, got string) {
				decoded, err := base64.RawURLEncoding.DecodeString(got)
				if err != nil {
					t.Fatalf("RawURLEncoding.DecodeString: %v", err)
				}
				if len(decoded) != 16 {
					t.Fatalf("expected 16 decoded bytes, got %d", len(decoded))
				}
			},
		},
		{
			name:   "custom bytes 64 hex",
			format: "hex",
			bytes:  "64",
			check: func(t *testing.T, got string) {
				if len(got) != 128 || !hexRe.MatchString(got) {
					t.Fatalf("expected 128 lowercase hex chars, got len=%d %q", len(got), got)
				}
			},
		},
		{
			name:   "min bytes 1 base64",
			format: "base64",
			bytes:  "1",
			check: func(t *testing.T, got string) {
				decoded, err := base64.StdEncoding.DecodeString(got)
				if err != nil {
					t.Fatalf("StdEncoding.DecodeString: %v", err)
				}
				if len(decoded) != 1 {
					t.Fatalf("expected 1 decoded byte, got %d", len(decoded))
				}
			},
		},
		{
			name:   "min bytes 1 alphanumeric",
			format: "alphanumeric",
			bytes:  "1",
			check: func(t *testing.T, got string) {
				if len(got) != 2 || !alnumRe.MatchString(got) {
					t.Fatalf("expected 2 alphanumeric chars for 1 byte, got %q", got)
				}
			},
		},
		{
			name:   "max bytes 4096 hex",
			format: "hex",
			bytes:  "4096",
			check: func(t *testing.T, got string) {
				if len(got) != 8192 || !hexRe.MatchString(got) {
					t.Fatalf("expected 8192 lowercase hex chars, got len=%d", len(got))
				}
			},
		},
	}

	setup(t)
	initVault(t)

	for i, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"set", "KEY", "--generate", "--format", tc.format, "--password", testPassword}
			if tc.bytes != "" {
				args = append(args, "--bytes", tc.bytes)
			}
			stdout, stderr, err := execSet(t, args...)
			if err != nil {
				t.Fatalf("set failed: %v", err)
			}
			if stdout != "" {
				t.Fatalf("expected empty stdout, got %q", stdout)
			}
			wantStderr := "Created secret 'KEY'\n"
			if i > 0 {
				wantStderr = "Updated secret 'KEY'\n"
			}
			if stderr != wantStderr {
				t.Fatalf("expected stderr %q, got %q", wantStderr, stderr)
			}

			got, _, err := execCmd(t, "get", "KEY", "--password", testPassword)
			if err != nil {
				t.Fatalf("get failed: %v", err)
			}
			if strings.Contains(stdout, got) || strings.Contains(stderr, got) {
				t.Fatalf("generated secret leaked in stdout/stderr")
			}
			tc.check(t, got)
		})
	}
}

func TestSetGenerate_uniqueness(t *testing.T) {
	setup(t)
	initVault(t)

	if _, _, err := execSet(t, "set", "FIRST", "--generate", "--password", testPassword); err != nil {
		t.Fatalf("first set --generate failed: %v", err)
	}
	if _, _, err := execSet(t, "set", "SECOND", "--generate", "--password", testPassword); err != nil {
		t.Fatalf("second set --generate failed: %v", err)
	}

	first, _, err := execCmd(t, "get", "FIRST", "--password", testPassword)
	if err != nil {
		t.Fatalf("get FIRST failed: %v", err)
	}
	second, _, err := execCmd(t, "get", "SECOND", "--password", testPassword)
	if err != nil {
		t.Fatalf("get SECOND failed: %v", err)
	}
	if first == second {
		t.Fatalf("expected two consecutive --generate calls to produce different values, both were %q", first)
	}
}

func TestSetGenerate_namespaceSupport(t *testing.T) {
	setup(t)
	initVault(t)

	stdout, stderr, err := execSet(t, "set", "NS_SECRET", "--generate", "--format", "hex", "--bytes", "16", "-n", "staging", "--password", testPassword)
	if err != nil {
		t.Fatalf("set --generate -n staging failed: %v", err)
	}
	if stdout != "" {
		t.Fatalf("expected empty stdout, got %q", stdout)
	}
	if stderr != "Created secret 'NS_SECRET' in namespace 'staging'\n" {
		t.Fatalf("unexpected stderr %q", stderr)
	}

	got, _, err := execCmd(t, "get", "NS_SECRET", "-n", "staging", "--password", testPassword)
	if err != nil {
		t.Fatalf("get -n staging failed: %v", err)
	}
	if len(got) != 32 {
		t.Fatalf("expected 32 hex chars, got %d (%q)", len(got), got)
	}
	if strings.Contains(stderr, got) {
		t.Fatalf("generated secret leaked into stderr")
	}

	// Must not exist in default namespace.
	if _, _, err := execCmd(t, "get", "NS_SECRET", "--password", testPassword); err == nil {
		t.Fatalf("expected NS_SECRET to be absent from default namespace")
	}

	// Verify stored ciphertext in staging is v2 AAD-bound to ("staging", "NS_SECRET").
	secrets, err := store.LoadNamespaceSecrets("staging")
	if err != nil {
		t.Fatalf("LoadNamespaceSecrets(staging): %v", err)
	}
	format, err := crypto.ClassifyCiphertext(secrets["NS_SECRET"])
	if err != nil {
		t.Fatalf("ClassifyCiphertext: %v", err)
	}
	if format != crypto.FormatV2 {
		t.Fatalf("expected v2 ciphertext format in staging namespace, got %v", format)
	}
}

func TestSetGenerate_flagValidationErrorsBeforeAuth(t *testing.T) {
	// Intentionally do NOT call initVault(t): all flag errors must fail before
	// authenticate() runs or prompts for a password.
	setup(t)

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "generate with value",
			args:    []string{"set", "K", "--generate", "--value", "literal"},
			wantErr: "cannot combine --generate with --value",
		},
		{
			name:    "generate with empty value flag",
			args:    []string{"set", "K", "--generate", "--value", ""},
			wantErr: "cannot combine --generate with --value",
		},
		{
			name:    "generate with value-file",
			args:    []string{"set", "K", "--generate", "--value-file", "/tmp/x"},
			wantErr: "cannot combine --generate with --value-file",
		},
		{
			name:    "generate with empty value-file flag",
			args:    []string{"set", "K", "--generate", "--value-file", ""},
			wantErr: "cannot combine --generate with --value-file",
		},
		{
			name:    "bytes zero",
			args:    []string{"set", "K", "--generate", "--bytes", "0"},
			wantErr: "--bytes must be between 1 and 4096",
		},
		{
			name:    "bytes negative",
			args:    []string{"set", "K", "--generate", "--bytes", "-5"},
			wantErr: "--bytes must be between 1 and 4096",
		},
		{
			name:    "bytes above max",
			args:    []string{"set", "K", "--generate", "--bytes", "4097"},
			wantErr: "--bytes must be between 1 and 4096",
		},
		{
			name:    "unknown format",
			args:    []string{"set", "K", "--generate", "--format", "bogus"},
			wantErr: "must be one of base64url, base64, hex, alphanumeric",
		},
		{
			name:    "empty format",
			args:    []string{"set", "K", "--generate", "--format", ""},
			wantErr: "must be one of base64url, base64, hex, alphanumeric",
		},
		{
			name:    "bytes without generate",
			args:    []string{"set", "K", "--bytes", "16", "--value", "v"},
			wantErr: "--bytes requires --generate",
		},
		{
			name:    "default bytes explicitly passed without generate",
			args:    []string{"set", "K", "--bytes", "32", "--value", "v"},
			wantErr: "--bytes requires --generate",
		},
		{
			name:    "format without generate",
			args:    []string{"set", "K", "--format", "hex", "--value", "v"},
			wantErr: "--format requires --generate",
		},
		{
			name:    "default format explicitly passed without generate",
			args:    []string{"set", "K", "--format", "base64url", "--value", "v"},
			wantErr: "--format requires --generate",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stdout, _, err := execSet(t, tc.args...)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
			}
			if stdout != "" {
				t.Fatalf("expected empty stdout on error, got %q", stdout)
			}
		})
	}
}

func TestGenerateAlphanumeric_unbiasedRejectionSampling(t *testing.T) {
	// Bytes 248..255 must be rejected; 0..247 map uniformly via b % 62:
	//   0 -> 'A', 25 -> 'Z', 26 -> 'a', 51 -> 'z', 52 -> '0', 61 -> '9', 62 -> 'A', 247 -> '9'
	// For numBytes=5, alphanumericLength(5) = ceil(40 / log2(62)) = 7.
	input := []byte{248, 255, 0, 249, 25, 26, 250, 51, 251, 52, 252, 61, 253, 254, 247}
	got, err := generateAlphanumeric(bytes.NewReader(input), 5)
	if err != nil {
		t.Fatalf("generateAlphanumeric failed: %v", err)
	}
	want := "AZaz099"
	if string(got) != want {
		t.Fatalf("expected %q, got %q", want, string(got))
	}
}

func TestAlphanumericLength_entropyBounds(t *testing.T) {
	bitsPerChar := math.Log2(float64(len(alphanumericAlphabet)))
	for n := minGenerateBytes; n <= maxGenerateBytes; n++ {
		l := alphanumericLength(n)
		targetBits := float64(n * 8)
		if float64(l)*bitsPerChar < targetBits {
			t.Fatalf("n=%d: length %d gives %.4f bits < %.0f", n, l, float64(l)*bitsPerChar, targetBits)
		}
		if float64(l-1)*bitsPerChar >= targetBits {
			t.Fatalf("n=%d: length %d is not minimal (len-1 gives %.4f bits >= %.0f)", n, l, float64(l-1)*bitsPerChar, targetBits)
		}
	}
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestGenerateSecret_readerErrors(t *testing.T) {
	boom := errors.New("entropy source failed")
	for _, format := range []string{"base64url", "base64", "hex", "alphanumeric"} {
		_, err := generateSecret(failingReader{err: boom}, 16, format)
		if !errors.Is(err, boom) {
			t.Fatalf("format %s: expected wrapped boom error, got %v", format, err)
		}
	}
}
