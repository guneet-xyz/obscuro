package cmd

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/guneet-xyz/obscuro/internal/store"
)

func withSetInteractive(t *testing.T, interactive bool) {
	t.Helper()
	orig := setIsInteractiveFn
	setIsInteractiveFn = func() bool { return interactive }
	t.Cleanup(func() { setIsInteractiveFn = orig })
}

type confirmReply struct {
	yes bool
	err error
}

// withFakeConfirm scripts promptConfirmFn and records every prompt shown.
func withFakeConfirm(t *testing.T, replies ...confirmReply) *[]string {
	t.Helper()
	orig := promptConfirmFn
	var prompts []string
	promptConfirmFn = func(prompt string, defaultYes bool) (bool, error) {
		prompts = append(prompts, prompt)
		if defaultYes {
			t.Errorf("confirm %q: defaultYes = true, want false", prompt)
		}
		if len(prompts) > len(replies) {
			t.Errorf("unexpected confirm prompt %q", prompt)
			return false, ErrCancelled
		}
		r := replies[len(prompts)-1]
		return r.yes, r.err
	}
	t.Cleanup(func() { promptConfirmFn = orig })
	return &prompts
}

type secretPromptCall struct {
	label string
	opts  secretPromptOptions
}

// withFakeSecretPrompt scripts promptSecretOptsFn and records each call.
func withFakeSecretPrompt(t *testing.T, replies ...func() (secretPromptResult, error)) *[]secretPromptCall {
	t.Helper()
	orig := promptSecretOptsFn
	var calls []secretPromptCall
	promptSecretOptsFn = func(label string, opts secretPromptOptions) (secretPromptResult, error) {
		calls = append(calls, secretPromptCall{label, opts})
		if len(calls) > len(replies) {
			t.Errorf("unexpected secret prompt %q", label)
			return secretPromptResult{}, ErrCancelled
		}
		return replies[len(calls)-1]()
	}
	t.Cleanup(func() { promptSecretOptsFn = orig })
	return &calls
}

func value(v string) func() (secretPromptResult, error) {
	return func() (secretPromptResult, error) { return secretPromptResult{Value: v}, nil }
}

func generated() (secretPromptResult, error) { return secretPromptResult{Generate: true}, nil }

func cancelled() (secretPromptResult, error) { return secretPromptResult{}, ErrCancelled }

func withFakeKeyNames(t *testing.T, names ...string) {
	t.Helper()
	orig := promptKeyNameFn
	i := 0
	promptKeyNameFn = func(string) (string, error) {
		if i >= len(names) {
			return "", ErrCancelled
		}
		i++
		return names[i-1], nil
	}
	t.Cleanup(func() { promptKeyNameFn = orig })
}

func failPasswordPrompt(t *testing.T) {
	t.Helper()
	orig := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		t.Errorf("unexpected password prompt %q", prompt)
		return "", errors.New("unexpected password prompt")
	}
	t.Cleanup(func() { promptPasswordFn = orig })
}

func getSetSecret(t *testing.T, args ...string) string {
	t.Helper()
	out, _, err := execCmd(t, append([]string{"get"}, append(args, "--password", testPassword)...)...)
	if err != nil {
		t.Fatalf("get %v: %v", args, err)
	}
	return out
}

func seedSetSecret(t *testing.T, name, val string, extra ...string) {
	t.Helper()
	args := append([]string{"set", name, "--password", testPassword, "--value", val}, extra...)
	if _, _, err := execSet(t, args...); err != nil {
		t.Fatalf("seed %s: %v", name, err)
	}
}

func assertNoLeak(t *testing.T, where, text string, secrets ...string) {
	t.Helper()
	for _, s := range secrets {
		if s != "" && strings.Contains(text, s) {
			t.Fatalf("%s leaked secret %q:\n%s", where, s, text)
		}
	}
}

func TestSetOverwrite_confirmation(t *testing.T) {
	cases := []struct {
		name        string
		reply       confirmReply
		wantErr     bool
		wantValue   string
		wantStderr  string
		wantPrompts int
	}{
		{"yes", confirmReply{yes: true}, false, "new-value-1", "Updated secret 'DUP'\n", 1},
		{"no", confirmReply{yes: false}, false, "old-value-1", "Secret 'DUP' was not changed.\n", 1},
		{"cancel", confirmReply{err: ErrCancelled}, true, "old-value-1", "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			seedSetSecret(t, "DUP", "old-value-1")

			withSetInteractive(t, true)
			prompts := withFakeConfirm(t, tc.reply)
			_, stderr, err := execSet(t, "set", "DUP", "--password", testPassword, "--value", "new-value-1")
			if tc.wantErr {
				if !errors.Is(err, ErrCancelled) {
					t.Fatalf("err = %v, want ErrCancelled", err)
				}
				if !strings.Contains(err.Error(), "secret 'DUP' was not changed") {
					t.Fatalf("cancel error %q missing 'not changed'", err)
				}
			} else if err != nil {
				t.Fatalf("set: %v", err)
			}
			if len(*prompts) != tc.wantPrompts || (*prompts)[0] != "Overwrite existing secret 'DUP'?" {
				t.Fatalf("prompts = %q", *prompts)
			}
			if tc.wantStderr != "" && !strings.HasSuffix(stderr, tc.wantStderr) {
				t.Fatalf("stderr = %q, want suffix %q", stderr, tc.wantStderr)
			}
			assertNoLeak(t, "stderr", stderr, "new-value-1", "old-value-1")
			if got := getSetSecret(t, "DUP"); got != tc.wantValue {
				t.Fatalf("value = %q, want %q", got, tc.wantValue)
			}
		})
	}
}

func TestSetOverwrite_confirmBeforeValuePromptAndAuth(t *testing.T) {
	setup(t)
	initVault(t)
	seedSetSecret(t, "DUP", "keep-me")

	withSetInteractive(t, true)
	withFakeConfirm(t, confirmReply{yes: false})
	withFakeSecretPrompt(t)
	failPasswordPrompt(t)
	t.Setenv("OBSCURO_PASSWORD", "")

	if _, _, err := execSet(t, "set", "DUP"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := getSetSecret(t, "DUP"); got != "keep-me" {
		t.Fatalf("value = %q, want keep-me", got)
	}
}

func TestSetOverwrite_forceSkipsPrompt(t *testing.T) {
	for _, flag := range []string{"--force", "-f"} {
		t.Run(flag, func(t *testing.T) {
			setup(t)
			initVault(t)
			seedSetSecret(t, "DUP", "v1")

			withSetInteractive(t, true)
			prompts := withFakeConfirm(t)
			_, stderr, err := execSet(t, "set", "DUP", flag, "--password", testPassword, "--value", "v2")
			if err != nil {
				t.Fatalf("set %s: %v", flag, err)
			}
			if len(*prompts) != 0 {
				t.Fatalf("expected no confirm prompt with %s, got %q", flag, *prompts)
			}
			if stderr != "Updated secret 'DUP'\n" {
				t.Fatalf("stderr = %q", stderr)
			}
			if got := getSetSecret(t, "DUP"); got != "v2" {
				t.Fatalf("value = %q, want v2", got)
			}
		})
	}
}

func TestSetOverwrite_noOverwrite(t *testing.T) {
	setup(t)
	initVault(t)
	seedSetSecret(t, "DUP", "v1", "-n", "staging")

	for _, interactive := range []bool{false, true} {
		t.Run(fmt.Sprintf("interactive=%v", interactive), func(t *testing.T) {
			withSetInteractive(t, interactive)
			prompts := withFakeConfirm(t)
			failPasswordPrompt(t)
			t.Setenv("OBSCURO_PASSWORD", "")

			_, _, err := execSet(t, "set", "DUP", "-n", "staging", "--no-overwrite", "--value", "v2")
			if err == nil {
				t.Fatal("expected --no-overwrite error for existing key")
			}
			for _, want := range []string{"secret 'DUP' already exists in namespace 'staging'", "--no-overwrite", "--force"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("error %q missing %q", err, want)
				}
			}
			if len(*prompts) != 0 {
				t.Fatalf("unexpected prompts %q", *prompts)
			}
		})
	}
	if got := getSetSecret(t, "DUP", "-n", "staging"); got != "v1" {
		t.Fatalf("value = %q, want v1", got)
	}

	// A new key is still created.
	_, stderr, err := execSet(t, "set", "FRESH", "--no-overwrite", "--password", testPassword, "--value", "x")
	if err != nil {
		t.Fatalf("set FRESH --no-overwrite: %v", err)
	}
	if stderr != "Created secret 'FRESH'\n" {
		t.Fatalf("stderr = %q", stderr)
	}
}

func TestSetOverwrite_nonTTYDefaultOverwrites(t *testing.T) {
	setup(t)
	initVault(t)
	seedSetSecret(t, "DUP", "v1")

	withSetInteractive(t, false)
	prompts := withFakeConfirm(t)
	_, stderr, err := execSet(t, "set", "DUP", "--password", testPassword, "--value", "v2")
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	if len(*prompts) != 0 {
		t.Fatalf("non-TTY set must not prompt, got %q", *prompts)
	}
	if stderr != "Updated secret 'DUP'\n" {
		t.Fatalf("stderr = %q", stderr)
	}
	if got := getSetSecret(t, "DUP"); got != "v2" {
		t.Fatalf("value = %q, want v2", got)
	}
}

func TestSetOverwrite_newKeyInTTYDoesNotPrompt(t *testing.T) {
	setup(t)
	initVault(t)
	withSetInteractive(t, true)
	prompts := withFakeConfirm(t)
	if _, _, err := execSet(t, "set", "NEW", "--password", testPassword, "--value", "v"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if len(*prompts) != 0 {
		t.Fatalf("unexpected prompts %q", *prompts)
	}
}

func TestSet_createdVsUpdatedMessages(t *testing.T) {
	setup(t)
	initVault(t)

	steps := []struct {
		args []string
		want string
	}{
		{[]string{"set", "K"}, "Created secret 'K'\n"},
		{[]string{"set", "K"}, "Updated secret 'K'\n"},
		{[]string{"set", "K", "-n", "prod"}, "Created secret 'K' in namespace 'prod'\n"},
		{[]string{"set", "K", "-n", "prod"}, "Updated secret 'K' in namespace 'prod'\n"},
		{[]string{"set", "K", "-n", "default"}, "Updated secret 'K'\n"},
	}
	for i, s := range steps {
		val := fmt.Sprintf("sentinel-value-%d", i)
		_, stderr, err := execSet(t, append(s.args, "--password", testPassword, "--value", val)...)
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		if stderr != s.want {
			t.Fatalf("step %d stderr = %q, want %q", i, stderr, s.want)
		}
		assertNoLeak(t, "stderr", stderr, val)
	}
}

func TestSet_flagConflictsFailBeforeAuth(t *testing.T) {
	setup(t)
	failPasswordPrompt(t)

	cases := []struct {
		args    []string
		wantErr string
	}{
		{[]string{"set", "K", "--force", "--no-overwrite", "--value", "v"}, "cannot combine --force with --no-overwrite"},
		{[]string{"set", "K", "-f", "--no-overwrite"}, "cannot combine --force with --no-overwrite"},
		{[]string{"set", "K", "--value", "v", "--value-file", "f"}, "cannot combine --value with --value-file"},
		{[]string{"set", "K", "--value", "", "--value-file", ""}, "cannot combine --value with --value-file"},
		{[]string{"set", "K", "--raw"}, "--raw requires --value-file"},
		{[]string{"set", "K", "--raw", "--value", "v"}, "--raw requires --value-file"},
		{[]string{"set", "K", "-m", "-e"}, "cannot combine --multiline with --editor"},
		{[]string{"set", "K", "--multiline", "--value", "v"}, "cannot combine --multiline with --value"},
		{[]string{"set", "K", "--multiline", "--value-file", "f"}, "cannot combine --multiline with --value-file"},
		{[]string{"set", "K", "--multiline", "--generate"}, "cannot combine --generate with --multiline"},
		{[]string{"set", "K", "--editor", "--value", ""}, "cannot combine --editor with --value"},
		{[]string{"set", "K", "-e", "--value-file", "-"}, "cannot combine --editor with --value-file"},
		{[]string{"set", "K", "-e", "--generate"}, "cannot combine --generate with --editor"},
	}
	for _, tc := range cases {
		t.Run(strings.Join(tc.args[2:], " "), func(t *testing.T) {
			_, _, err := execSet(t, tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestSet_emptyValueFlagStoresEmpty(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeSecretPrompt(t)
	failPasswordPrompt(t)

	_, stderr, err := execSet(t, "set", "EMPTY", "--password", testPassword, "--value", "")
	if err != nil {
		t.Fatalf("set --value \"\": %v", err)
	}
	if stderr != "Created secret 'EMPTY'\n" {
		t.Fatalf("stderr = %q", stderr)
	}
	if got := getSetSecret(t, "EMPTY"); got != "" {
		t.Fatalf("value = %q, want empty", got)
	}
	if _, _, err := execSet(t, "set", "EMPTY2", "--password", testPassword, "--value="); err != nil {
		t.Fatalf("set --value=: %v", err)
	}
}

func TestSet_valueFileTrimAndRaw(t *testing.T) {
	setup(t)
	initVault(t)

	cases := []struct {
		name    string
		content string
		raw     bool
		want    string
	}{
		{"no-newline", "abc", false, "abc"},
		{"single-lf", "abc\n", false, "abc"},
		{"single-crlf", "abc\r\n", false, "abc"},
		{"double-lf-trims-one", "abc\n\n", false, "abc\n"},
		{"pem-trailing-lf-kept-once", "-----BEGIN-----\nAAA\n-----END-----\n\n", false, "-----BEGIN-----\nAAA\n-----END-----\n"},
		{"lone-cr-kept", "abc\r", false, "abc\r"},
		{"tabs-kept", "a\tb\t\n", false, "a\tb\t"},
		{"raw-lf", "abc\n", true, "abc\n"},
		{"raw-double-crlf", "abc\r\n\r\n", true, "abc\r\n\r\n"},
		{"raw-binary", "\x00\x01\t\r\n", true, "\x00\x01\t\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "v")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"set", "K", "--password", testPassword, "--value-file", path}
			if tc.raw {
				args = append(args, "--raw")
			}
			if _, _, err := execSet(t, args...); err != nil {
				t.Fatalf("set: %v", err)
			}
			if got := getSetSecret(t, "K"); got != tc.want {
				t.Fatalf("value = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSet_valueFileStdinRaw(t *testing.T) {
	setup(t)
	initVault(t)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.WriteString("stdin\tvalue\n"); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	origStdin := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = origStdin })

	if _, _, err := execSet(t, "set", "SKEY", "--password", testPassword, "--value-file", "-", "--raw"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := getSetSecret(t, "SKEY"); got != "stdin\tvalue\n" {
		t.Fatalf("value = %q", got)
	}
}

func TestSet_multilineUsesInlinePrompt(t *testing.T) {
	setup(t)
	initVault(t)

	secret := "-----BEGIN KEY-----\n\tindented\tline\r\nlast line\n"
	calls := withFakeSecretPrompt(t, value(secret))
	_, stderr, err := execSet(t, "set", "PEM", "-m", "--password", testPassword)
	if err != nil {
		t.Fatalf("set -m: %v", err)
	}
	if len(*calls) != 1 || !(*calls)[0].opts.StartMultiline {
		t.Fatalf("expected one StartMultiline prompt, got %+v", *calls)
	}
	if !strings.HasSuffix(stderr, "Created secret 'PEM'\n") {
		t.Fatalf("stderr = %q", stderr)
	}
	assertNoLeak(t, "stderr", stderr, "BEGIN KEY", "indented", "last line")
	if got := getSetSecret(t, "PEM"); got != secret {
		t.Fatalf("value = %q, want %q", got, secret)
	}
}

func TestSet_multilineCancel(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeSecretPrompt(t, cancelled)
	_, _, err := execSet(t, "set", "PEM", "--multiline", "--password", testPassword)
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v, want ErrCancelled", err)
	}
	if out, _, err := execCmd(t, "get", "PEM", "--password", testPassword); err == nil {
		t.Fatalf("PEM must not be stored, got %q", out)
	}
}

func TestSet_multilineThroughRealModel(t *testing.T) {
	setup(t)
	initVault(t)

	var finalView string
	orig := promptSecretOptsFn
	promptSecretOptsFn = func(label string, opts secretPromptOptions) (secretPromptResult, error) {
		m := newSecretPromptModelWithOptions(label, opts)
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("col1\tcol2\r\nv1\tv2"), Paste: true})
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyTab})
		m = typeRunes(m, "end")
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
		finalView = m.View()
		return secretPromptResult{Value: m.value}, nil
	}
	t.Cleanup(func() { promptSecretOptsFn = orig })

	if _, _, err := execSet(t, "set", "TSV", "-m", "--password", testPassword); err != nil {
		t.Fatalf("set -m: %v", err)
	}
	want := "col1\tcol2\nv1\tv2\n\tend"
	if got := getSetSecret(t, "TSV"); got != want {
		t.Fatalf("value = %q, want %q", got, want)
	}
	assertNoLeak(t, "final View()", finalView, "col1", "v2", "end")
}

func TestSet_defaultPromptInTTY_generateAndOptions(t *testing.T) {
	setup(t)
	initVault(t)
	withSetInteractive(t, true)

	calls := withFakeSecretPrompt(t, generated)
	_, stderr, err := execSet(t, "set", "GEN", "--password", testPassword)
	if err != nil {
		t.Fatalf("set: %v", err)
	}
	c := (*calls)[0]
	if !c.opts.AllowGenerate || !c.opts.AllowSwitchMultiline || !c.opts.AllowMultiline || c.opts.StartMultiline {
		t.Fatalf("unexpected prompt options %+v", c.opts)
	}
	got := getSetSecret(t, "GEN")
	decoded, err := base64.RawURLEncoding.DecodeString(got)
	if err != nil || len(decoded) != defaultGenerateBytes {
		t.Fatalf("generated value %q is not %d-byte base64url: %v", got, defaultGenerateBytes, err)
	}
	assertNoLeak(t, "stderr", stderr, got)
}

func TestSet_defaultPromptNonTTYUsesPasswordPrompt(t *testing.T) {
	setup(t)
	initVault(t)
	withSetInteractive(t, false)
	withFakeSecretPrompt(t)
	withFakePassword(t, "plain\tprompt")

	if _, _, err := execSet(t, "set", "P", "--password", testPassword); err != nil {
		t.Fatalf("set: %v", err)
	}
	if got := getSetSecret(t, "P"); got != "plain\tprompt" {
		t.Fatalf("value = %q", got)
	}
}

func writeSetFakeEditor(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-editor.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nset -e\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSet_editor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell fake editor skipped on Windows")
	}
	setup(t)
	initVault(t)
	withFakeEditTTY(t)
	t.Setenv("VISUAL", "")

	// New key: editor starts empty and writes a tabbed multi-line value.
	t.Setenv("EDITOR", writeSetFakeEditor(t, `test ! -s "$1"; printf 'a\tb\nc\n' > "$1"`))
	_, stderr, err := execSet(t, "set", "ED", "-e", "--password", testPassword)
	if err != nil {
		t.Fatalf("set -e new: %v", err)
	}
	if stderr != "Created secret 'ED'\n" {
		t.Fatalf("stderr = %q", stderr)
	}
	if got := getSetSecret(t, "ED"); got != "a\tb\nc\n" {
		t.Fatalf("value = %q", got)
	}

	// Existing key: editor is prefilled with the current value; no overwrite prompt.
	withSetInteractive(t, true)
	prompts := withFakeConfirm(t)
	t.Setenv("EDITOR", writeSetFakeEditor(t, `grep -q '^c$' "$1"; printf 'updated\n' >> "$1"`))
	_, stderr, err = execSet(t, "set", "ED", "--editor", "--password", testPassword)
	if err != nil {
		t.Fatalf("set -e existing: %v", err)
	}
	if len(*prompts) != 0 {
		t.Fatalf("--editor must not ask to overwrite, got %q", *prompts)
	}
	if stderr != "Updated secret 'ED'\n" {
		t.Fatalf("stderr = %q", stderr)
	}
	if got := getSetSecret(t, "ED"); got != "a\tb\nc\nupdated\n" {
		t.Fatalf("value = %q", got)
	}

	// Unchanged save on an existing key and an empty save on a new key: No changes.
	t.Setenv("EDITOR", writeSetFakeEditor(t, `true`))
	for _, name := range []string{"ED", "NEVER"} {
		_, stderr, err = execSet(t, "set", name, "-e", "--password", testPassword)
		if err != nil {
			t.Fatalf("set -e %s unchanged: %v", name, err)
		}
		if stderr != "No changes.\n" {
			t.Fatalf("stderr = %q, want No changes.", stderr)
		}
	}
	if _, _, err := execCmd(t, "get", "NEVER", "--password", testPassword); err == nil {
		t.Fatal("NEVER must not be created by an empty editor session")
	}
}

func TestSet_editorPreValidatedBeforeAuth(t *testing.T) {
	setup(t)
	initVault(t)
	failPasswordPrompt(t)
	t.Setenv("OBSCURO_PASSWORD", "")
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "no-such-obscuro-editor-binary-xyz")

	_, _, err := execSet(t, "set", "K", "-e")
	if err == nil || !strings.Contains(err.Error(), "no-such-obscuro-editor-binary-xyz") {
		t.Fatalf("err = %v, want editor-not-found error", err)
	}
}

func TestSet_zeroArgs(t *testing.T) {
	setup(t)
	initVault(t)

	t.Run("non-TTY keeps usage error", func(t *testing.T) {
		withSetInteractive(t, false)
		_, _, err := execSet(t, "set", "--password", testPassword)
		if err == nil || !strings.Contains(err.Error(), "accepts 1 arg(s), received 0") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("TTY with value flag still needs KEY", func(t *testing.T) {
		withSetInteractive(t, true)
		withFakeKeyNames(t)
		_, _, err := execSet(t, "set", "--password", testPassword, "--value", "v")
		if err == nil || !strings.Contains(err.Error(), "accepts 1 arg(s), received 0") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("two args rejected", func(t *testing.T) {
		withSetInteractive(t, true)
		_, _, err := execSet(t, "set", "A", "B", "--password", testPassword, "--value", "v")
		if err == nil || !strings.Contains(err.Error(), "accepts 1 arg(s), received 2") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestSetInteractiveLoop_multipleEntries(t *testing.T) {
	setup(t)
	initVault(t)
	seedSetSecret(t, "OLD_KEY", "old-sentinel", "-n", "dev")

	withSetInteractive(t, true)
	t.Setenv("OBSCURO_PASSWORD", "")
	withFakePassword(t, testPassword) // exactly one authentication
	withFakeKeyNames(t, "FIRST_KEY", "OLD_KEY", "GEN_KEY", "SKIPPED_KEY", "OLD_KEY")
	prompts := withFakeConfirm(t,
		confirmReply{yes: true},         // add another (after FIRST_KEY)
		confirmReply{yes: true},         // overwrite OLD_KEY
		confirmReply{yes: true},         // add another
		confirmReply{yes: true},         // add another (after GEN_KEY)
		confirmReply{yes: true},         // add another (after SKIPPED_KEY cancelled)
		confirmReply{yes: false},        // overwrite OLD_KEY again: no
		confirmReply{err: ErrCancelled}, // add another: esc finishes
	)
	calls := withFakeSecretPrompt(t,
		value("first\tsentinel"),
		value("updated-sentinel"),
		generated,
		cancelled,
	)

	_, stderr, err := execSet(t, "set", "-n", "dev")
	if err != nil {
		t.Fatalf("interactive set: %v", err)
	}

	wantPrompts := []string{
		"Add another secret?",
		"Overwrite existing secret 'OLD_KEY'?",
		"Add another secret?",
		"Add another secret?",
		"Add another secret?",
		"Overwrite existing secret 'OLD_KEY'?",
		"Add another secret?",
	}
	if strings.Join(*prompts, "|") != strings.Join(wantPrompts, "|") {
		t.Fatalf("confirm prompts:\n got %q\nwant %q", *prompts, wantPrompts)
	}
	for _, c := range *calls {
		if !c.opts.AllowGenerate || !c.opts.AllowSwitchMultiline {
			t.Fatalf("loop value prompt must allow ctrl+g/ctrl+e, got %+v", c.opts)
		}
	}
	if (*calls)[0].label != "Value for FIRST_KEY:" {
		t.Fatalf("value prompt label = %q", (*calls)[0].label)
	}

	if got := getSetSecret(t, "FIRST_KEY", "-n", "dev"); got != "first\tsentinel" {
		t.Fatalf("FIRST_KEY = %q", got)
	}
	if got := getSetSecret(t, "OLD_KEY", "-n", "dev"); got != "updated-sentinel" {
		t.Fatalf("OLD_KEY = %q", got)
	}
	genVal := getSetSecret(t, "GEN_KEY", "-n", "dev")
	if len(genVal) != 43 {
		t.Fatalf("GEN_KEY = %q, want 43-char base64url", genVal)
	}
	if _, _, err := execCmd(t, "get", "SKIPPED_KEY", "-n", "dev", "--password", testPassword); err == nil {
		t.Fatal("SKIPPED_KEY must not be stored")
	}

	for _, want := range []string{
		"Created secret 'FIRST_KEY' in namespace 'dev'\n",
		"Updated secret 'OLD_KEY' in namespace 'dev'\n",
		"Secret 'SKIPPED_KEY' was not changed.\n",
		"Secret 'OLD_KEY' was not changed.\n",
		"Created 2 secrets in namespace 'dev': FIRST_KEY, GEN_KEY\n",
		"Updated 1 secret in namespace 'dev': OLD_KEY\n",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr missing %q:\n%s", want, stderr)
		}
	}
	assertNoLeak(t, "stderr", stderr, "first\tsentinel", "sentinel", genVal, testPassword)
}

func TestSetInteractiveLoop_forceNoOverwriteAndEmpty(t *testing.T) {
	setup(t)
	initVault(t)
	seedSetSecret(t, "A", "a1")
	withSetInteractive(t, true)

	t.Run("force", func(t *testing.T) {
		withFakeKeyNames(t, "A")
		withFakeConfirm(t, confirmReply{yes: false})
		withFakeSecretPrompt(t, value("a2"))
		_, stderr, err := execSet(t, "set", "--force", "--password", testPassword)
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		if !strings.Contains(stderr, "Updated 1 secret: A\n") {
			t.Fatalf("stderr = %q", stderr)
		}
		if got := getSetSecret(t, "A"); got != "a2" {
			t.Fatalf("A = %q", got)
		}
	})
	t.Run("no-overwrite", func(t *testing.T) {
		withFakeKeyNames(t, "A")
		withFakeConfirm(t, confirmReply{yes: false})
		withFakeSecretPrompt(t)
		_, stderr, err := execSet(t, "set", "--no-overwrite", "--password", testPassword)
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		if !strings.Contains(stderr, "Secret 'A' already exists; skipped (--no-overwrite).") || !strings.Contains(stderr, "No secrets were set.") {
			t.Fatalf("stderr = %q", stderr)
		}
	})
	t.Run("empty value skipped", func(t *testing.T) {
		withFakeKeyNames(t, "B")
		withFakeConfirm(t, confirmReply{yes: false})
		withFakeSecretPrompt(t, value(""))
		_, stderr, err := execSet(t, "set", "--password", testPassword)
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		if !strings.Contains(stderr, "Secret value cannot be empty; 'B' was not changed.") {
			t.Fatalf("stderr = %q", stderr)
		}
	})
	t.Run("cancel at first name", func(t *testing.T) {
		withFakeKeyNames(t)
		_, stderr, err := execSet(t, "set", "--password", testPassword)
		if err != nil {
			t.Fatalf("set: %v", err)
		}
		if !strings.HasSuffix(stderr, "No secrets were set.\n") {
			t.Fatalf("stderr = %q", stderr)
		}
	})
}

func TestValidateSecretKeyName(t *testing.T) {
	for _, ok := range []string{"A", "API_KEY", "K1", "A_B_C_9"} {
		if err := validateSecretKeyName(ok); err != nil {
			t.Fatalf("%q: unexpected error %v", ok, err)
		}
	}
	for _, bad := range []string{"", "lower", "1ABC", "_A", "A-B", "A B", "A\tB"} {
		if err := validateSecretKeyName(bad); err == nil {
			t.Fatalf("%q: expected error", bad)
		}
	}
}

func TestKeyNamePromptModel(t *testing.T) {
	update := func(m keyNamePromptModel, msg tea.Msg) (keyNamePromptModel, tea.Cmd) {
		u, cmd := m.Update(msg)
		return u.(keyNamePromptModel), cmd
	}
	m := newKeyNamePromptModel("Secret name:")
	m, _ = update(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("bad-name")})
	m, cmd := update(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.submitted || cmd != nil {
		t.Fatal("invalid name must not submit")
	}
	if !strings.Contains(m.View(), "invalid key name") {
		t.Fatalf("View() missing validation error:\n%s", m.View())
	}
	for range "bad-name" {
		m, _ = update(m, tea.KeyMsg{Type: tea.KeyBackspace})
	}
	if strings.Contains(m.View(), "invalid key name") {
		t.Fatal("editing should clear the validation error")
	}
	m, _ = update(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("GOOD_NAME")})
	m, cmd = update(m, tea.KeyMsg{Type: tea.KeyEnter})
	if !m.submitted || m.value != "GOOD_NAME" || cmd == nil {
		t.Fatalf("submitted=%v value=%q", m.submitted, m.value)
	}

	c := newKeyNamePromptModel("Secret name:")
	c, cmd = update(c, tea.KeyMsg{Type: tea.KeyEsc})
	if !c.cancelled || cmd == nil || !strings.Contains(c.View(), "(done)") {
		t.Fatalf("esc: cancelled=%v view=%q", c.cancelled, c.View())
	}
}

func TestPromptKeyNameFallback(t *testing.T) {
	run := func(input string) (string, error) {
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = inW.WriteString(input)
		_ = inW.Close()
		defer outR.Close()
		defer inR.Close()
		defer outW.Close()
		return promptKeyNameFallback(inR, outW, "Secret name:")
	}
	if got, err := run("MY_KEY\n"); err != nil || got != "MY_KEY" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := run("nope\n"); err == nil {
		t.Fatal("expected validation error")
	}
	if _, err := run(""); !errors.Is(err, ErrCancelled) {
		t.Fatalf("EOF err = %v, want ErrCancelled", err)
	}
}

// A secret saved by another process while set waits for input (value prompt,
// editor, or interactive loop) must survive set's own save.
func TestSet_keepsSecretsSavedWhilePrompting(t *testing.T) {
	setup(t)
	initVault(t)
	withSetInteractive(t, true)

	concurrent := func(name string) func() (secretPromptResult, error) {
		return func() (secretPromptResult, error) {
			secrets, err := store.LoadNamespaceSecrets(namespace)
			if err != nil {
				t.Fatal(err)
			}
			secrets[name] = "v2:placeholder"
			if err := store.SaveNamespaceSecrets(namespace, secrets); err != nil {
				t.Fatal(err)
			}
			return secretPromptResult{Value: "mine"}, nil
		}
	}

	withFakeSecretPrompt(t, concurrent("OTHER_SINGLE"), concurrent("OTHER_LOOP"))
	if _, _, err := execSet(t, "set", "MINE", "--password", testPassword); err != nil {
		t.Fatalf("set: %v", err)
	}
	withFakeKeyNames(t, "MINE_LOOP")
	withFakeConfirm(t, confirmReply{yes: false})
	withFakePassword(t, testPassword)
	t.Setenv("OBSCURO_PASSWORD", "")
	if _, _, err := execSet(t, "set"); err != nil {
		t.Fatalf("interactive set: %v", err)
	}

	secrets, err := store.LoadNamespaceSecrets(namespace)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"MINE", "OTHER_SINGLE", "MINE_LOOP", "OTHER_LOOP"} {
		if _, ok := secrets[name]; !ok {
			t.Fatalf("secret %s was lost; have %v", name, secrets)
		}
	}
}
