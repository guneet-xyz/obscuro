package cmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func sendKey(m secretPromptModel, msg tea.KeyMsg) (secretPromptModel, tea.Cmd) {
	updated, cmd := m.Update(msg)
	return updated.(secretPromptModel), cmd
}

func typeRunes(m secretPromptModel, s string) secretPromptModel {
	for _, r := range s {
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return m
}

func TestPromptSecretModel_TypingMasksAndUpdatesCharCount(t *testing.T) {
	m := newSecretPromptModel("Enter master password: ", false)

	view0 := m.View()
	if !strings.Contains(view0, "0 chars") {
		t.Fatalf("initial View() missing '0 chars':\n%s", view0)
	}
	if !strings.Contains(view0, "enter submit • ctrl+r show/hide • esc/ctrl+c cancel") {
		t.Fatalf("initial View() missing help line:\n%s", view0)
	}

	secret := "s3cr3t-pass!"
	m = typeRunes(m, secret)

	view := m.View()
	if strings.Contains(view, secret) {
		t.Fatalf("View() leaked plaintext secret while masked:\n%s", view)
	}
	if !strings.Contains(view, "••••••••••••") {
		t.Fatalf("View() missing masked bullets:\n%s", view)
	}
	if !strings.Contains(view, "12 chars") {
		t.Fatalf("View() missing live char count '12 chars':\n%s", view)
	}

	// Cursor editing: left arrow + backspace removes 's' before '!'.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyBackspace})
	if got := m.input.Value(); got != "s3cr3t-pas!" {
		t.Fatalf("after left+backspace got %q, want %q", got, "s3cr3t-pas!")
	}
	if !strings.Contains(m.View(), "11 chars") {
		t.Fatalf("View() after backspace missing '11 chars':\n%s", m.View())
	}

	// Submit via Enter.
	m, cmd := sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if !m.submitted || m.cancelled {
		t.Fatalf("after Enter: submitted=%v cancelled=%v, want submitted=true cancelled=false", m.submitted, m.cancelled)
	}
	if cmd == nil {
		t.Fatal("expected tea.Quit cmd on Enter")
	}
	if m.value != "s3cr3t-pas!" {
		t.Fatalf("submitted value = %q, want %q", m.value, "s3cr3t-pas!")
	}
	finalView := m.View()
	if strings.Contains(finalView, "s3cr3t-pas!") {
		t.Fatalf("final View() leaked plaintext secret:\n%s", finalView)
	}
}

func TestPromptSecretModel_CtrlRTogglesReveal(t *testing.T) {
	m := newSecretPromptModel("Enter master password: ", false)
	m = typeRunes(m, "visible-test")

	if strings.Contains(m.View(), "visible-test") {
		t.Fatalf("expected secret masked before Ctrl+R:\n%s", m.View())
	}

	// Press Ctrl+R to reveal.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
	if !m.revealed {
		t.Fatal("expected m.revealed = true after first Ctrl+R")
	}
	revealedView := m.View()
	if !strings.Contains(revealedView, "visible-test") {
		t.Fatalf("expected plaintext in View() when revealed:\n%s", revealedView)
	}
	if !strings.Contains(revealedView, "[visible]") {
		t.Fatalf("expected [visible] indicator when revealed:\n%s", revealedView)
	}

	// Submitting while revealed must still mask the final rendered line.
	submittedModel, _ := sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if strings.Contains(submittedModel.View(), "visible-test") {
		t.Fatalf("submitted View() must not leave revealed plaintext in scrollback:\n%s", submittedModel.View())
	}

	// Press Ctrl+R again to hide.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
	if m.revealed {
		t.Fatal("expected m.revealed = false after second Ctrl+R")
	}
	hiddenView := m.View()
	if strings.Contains(hiddenView, "visible-test") {
		t.Fatalf("expected secret hidden again after second Ctrl+R:\n%s", hiddenView)
	}
}

func TestPromptSecretModel_CancelCtrlCAndEsc(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  tea.KeyMsg
	}{
		{"ctrl+c", tea.KeyMsg{Type: tea.KeyCtrlC}},
		{"esc", tea.KeyMsg{Type: tea.KeyEsc}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newSecretPromptModel("Enter master password: ", false)
			m = typeRunes(m, "partial-secret")

			m, cmd := sendKey(m, tc.key)
			if !m.cancelled {
				t.Fatalf("expected cancelled=true on %s", tc.name)
			}
			if m.submitted {
				t.Fatalf("expected submitted=false on %s", tc.name)
			}
			if cmd == nil {
				t.Fatalf("expected tea.Quit cmd on %s", tc.name)
			}
			view := m.View()
			if !strings.Contains(view, "(cancelled)") {
				t.Fatalf("cancelled View() missing '(cancelled)':\n%s", view)
			}
			if strings.Contains(view, "partial-secret") {
				t.Fatalf("cancelled View() leaked partial secret:\n%s", view)
			}
		})
	}
}

func TestPromptSecretModel_MultilinePastePreservesPEMVerbatim(t *testing.T) {
	pemKey := strings.Join([]string{
		"-----BEGIN PRIVATE KEY-----",
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7",
		"second-line-of-key-material+0123456789/==",
		"-----END PRIVATE KEY-----",
	}, "\n")

	for _, submit := range []struct {
		name string
		key  tea.KeyMsg
	}{
		{"ctrl+s", tea.KeyMsg{Type: tea.KeyCtrlS}},
		{"ctrl+d", tea.KeyMsg{Type: tea.KeyCtrlD}},
	} {
		t.Run(submit.name, func(t *testing.T) {
			m := newSecretPromptModel("Enter secret value: ", true)

			// Simulate bracketed paste with CRLF line endings from clipboard.
			crlfPEM := strings.ReplaceAll(pemKey, "\n", "\r\n")
			m, _ = sendKey(m, tea.KeyMsg{
				Type:  tea.KeyRunes,
				Runes: []rune(crlfPEM),
				Paste: true,
			})

			if !m.multiline {
				t.Fatal("expected multiline=true after pasting multiline PEM key")
			}

			// Hidden view must show line/char summary and MUST NOT leak plaintext.
			hiddenView := m.View()
			if !strings.Contains(hiddenView, "4 lines") {
				t.Fatalf("multiline hidden View() missing '4 lines':\n%s", hiddenView)
			}
			if !strings.Contains(hiddenView, "ctrl+s/ctrl+d save") {
				t.Fatalf("multiline hidden View() missing save hint:\n%s", hiddenView)
			}
			if strings.Contains(hiddenView, "BEGIN PRIVATE KEY") || strings.Contains(hiddenView, "MIIEvQIB") {
				t.Fatalf("multiline hidden View() leaked plaintext PEM:\n%s", hiddenView)
			}

			// Ctrl+R reveals the textarea with the PEM content.
			m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
			if !m.revealed {
				t.Fatal("expected revealed=true in multiline mode after Ctrl+R")
			}
			if !strings.Contains(m.View(), "BEGIN PRIVATE KEY") {
				t.Fatalf("multiline revealed View() missing PEM content:\n%s", m.View())
			}

			// Submit via Ctrl+S / Ctrl+D preserves all lines verbatim.
			m, cmd := sendKey(m, submit.key)
			if !m.submitted || m.cancelled {
				t.Fatalf("after %s: submitted=%v cancelled=%v", submit.name, m.submitted, m.cancelled)
			}
			if cmd == nil {
				t.Fatalf("expected tea.Quit cmd on %s", submit.name)
			}
			if m.value != pemKey {
				t.Fatalf("multiline value mismatch:\ngot:\n%q\nwant:\n%q", m.value, pemKey)
			}
			if strings.Contains(m.View(), "BEGIN PRIVATE KEY") {
				t.Fatalf("final multiline View() leaked PEM content:\n%s", m.View())
			}
		})
	}
}

func TestPromptSecretModel_SingleLinePasteStripsTrailingCRLF(t *testing.T) {
	m := newSecretPromptModel("Enter master password: ", false)

	// Paste a single-line password with trailing \r\n (e.g., copied from a terminal).
	m, _ = sendKey(m, tea.KeyMsg{
		Type:  tea.KeyRunes,
		Runes: []rune("pasted-master-pw\r\n"),
		Paste: true,
	})

	if m.multiline {
		t.Fatal("master password prompt (allowMultiline=false) must not switch to multiline mode")
	}
	if m.submitted {
		t.Fatal("trailing newline on paste must not auto-submit or leak")
	}
	if got := m.input.Value(); got != "pasted-master-pw" {
		t.Fatalf("input value = %q, want %q", got, "pasted-master-pw")
	}

	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.value != "pasted-master-pw" {
		t.Fatalf("submitted value = %q, want %q", m.value, "pasted-master-pw")
	}
}

func TestPromptPasswordConfirmed_RetriesAndSucceeds(t *testing.T) {
	withFakePassword(t, "typo-1", "typo-2", "matched-pw", "matched-pw")

	var errBuf bytes.Buffer
	got, err := promptPasswordConfirmedTo(&errBuf, "Enter master password: ", "Confirm master password: ")
	if err != nil {
		t.Fatalf("promptPasswordConfirmedTo returned err=%v, want nil", err)
	}
	if got != "matched-pw" {
		t.Fatalf("got %q, want %q", got, "matched-pw")
	}
	if !strings.Contains(errBuf.String(), "Passwords do not match — try again.") {
		t.Fatalf("expected mismatch retry message, got stderr:\n%s", errBuf.String())
	}
}

func TestPromptPasswordConfirmed_RetriesOnEmptyThenSucceeds(t *testing.T) {
	withFakePassword(t, "   ", "good-pw", "good-pw")

	var errBuf bytes.Buffer
	got, err := promptPasswordConfirmedTo(&errBuf, "Enter master password: ", "Confirm master password: ")
	if err != nil {
		t.Fatalf("promptPasswordConfirmedTo returned err=%v, want nil", err)
	}
	if got != "good-pw" {
		t.Fatalf("got %q, want %q", got, "good-pw")
	}
	if !strings.Contains(errBuf.String(), "Password cannot be empty — try again.") {
		t.Fatalf("expected empty password retry message, got stderr:\n%s", errBuf.String())
	}
}

func TestPromptPasswordConfirmed_AbortsAfterMaxRetries(t *testing.T) {
	withFakePassword(t, "a", "b", "c", "d", "e", "f")

	var errBuf bytes.Buffer
	_, err := promptPasswordConfirmedTo(&errBuf, "Enter master password: ", "Confirm master password: ")
	if !errors.Is(err, errPasswordMismatch) {
		t.Fatalf("err = %v, want errPasswordMismatch", err)
	}
	if count := strings.Count(errBuf.String(), "Passwords do not match — try again."); count != maxPasswordConfirmAttempts-1 {
		t.Fatalf("retry notice count = %d, want %d\nstderr:\n%s", count, maxPasswordConfirmAttempts-1, errBuf.String())
	}
}

func TestPromptPasswordConfirmed_AbortsOnCancellationDuringRetry(t *testing.T) {
	orig := promptPasswordFn
	call := 0
	promptPasswordFn = func(_ string) (string, error) {
		call++
		switch call {
		case 1:
			return "first", nil
		case 2:
			return "second", nil
		default:
			return "", ErrCancelled
		}
	}
	t.Cleanup(func() { promptPasswordFn = orig })

	var errBuf bytes.Buffer
	_, err := promptPasswordConfirmedTo(&errBuf, "Enter master password: ", "Confirm master password: ")
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v, want ErrCancelled", err)
	}
}

func TestPromptSecretTUI_NonTTYFallback(t *testing.T) {
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe in: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe out: %v", err)
	}
	if _, err := inW.WriteString("pipe-secret-val\r\n"); err != nil {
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

	got, err := promptSecretValue("Enter secret value: ", true)
	if err != nil {
		t.Fatalf("promptSecretValue fallback err = %v", err)
	}
	if got != "pipe-secret-val" {
		t.Fatalf("got %q, want %q", got, "pipe-secret-val")
	}

	written, err := io.ReadAll(outR)
	_ = outR.Close()
	if err != nil {
		t.Fatalf("read fake tty out: %v", err)
	}
	if string(written) != "Enter secret value: " {
		t.Fatalf("prompt written = %q, want %q", string(written), "Enter secret value: ")
	}
}

func TestPromptConfirmYN_NonTTYFallbackAndModel(t *testing.T) {
	t.Run("model_keys", func(t *testing.T) {
		cases := []struct {
			name       string
			defaultYes bool
			key        tea.KeyMsg
			wantVal    bool
			wantCancel bool
		}{
			{"y", false, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}}, true, false},
			{"n", true, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}}, false, false},
			{"enter_default_yes", true, tea.KeyMsg{Type: tea.KeyEnter}, true, false},
			{"enter_default_no", false, tea.KeyMsg{Type: tea.KeyEnter}, false, false},
			{"esc_cancel", true, tea.KeyMsg{Type: tea.KeyEsc}, false, true},
			{"ctrl_c_cancel", true, tea.KeyMsg{Type: tea.KeyCtrlC}, false, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := newConfirmPromptModel("Continue? [Y/n] ", tc.defaultYes)
				updated, cmd := m.Update(tc.key)
				fm := updated.(confirmPromptModel)
				if cmd == nil {
					t.Fatal("expected tea.Quit cmd")
				}
				if fm.cancelled != tc.wantCancel {
					t.Fatalf("cancelled = %v, want %v", fm.cancelled, tc.wantCancel)
				}
				if !tc.wantCancel && (!fm.submitted || fm.value != tc.wantVal) {
					t.Fatalf("submitted=%v value=%v, want submitted=true value=%v", fm.submitted, fm.value, tc.wantVal)
				}
			})
		}
	})

	t.Run("fallback_pipe", func(t *testing.T) {
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = inW.WriteString("\n")
		_ = inW.Close()

		origOpen := openTTYIOFn
		openTTYIOFn = func() (*os.File, *os.File, func(), error) {
			return inR, outW, func() {
				_ = inR.Close()
				_ = outW.Close()
			}, nil
		}
		t.Cleanup(func() { openTTYIOFn = origOpen })

		got, err := promptConfirmYN("Store password? [Y/n] ", true)
		if err != nil {
			t.Fatalf("promptConfirmYN fallback err = %v", err)
		}
		if !got {
			t.Fatal("expected defaultYes=true on empty Enter")
		}
		outBytes, _ := io.ReadAll(outR)
		_ = outR.Close()
		if string(outBytes) != "Store password? [Y/n] " {
			t.Fatalf("prompt written = %q, want %q", string(outBytes), "Store password? [Y/n] ")
		}
	})
}
