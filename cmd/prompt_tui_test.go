package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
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
	if got := string(m.buf); got != "s3cr3t-pas!" {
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
	if got := string(m.buf); got != "pasted-master-pw" {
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

func pasteRunes(m secretPromptModel, s string) secretPromptModel {
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s), Paste: true})
	return m
}

func viewLines(view string) int {
	return strings.Count(view, "\n")
}

func TestPromptSecretModel_TabsAndControlCharsAreVerbatim(t *testing.T) {
	cases := []struct {
		name           string
		allowMultiline bool
		submit         tea.KeyType
		build          func(m secretPromptModel) secretPromptModel
		want           string
	}{
		{
			name: "single-line paste a\\tb (master password prompt)", submit: tea.KeyEnter,
			build: func(m secretPromptModel) secretPromptModel { return pasteRunes(m, "a\tb") },
			want:  "a\tb",
		},
		{
			name: "single-line paste a\\tb (secret prompt)", allowMultiline: true, submit: tea.KeyEnter,
			build: func(m secretPromptModel) secretPromptModel { return pasteRunes(m, "a\tb") },
			want:  "a\tb",
		},
		{
			name: "typed Tab key in password", submit: tea.KeyEnter,
			build: func(m secretPromptModel) secretPromptModel {
				m = typeRunes(m, "pa")
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyTab})
				return typeRunes(m, "ss")
			},
			want: "pa\tss",
		},
		{
			name: "single-line paste keeps C0, DEL and C1 controls", submit: tea.KeyEnter,
			build: func(m secretPromptModel) secretPromptModel { return pasteRunes(m, "a\x01b\x1bc\x7fd\u0085e\x00f") },
			want:  "a\x01b\x1bc\x7fd\u0085e\x00f",
		},
		{
			name: "multiline paste with tabs", allowMultiline: true, submit: tea.KeyCtrlS,
			build: func(m secretPromptModel) secretPromptModel {
				return pasteRunes(m, "name\tvalue\n\tindented:\t1\n\t\tdeeper\n")
			},
			want: "name\tvalue\n\tindented:\t1\n\t\tdeeper\n",
		},
		{
			name: "issue #95 repro", allowMultiline: true, submit: tea.KeyCtrlS,
			build: func(m secretPromptModel) secretPromptModel { return pasteRunes(m, "a\tb\nc\x01d\r\ne\n") },
			want:  "a\tb\nc\x01d\ne\n",
		},
		{
			name: "PEM with CRLF line endings", allowMultiline: true, submit: tea.KeyCtrlD,
			build: func(m secretPromptModel) secretPromptModel {
				return pasteRunes(m, "-----BEGIN CERTIFICATE-----\r\nMIIB\tIjAN+/==\r\n-----END CERTIFICATE-----\r\n")
			},
			// Line endings are normalized to \n (terminals deliver pasted
			// newlines as \r); every other byte is kept.
			want: "-----BEGIN CERTIFICATE-----\nMIIB\tIjAN+/==\n-----END CERTIFICATE-----\n",
		},
		{
			name: "multiline typed tab and enter", allowMultiline: true, submit: tea.KeyCtrlS,
			build: func(m secretPromptModel) secretPromptModel {
				m = pasteRunes(m, "k:\n")
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyTab})
				m = typeRunes(m, "v")
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
				return typeRunes(m, "z")
			},
			want: "k:\n\tv\nz",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newSecretPromptModel("Label:", tc.allowMultiline)
			m = tc.build(m)
			m, cmd := sendKey(m, tea.KeyMsg{Type: tc.submit})
			if !m.submitted || cmd == nil {
				t.Fatalf("not submitted (multiline=%v)", m.multiline)
			}
			if m.value != tc.want {
				t.Fatalf("value = %q, want %q", m.value, tc.want)
			}
			if v := m.View(); strings.ContainsAny(v, "\t\x01\x1b\x7f") || strings.Contains(v, tc.want) {
				t.Fatalf("final View() leaked value or raw control bytes: %q", v)
			}
		})
	}
}

func TestPromptSecretModel_RevealedViewShowsControlPictures(t *testing.T) {
	for _, multiline := range []bool{false, true} {
		m := newSecretPromptModelWithOptions("Label:", secretPromptOptions{StartMultiline: multiline})
		m = pasteRunes(m, "a\tb\x01c")
		m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
		v := m.View()
		if !strings.Contains(v, "a␉b␁c") {
			t.Fatalf("multiline=%v: revealed View() should render control pictures, got %q", multiline, v)
		}
		if strings.ContainsAny(v, "\t\x01") {
			t.Fatalf("multiline=%v: revealed View() wrote raw control bytes: %q", multiline, v)
		}
		if string(m.buf) != "a\tb\x01c" {
			t.Fatalf("buffer changed by rendering: %q", string(m.buf))
		}
	}
}

func TestPromptSecretModel_StartMultilineEntry(t *testing.T) {
	m := newSecretPromptModelWithOptions("Enter secret value:", secretPromptOptions{StartMultiline: true})
	if !m.multiline {
		t.Fatal("StartMultiline must begin in multiline mode")
	}
	if v := m.View(); !strings.Contains(v, "0 lines, 0 chars") || !strings.Contains(v, "ctrl+s/ctrl+d save") {
		t.Fatalf("initial multiline View() = %q", v)
	}
	m = typeRunes(m, "line one")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	m = typeRunes(m, "two")
	if v := m.View(); strings.Contains(v, "line one") || !strings.Contains(v, "2 lines, 12 chars") {
		t.Fatalf("masked multiline View() = %q", v)
	}
	// Cursor editing across lines: up to line 1, end, append.
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyUp})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlE})
	m = typeRunes(m, "!")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyDown})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyBackspace})
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlD})
	if m.value != "line one!\ntw" {
		t.Fatalf("value = %q", m.value)
	}
	if v := m.View(); !strings.Contains(v, "(2 lines, 12 chars)") || strings.Contains(v, "line one") {
		t.Fatalf("final View() = %q", v)
	}
}

func TestPromptSecretModel_CtrlESwitchesToMultiline(t *testing.T) {
	m := newSecretPromptModelWithOptions("Value:", secretPromptOptions{AllowSwitchMultiline: true, AllowGenerate: true})
	if v := m.View(); !strings.Contains(v, "enter submit • ctrl+e multiline • ctrl+g generate • ctrl+r show/hide • esc/ctrl+c cancel") {
		t.Fatalf("help line missing shortcuts: %q", v)
	}
	m = typeRunes(m, "abc")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlE})
	if !m.multiline {
		t.Fatal("ctrl+e should switch to multiline")
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.submitted {
		t.Fatal("enter must insert a newline in multiline mode")
	}
	m = typeRunes(m, "d")
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
	if m.value != "abc\nd" {
		t.Fatalf("value = %q", m.value)
	}

	// Without the option, ctrl+e only moves to the end of the line.
	p := newSecretPromptModel("Enter master password: ", false)
	p = typeRunes(p, "ac")
	p, _ = sendKey(p, tea.KeyMsg{Type: tea.KeyHome})
	p, _ = sendKey(p, tea.KeyMsg{Type: tea.KeyCtrlE})
	p = typeRunes(p, "!")
	if p.multiline || string(p.buf) != "ac!" {
		t.Fatalf("multiline=%v buf=%q", p.multiline, string(p.buf))
	}
}

func TestPromptSecretModel_CtrlGGenerate(t *testing.T) {
	m := newSecretPromptModelWithOptions("Value:", secretPromptOptions{AllowGenerate: true})
	m = typeRunes(m, "typed")
	m, cmd := sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlG})
	if !m.submitted || !m.generate || cmd == nil {
		t.Fatalf("submitted=%v generate=%v", m.submitted, m.generate)
	}
	if v := m.View(); !strings.Contains(v, "(generated)") || strings.Contains(v, "typed") {
		t.Fatalf("View() = %q", v)
	}

	p := newSecretPromptModel("Enter master password: ", false)
	p, cmd = sendKey(p, tea.KeyMsg{Type: tea.KeyCtrlG})
	if p.submitted || p.generate || cmd != nil {
		t.Fatal("ctrl+g must be ignored when generation is not allowed")
	}
}

func TestPromptSecretModel_RevealedHeightCappedToTerminal(t *testing.T) {
	var lines []string
	for i := 1; i <= 50; i++ {
		lines = append(lines, fmt.Sprintf("secret-line-%02d", i))
	}
	pem := strings.Join(lines, "\n")

	for _, height := range []int{24, 10, 4, 2} {
		t.Run(fmt.Sprintf("height=%d", height), func(t *testing.T) {
			m := newSecretPromptModel("Enter secret value:", true)
			updated, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: height})
			m = updated.(secretPromptModel)
			m = pasteRunes(m, pem)
			m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})

			v := m.View()
			if got := viewLines(v); got > max(height, 3) {
				t.Fatalf("revealed View() has %d lines, terminal height %d:\n%s", got, height, v)
			}
			if got := viewLines(v); height >= 4 && got > height-1 {
				t.Fatalf("revealed View() has %d lines, want <= %d to leave the cursor row", got, height-1)
			}
			if !strings.Contains(v, "secret-line-50") {
				t.Fatalf("cursor line must be visible:\n%s", v)
			}
			if strings.Contains(v, "secret-line-01") {
				t.Fatalf("first line should be scrolled out of the capped area:\n%s", v)
			}
			if !strings.Contains(v, "of 50") {
				t.Fatalf("footer should show the visible row range:\n%s", v)
			}

			// Scroll back to the top with the cursor.
			for i := 0; i < 49; i++ {
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyUp})
			}
			v = m.View()
			if !strings.Contains(v, "secret-line-01") || strings.Contains(v, "secret-line-50") {
				t.Fatalf("after scrolling up:\n%s", v)
			}

			m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
			final := m.View()
			if strings.Contains(final, "secret-line") || viewLines(final) != 1 {
				t.Fatalf("final View() must be a masked one-line summary:\n%s", final)
			}
			if m.value != pem {
				t.Fatal("value changed")
			}
		})
	}
}

func TestPromptSecretModel_RevealedSoftWrapsLongLines(t *testing.T) {
	m := newSecretPromptModelWithOptions("V:", secretPromptOptions{StartMultiline: true})
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 30, Height: 20})
	m = updated.(secretPromptModel)
	long := strings.Repeat("x", 100)
	m = pasteRunes(m, long)
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlR})
	for _, line := range strings.Split(strings.TrimRight(m.View(), "\n"), "\n")[1:] {
		if strings.HasPrefix(line, "[") {
			continue
		}
		if w := lipgloss.Width(line); w > 30 {
			t.Fatalf("row %q is %d cells wide, terminal is 30", line, w)
		}
	}
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
	if m.value != long {
		t.Fatal("soft wrap must not change the value")
	}
}

func TestPromptSecretModel_CopyOnWriteBuffer(t *testing.T) {
	m := newSecretPromptModel("P:", false)
	m = typeRunes(m, "abc")
	before := m
	m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyLeft})
	m = typeRunes(m, "X")
	if string(before.buf) != "abc" || string(m.buf) != "abXc" {
		t.Fatalf("before=%q after=%q", string(before.buf), string(m.buf))
	}
}

func TestConfirmPromptModel_ViewShowsEnterDefault(t *testing.T) {
	if v := newConfirmPromptModel("Overwrite existing secret 'K'?", false).View(); !strings.Contains(v, "enter = no") {
		t.Fatalf("defaultYes=false view = %q", v)
	}
	if v := newConfirmPromptModel("Store password?", true).View(); !strings.Contains(v, "enter = yes") {
		t.Fatalf("defaultYes=true view = %q", v)
	}
}
