package cmd

import (
	"math/rand"
	"strings"
	"testing"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// TestPromptSecretModel_RandomEditingInvariants drives the custom secret
// buffer with random keys, pastes, and window sizes, and checks that the
// cursor stays in bounds, the buffer stays valid UTF-8, the revealed frame
// fits the terminal, and no final View() contains the value.
func TestPromptSecretModel_RandomEditingInvariants(t *testing.T) {
	alphabet := []string{"a", "Z", "7", " ", "\t", "\x01", "\x7f", "\u0085", "é", "世", "🔑", "e\u0301", "\n", "\r\n", "\r"}
	keys := []tea.KeyType{
		tea.KeyBackspace, tea.KeyCtrlH, tea.KeyDelete, tea.KeyLeft, tea.KeyRight, tea.KeyUp, tea.KeyDown,
		tea.KeyHome, tea.KeyEnd, tea.KeyCtrlA, tea.KeyCtrlE, tea.KeyCtrlB, tea.KeyCtrlF,
		tea.KeyCtrlU, tea.KeyCtrlK, tea.KeyCtrlW, tea.KeyCtrlD, tea.KeyTab, tea.KeySpace, tea.KeyCtrlR, tea.KeyEnter,
	}
	rng := rand.New(rand.NewSource(91))
	for iter := 0; iter < 400; iter++ {
		opts := secretPromptOptions{
			AllowMultiline:       rng.Intn(2) == 0,
			StartMultiline:       rng.Intn(3) == 0,
			AllowSwitchMultiline: rng.Intn(2) == 0,
		}
		m := newSecretPromptModelWithOptions("V:", opts)
		width, height := 10+rng.Intn(100), 1+rng.Intn(30)
		updated, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
		m = updated.(secretPromptModel)

		for step := 0; step < 200 && !m.submitted && !m.cancelled; step++ {
			switch r := rng.Intn(10); {
			case r < 4:
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(alphabet[rng.Intn(len(alphabet))])})
			case r < 5:
				var b strings.Builder
				for n := rng.Intn(20); n > 0; n-- {
					b.WriteString(alphabet[rng.Intn(len(alphabet))])
				}
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(b.String()), Paste: true})
			case r < 6:
				width, height = 10+rng.Intn(100), 1+rng.Intn(30)
				updated, _ := m.Update(tea.WindowSizeMsg{Width: width, Height: height})
				m = updated.(secretPromptModel)
			default:
				k := keys[rng.Intn(len(keys))]
				if k == tea.KeyEnter && !m.multiline && rng.Intn(4) != 0 {
					continue
				}
				m, _ = sendKey(m, tea.KeyMsg{Type: k})
			}

			if m.cursor < 0 || m.cursor > len(m.buf) {
				t.Fatalf("iter %d step %d: cursor %d out of [0,%d]", iter, step, m.cursor, len(m.buf))
			}
			if !utf8.ValidString(string(m.buf)) {
				t.Fatalf("iter %d: invalid UTF-8 in buffer", iter)
			}
			if !m.multiline && strings.ContainsAny(string(m.buf), "\r\n") {
				t.Fatalf("iter %d: single-line buffer contains a line break: %q", iter, string(m.buf))
			}
			if strings.Contains(string(m.buf), "\r") {
				t.Fatalf("iter %d: buffer contains CR: %q", iter, string(m.buf))
			}
			v := m.View()
			if m.multiline && m.revealed && height >= 4 && !m.submitted && !m.cancelled {
				lines := strings.Split(strings.TrimSuffix(v, "\n"), "\n")
				if len(lines) < 3 {
					t.Fatalf("iter %d: short revealed frame %q (cursor %d, buf %q)", iter, v, m.cursor, string(m.buf))
				}
				if len(lines) > height-1 {
					t.Fatalf("iter %d: revealed frame %d lines, height %d", iter, len(lines), height)
				}
				for _, line := range lines[1 : len(lines)-1] {
					if w := lipgloss.Width(line); width >= minAreaWidth+areaGutterWidth+1 && w > width {
						t.Fatalf("iter %d: row %q is %d cells, width %d", iter, line, w, width)
					}
				}
			}
			if strings.ContainsAny(v, "\x01\x7f\t\u0085") {
				t.Fatalf("iter %d: View() contains a raw control character: %q", iter, v)
			}
		}

		if !m.submitted && !m.cancelled {
			if m.multiline {
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyCtrlS})
			} else {
				m, _ = sendKey(m, tea.KeyMsg{Type: tea.KeyEnter})
			}
		}
		final := m.View()
		if strings.Count(final, "\n") != 1 {
			t.Fatalf("iter %d: final View() is not one line: %q", iter, final)
		}
		for _, r := range m.value {
			if r != '•' && r != ' ' && r != '\n' && strings.ContainsRune(final, r) && !strings.ContainsRune("0123456789(),achrlinesV:", r) {
				t.Fatalf("iter %d: final View() %q contains value rune %q", iter, final, r)
			}
		}
	}
}
