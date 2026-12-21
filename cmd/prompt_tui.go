package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/textarea"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
	"golang.org/x/term"
)

const (
	maxPasswordConfirmAttempts = 3
	defaultInputWidth          = 48
	defaultAreaWidth           = 64
	minAreaHeight              = 4
	maxAreaHeight              = 12
	maxSubmittedBullets        = 12
)

var (
	errPasswordEmpty    = errors.New("password cannot be empty")
	errPasswordMismatch = errors.New("passwords do not match")

	// promptSecretFn is the test seam for prompting for secret values (single-line
	// or multiline-paste capable). Production wiring points to promptSecretTUI.
	promptSecretFn = promptSecretTUI

	// promptConfirmFn is the test seam for interactive Y/N confirmation prompts.
	// Production wiring points to promptConfirmYNTUI.
	promptConfirmFn = promptConfirmYNTUI

	// ANSI-16 safe styles matching cmd/backend_tui.go.
	promptLabelStyle = lipgloss.NewStyle().Bold(true)
	promptMutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	promptWarnStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	promptOkStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
)

// promptSecretValue prompts interactively for a secret value. When allowMultiline
// is true, pasting text with newlines transitions seamlessly into multiline capture
// mode so multi-line credentials (PEM keys, JSON, etc.) are preserved verbatim.
func promptSecretValue(label string, allowMultiline bool) (string, error) {
	return promptSecretFn(label, allowMultiline)
}

// promptConfirmYN prompts the user for a yes/no confirmation on the TTY.
// Pressing Enter selects defaultYes. Pressing Esc or Ctrl+C returns ErrCancelled.
func promptConfirmYN(prompt string, defaultYes bool) (bool, error) {
	return promptConfirmFn(prompt, defaultYes)
}

// promptPasswordConfirmed prompts for a password and confirmation with up to
// maxPasswordConfirmAttempts inline retries on empty input or mismatch.
// It calls promptPasswordFn so existing test seams continue to work unchanged.
func promptPasswordConfirmed(label, confirmLabel string) (string, error) {
	return promptPasswordConfirmedTo(os.Stderr, label, confirmLabel)
}

// promptPasswordConfirmedTo is like promptPasswordConfirmed, writing inline
// retry messages to errOut.
func promptPasswordConfirmedTo(errOut io.Writer, label, confirmLabel string) (string, error) {
	var lastErr error
	for attempt := 0; attempt < maxPasswordConfirmAttempts; attempt++ {
		pw1, err := promptPasswordFn(label)
		if err != nil {
			// If the user explicitly cancelled, or this is the first attempt
			// (no prior validation error), surface the prompt error directly.
			// If a retry hits an exhausted non-interactive test stub or EOF,
			// preserve the validation error that triggered the retry.
			if errors.Is(err, ErrCancelled) || lastErr == nil {
				return "", err
			}
			return "", lastErr
		}
		if strings.TrimSpace(pw1) == "" {
			lastErr = errPasswordEmpty
			if attempt+1 < maxPasswordConfirmAttempts {
				fmt.Fprintln(errOut, "Password cannot be empty — try again.")
				continue
			}
			return "", errPasswordEmpty
		}

		pw2, err := promptPasswordFn(confirmLabel)
		if err != nil {
			return "", err
		}
		if pw1 != pw2 {
			lastErr = errPasswordMismatch
			if attempt+1 < maxPasswordConfirmAttempts {
				fmt.Fprintln(errOut, "Passwords do not match — try again.")
				continue
			}
			return "", errPasswordMismatch
		}

		return pw1, nil
	}
	return "", lastErr
}

// secretPromptModel is an inline (non-alt-screen) Bubble Tea prompt for master
// passwords and secret values. It supports masked bullet echo, live character
// count, Ctrl+R reveal toggle, native bracketed paste, cursor editing, and
// automatic multiline capture when allowMultiline is enabled.
type secretPromptModel struct {
	label          string
	allowMultiline bool

	input     textinput.Model
	area      textarea.Model
	multiline bool

	revealed  bool
	submitted bool
	cancelled bool
	value     string
	width     int
}

func newSecretPromptModel(label string, allowMultiline bool) secretPromptModel {
	ti := textinput.New()
	ti.Prompt = ""
	ti.EchoMode = textinput.EchoPassword
	ti.EchoCharacter = '•'
	ti.CharLimit = 0
	ti.Width = defaultInputWidth
	ti.Focus()

	ta := textarea.New()
	ta.CharLimit = 0
	ta.MaxHeight = 0
	ta.MaxWidth = 0
	ta.ShowLineNumbers = true
	ta.SetWidth(defaultAreaWidth)
	ta.SetHeight(minAreaHeight)

	return secretPromptModel{
		label:          strings.TrimRight(label, " "),
		allowMultiline: allowMultiline,
		input:          ti,
		area:           ta,
	}
}

func (m secretPromptModel) Init() tea.Cmd {
	return textinput.Blink
}

func (m secretPromptModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		labelWidth := utf8.RuneCountInString(m.label) + 2
		inputW := msg.Width - labelWidth
		if inputW < 16 {
			inputW = 16
		}
		if inputW > 80 {
			inputW = 80
		}
		m.input.Width = inputW

		areaW := msg.Width - 4
		if areaW < 20 {
			areaW = 20
		}
		m.area.SetWidth(areaW)
		return m, nil

	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			m.input.Blur()
			m.area.Blur()
			return m, tea.Quit

		case "ctrl+r":
			m.revealed = !m.revealed
			if m.revealed {
				m.input.EchoMode = textinput.EchoNormal
			} else {
				m.input.EchoMode = textinput.EchoPassword
			}
			return m, nil
		}

		if m.multiline {
			switch msg.String() {
			case "ctrl+s", "ctrl+d":
				m.value = m.area.Value()
				m.submitted = true
				m.area.Blur()
				return m, tea.Quit
			}

			if msg.Type == tea.KeyRunes && (msg.Paste || containsNewline(msg.Runes)) {
				normalized := normalizeNewlines(string(msg.Runes))
				m.area.InsertString(normalized)
				m.resizeArea()
				return m, nil
			}

			var cmd tea.Cmd
			m.area, cmd = m.area.Update(msg)
			m.resizeArea()
			return m, cmd
		}

		// Single-line mode.
		if msg.String() == "enter" {
			m.value = m.input.Value()
			m.submitted = true
			m.input.Blur()
			return m, tea.Quit
		}

		if msg.Type == tea.KeyRunes && (msg.Paste || containsNewline(msg.Runes)) {
			pasted := string(msg.Runes)
			normalized := normalizeNewlines(pasted)
			if m.allowMultiline && strings.Contains(normalized, "\n") {
				existing := []rune(m.input.Value())
				pos := m.input.Position()
				if pos < 0 {
					pos = 0
				}
				if pos > len(existing) {
					pos = len(existing)
				}
				combined := string(existing[:pos]) + normalized + string(existing[pos:])
				m.multiline = true
				m.input.Blur()
				m.area.Focus()
				m.area.SetValue(combined)
				m.resizeArea()
				return m, nil
			}

			// Single-line paste (or master password where multiline is disabled):
			// strip trailing \r\n cleanly, and remove any embedded newlines so
			// extra lines never submit early or spill into a follow-up prompt.
			cleaned := strings.TrimRight(pasted, "\r\n")
			cleaned = strings.NewReplacer("\r", "", "\n", "").Replace(cleaned)
			var cmd tea.Cmd
			m.input, cmd = m.input.Update(tea.KeyMsg{
				Type:  tea.KeyRunes,
				Runes: []rune(cleaned),
				Paste: msg.Paste,
			})
			return m, cmd
		}

		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd
	}

	var cmd tea.Cmd
	if m.multiline {
		m.area, cmd = m.area.Update(msg)
	} else {
		m.input, cmd = m.input.Update(msg)
	}
	return m, cmd
}

func (m *secretPromptModel) resizeArea() {
	h := countLines(m.area.Value())
	if h < minAreaHeight {
		h = minAreaHeight
	}
	if h > maxAreaHeight {
		h = maxAreaHeight
	}
	m.area.SetHeight(h)
}

func (m secretPromptModel) renderLabel() string {
	if m.label == "" {
		return ""
	}
	return promptLabelStyle.Render(m.label) + " "
}

func (m secretPromptModel) View() string {
	if m.cancelled {
		return m.renderLabel() + promptMutedStyle.Render("(cancelled)") + "\n"
	}

	if m.submitted {
		chars := utf8.RuneCountInString(m.value)
		if m.multiline {
			lines := countLines(m.value)
			summary := fmt.Sprintf("(%s, %s)", promptPlural(lines, "line", "lines"), promptPlural(chars, "char", "chars"))
			return m.renderLabel() + promptMutedStyle.Render(summary) + "\n"
		}
		if chars == 0 {
			return m.renderLabel() + promptMutedStyle.Render("(0 chars)") + "\n"
		}
		bullets := strings.Repeat("•", min(chars, maxSubmittedBullets))
		summary := fmt.Sprintf("%s (%s)", bullets, promptPlural(chars, "char", "chars"))
		return m.renderLabel() + promptMutedStyle.Render(summary) + "\n"
	}

	if m.multiline {
		val := m.area.Value()
		lines := countLines(val)
		chars := utf8.RuneCountInString(val)
		header := promptLabelStyle.Render(m.label)
		if !m.revealed {
			summary := fmt.Sprintf("[%s, %s pasted — ctrl+s/ctrl+d save • ctrl+r show/hide • esc/ctrl+c cancel]",
				promptPlural(lines, "line", "lines"),
				promptPlural(chars, "char", "chars"))
			return header + "\n  " + promptMutedStyle.Render(summary) + "\n"
		}
		footer := fmt.Sprintf("[%s, %s — ctrl+s/ctrl+d save • ctrl+r show/hide • esc/ctrl+c cancel]",
			promptPlural(lines, "line", "lines"),
			promptPlural(chars, "char", "chars"))
		return header + "\n" + m.area.View() + "\n" + promptMutedStyle.Render(footer) + "\n"
	}

	chars := utf8.RuneCountInString(m.input.Value())
	countText := promptMutedStyle.Render(promptPlural(chars, "char", "chars"))
	if m.revealed {
		countText += " " + promptWarnStyle.Render("[visible]")
	}
	help := promptMutedStyle.Render("enter submit • ctrl+r show/hide • esc/ctrl+c cancel")
	return m.renderLabel() + m.input.View() + "\n" + countText + promptMutedStyle.Render(" • ") + help + "\n"
}

// promptSecretTUI opens the terminal R/W via openTTYIOFn and runs the inline
// Bubble Tea secret prompt. When the opened handles are not real terminals
// (e.g., piped test doubles), it falls back cleanly without failing.
func promptSecretTUI(label string, allowMultiline bool) (string, error) {
	in, out, closeFn, err := openTTYIOFn()
	if err != nil {
		return "", fmt.Errorf("cannot open terminal for password prompt: %w", err)
	}
	defer closeFn()

	if !isTerminalFile(in) || !isTerminalFile(out) {
		return promptSecretFallback(in, out, label)
	}

	m := newSecretPromptModel(label, allowMultiline)
	p := tea.NewProgram(
		m,
		tea.WithInput(in),
		tea.WithOutput(out),
	)
	final, err := p.Run()
	if err != nil {
		return "", fmt.Errorf("reading password: %w", err)
	}
	fm, ok := final.(secretPromptModel)
	if !ok {
		return "", fmt.Errorf("unexpected prompt model type %T", final)
	}
	if fm.cancelled || !fm.submitted {
		return "", ErrCancelled
	}
	return fm.value, nil
}

// promptSecretFallback reads a secret when one or both TTY handles are not a
// real terminal (for example, piped handles in automated tests).
func promptSecretFallback(in, out *os.File, label string) (string, error) {
	if out != nil && label != "" {
		fmt.Fprint(out, label)
	}
	if isTerminalFile(in) {
		pw, err := term.ReadPassword(int(in.Fd()))
		if out != nil {
			fmt.Fprintln(out)
		}
		if err != nil {
			return "", fmt.Errorf("reading password: %w", err)
		}
		return string(pw), nil
	}

	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading password: %w", err)
	}
	if errors.Is(err, io.EOF) && len(line) == 0 {
		return "", ErrCancelled
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// confirmPromptModel is an inline Bubble Tea yes/no confirmation prompt.
type confirmPromptModel struct {
	prompt     string
	defaultYes bool
	value      bool
	submitted  bool
	cancelled  bool
}

func newConfirmPromptModel(prompt string, defaultYes bool) confirmPromptModel {
	return confirmPromptModel{
		prompt:     strings.TrimRight(prompt, " "),
		defaultYes: defaultYes,
	}
}

func (m confirmPromptModel) Init() tea.Cmd { return nil }

func (m confirmPromptModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "esc":
			m.cancelled = true
			return m, tea.Quit
		case "y", "Y":
			m.value = true
			m.submitted = true
			return m, tea.Quit
		case "n", "N":
			m.value = false
			m.submitted = true
			return m, tea.Quit
		case "enter":
			m.value = m.defaultYes
			m.submitted = true
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m confirmPromptModel) View() string {
	label := promptLabelStyle.Render(m.prompt)
	if m.cancelled {
		return label + " " + promptMutedStyle.Render("(cancelled)") + "\n"
	}
	if m.submitted {
		if m.value {
			return label + " " + promptOkStyle.Render("yes") + "\n"
		}
		return label + " " + promptMutedStyle.Render("no") + "\n"
	}
	return label + "\n" + promptMutedStyle.Render("y/n • enter default • esc/ctrl+c cancel") + "\n"
}

// promptConfirmYNTUI prompts for a yes/no confirmation using the inline Bubble
// Tea model on a real TTY, or falls back to line-based reading on non-TTY handles.
func promptConfirmYNTUI(prompt string, defaultYes bool) (bool, error) {
	in, out, closeFn, err := openTTYIOFn()
	if err != nil {
		return false, fmt.Errorf("cannot open terminal for confirmation prompt: %w", err)
	}
	defer closeFn()

	if !isTerminalFile(in) || !isTerminalFile(out) {
		return promptConfirmFallback(in, out, prompt, defaultYes)
	}

	m := newConfirmPromptModel(prompt, defaultYes)
	p := tea.NewProgram(
		m,
		tea.WithInput(in),
		tea.WithOutput(out),
	)
	final, err := p.Run()
	if err != nil {
		return false, fmt.Errorf("reading confirmation: %w", err)
	}
	fm, ok := final.(confirmPromptModel)
	if !ok {
		return false, fmt.Errorf("unexpected confirmation model type %T", final)
	}
	if fm.cancelled || !fm.submitted {
		return false, ErrCancelled
	}
	return fm.value, nil
}

func promptConfirmFallback(in, out *os.File, prompt string, defaultYes bool) (bool, error) {
	if out != nil && prompt != "" {
		fmt.Fprint(out, prompt)
	}
	reader := bufio.NewReader(in)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, fmt.Errorf("reading confirmation: %w", err)
	}
	if errors.Is(err, io.EOF) && len(line) == 0 {
		return false, ErrCancelled
	}
	answer := strings.TrimSpace(strings.ToLower(line))
	switch answer {
	case "":
		return defaultYes, nil
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	default:
		return false, nil
	}
}

func isTerminalFile(f *os.File) bool {
	if f == nil {
		return false
	}
	fd := f.Fd()
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}

func containsNewline(runes []rune) bool {
	for _, r := range runes {
		if r == '\n' || r == '\r' {
			return true
		}
	}
	return false
}

func normalizeNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return s
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	trimmed := strings.TrimSuffix(s, "\n")
	if trimmed == "" {
		return 1
	}
	return strings.Count(trimmed, "\n") + 1
}

func promptPlural(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}
