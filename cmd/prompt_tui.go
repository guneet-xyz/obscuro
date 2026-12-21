package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-isatty"
	"golang.org/x/term"
)

const (
	maxPasswordConfirmAttempts = 3
	defaultInputWidth          = 48
	defaultAreaWidth           = 64
	minAreaWidth               = 10
	areaGutterWidth            = 4
	maxAreaHeight              = 12
	maxSubmittedBullets        = 12
)

var (
	errPasswordEmpty    = errors.New("password cannot be empty")
	errPasswordMismatch = errors.New("passwords do not match")

	// promptSecretFn is the test seam for prompting for secret values (single-line
	// or multiline-paste capable). Production wiring points to promptSecretTUI.
	promptSecretFn = promptSecretTUI

	// promptSecretOptsFn is the test seam for the secret prompt with options
	// (direct multiline entry, Ctrl+G generate, Ctrl+E switch to multiline).
	// Production wiring points to promptSecretTUIWithOptions.
	promptSecretOptsFn = promptSecretTUIWithOptions

	// promptConfirmFn is the test seam for interactive Y/N confirmation prompts.
	// Production wiring points to promptConfirmYNTUI.
	promptConfirmFn = promptConfirmYNTUI

	// ANSI-16 safe styles matching cmd/backend_tui.go.
	promptLabelStyle = lipgloss.NewStyle().Bold(true)
	promptMutedStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	promptWarnStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	promptOkStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	promptErrStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))

	promptCursorStyle = lipgloss.NewStyle().Reverse(true)
)

// promptSecretValue prompts interactively for a secret value. When allowMultiline
// is true, pasting text with newlines transitions seamlessly into multiline capture
// mode so multi-line credentials (PEM keys, JSON, etc.) are preserved verbatim.
func promptSecretValue(label string, allowMultiline bool) (string, error) {
	return promptSecretFn(label, allowMultiline)
}

// promptSecretValueWithOptions prompts interactively for a secret value with
// the shortcuts enabled in opts. See secretPromptOptions.
func promptSecretValueWithOptions(label string, opts secretPromptOptions) (secretPromptResult, error) {
	return promptSecretOptsFn(label, opts)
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

// secretPromptOptions configures the inline secret prompt.
type secretPromptOptions struct {
	// AllowMultiline switches to multiline capture when a paste contains a
	// line break, so PEM keys, JSON, and similar values are not truncated.
	AllowMultiline bool
	// StartMultiline starts directly in multiline capture mode.
	StartMultiline bool
	// AllowGenerate lets Ctrl+G request a generated value instead of typing one.
	AllowGenerate bool
	// AllowSwitchMultiline lets Ctrl+E switch single-line entry to multiline.
	AllowSwitchMultiline bool
}

// secretPromptResult is the outcome of a submitted secret prompt. When
// Generate is true the user pressed Ctrl+G and Value is empty.
type secretPromptResult struct {
	Value    string
	Generate bool
}

// secretPromptModel is an inline (non-alt-screen) Bubble Tea prompt for master
// passwords and secret values. It supports masked bullet echo, live character
// count, Ctrl+R reveal toggle, native bracketed paste, cursor editing, and
// multiline capture.
//
// The value lives in a model-owned rune buffer instead of bubbles'
// textinput/textarea, whose rune sanitizer rewrites tabs to spaces and drops
// control characters. Captured input is therefore verbatim: tabs (typed or
// pasted) and every other control character delivered by the terminal are
// kept as-is, for secret values and master passwords alike. The only
// rewriting is line endings: in multiline mode pasted "\r\n" and lone "\r"
// become "\n" (terminals deliver pasted newlines as "\r"), and in single-line
// mode line breaks are stripped because Enter submits.
type secretPromptModel struct {
	label string
	opts  secretPromptOptions

	buf       []rune
	cursor    int
	multiline bool
	scroll    int

	revealed  bool
	submitted bool
	cancelled bool
	generate  bool
	value     string
	width     int
	height    int
}

func newSecretPromptModel(label string, allowMultiline bool) secretPromptModel {
	return newSecretPromptModelWithOptions(label, secretPromptOptions{AllowMultiline: allowMultiline})
}

func newSecretPromptModelWithOptions(label string, opts secretPromptOptions) secretPromptModel {
	if opts.StartMultiline || opts.AllowSwitchMultiline {
		opts.AllowMultiline = true
	}
	return secretPromptModel{
		label:     strings.TrimRight(label, " "),
		opts:      opts,
		multiline: opts.StartMultiline,
	}
}

func (m secretPromptModel) Init() tea.Cmd {
	return nil
}

func (m secretPromptModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.ensureCursorVisible()
		return m, nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	}
	return m, nil
}

func (m secretPromptModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyCtrlC, tea.KeyEsc:
		m.cancelled = true
		return m, tea.Quit
	case tea.KeyCtrlR:
		m.revealed = !m.revealed
		m.ensureCursorVisible()
		return m, nil
	case tea.KeyCtrlG:
		if m.opts.AllowGenerate {
			m.generate = true
			m.submitted = true
			return m, tea.Quit
		}
		return m, nil
	}

	if m.multiline {
		switch msg.Type {
		case tea.KeyCtrlS, tea.KeyCtrlD:
			m.value = string(m.buf)
			m.submitted = true
			return m, tea.Quit
		case tea.KeyEnter, tea.KeyCtrlJ:
			m.insert([]rune{'\n'})
		case tea.KeyCtrlE:
			m.cursor = m.lineEnd(m.cursor)
		case tea.KeyRunes:
			if msg.Alt && !msg.Paste {
				break
			}
			if msg.Paste || containsNewline(msg.Runes) {
				m.insert([]rune(normalizeNewlines(string(msg.Runes))))
			} else {
				m.insert(msg.Runes)
			}
		default:
			m.editKey(msg)
		}
		m.ensureCursorVisible()
		return m, nil
	}

	switch msg.Type {
	case tea.KeyEnter:
		m.value = string(m.buf)
		m.submitted = true
		return m, tea.Quit
	case tea.KeyCtrlE:
		if m.opts.AllowSwitchMultiline {
			m.multiline = true
			m.ensureCursorVisible()
			return m, nil
		}
		m.cursor = len(m.buf)
	case tea.KeyCtrlD:
		m.deleteRange(m.cursor, m.cursor+1)
	case tea.KeyRunes:
		if msg.Alt && !msg.Paste {
			break
		}
		if !msg.Paste && !containsNewline(msg.Runes) {
			m.insert(msg.Runes)
			break
		}
		if normalized := normalizeNewlines(string(msg.Runes)); m.opts.AllowMultiline && strings.Contains(normalized, "\n") {
			m.multiline = true
			m.insert([]rune(normalized))
			m.ensureCursorVisible()
			return m, nil
		}
		// Single-line paste (or master password where multiline is disabled):
		// strip trailing \r\n cleanly, and remove any embedded newlines so
		// extra lines never submit early or spill into a follow-up prompt.
		cleaned := strings.TrimRight(string(msg.Runes), "\r\n")
		cleaned = strings.NewReplacer("\r", "", "\n", "").Replace(cleaned)
		m.insert([]rune(cleaned))
	default:
		m.editKey(msg)
	}
	return m, nil
}

// editKey applies the editing keys shared by single-line and multiline mode.
func (m *secretPromptModel) editKey(msg tea.KeyMsg) {
	switch msg.Type {
	case tea.KeyTab:
		m.insert([]rune{'\t'})
	case tea.KeySpace:
		m.insert([]rune{' '})
	case tea.KeyBackspace, tea.KeyCtrlH:
		m.deleteRange(m.cursor-1, m.cursor)
	case tea.KeyDelete:
		m.deleteRange(m.cursor, m.cursor+1)
	case tea.KeyLeft, tea.KeyCtrlB:
		if m.cursor > 0 {
			m.cursor--
		}
	case tea.KeyRight, tea.KeyCtrlF:
		if m.cursor < len(m.buf) {
			m.cursor++
		}
	case tea.KeyHome, tea.KeyCtrlA:
		m.cursor = m.lineStart(m.cursor)
	case tea.KeyEnd:
		m.cursor = m.lineEnd(m.cursor)
	case tea.KeyCtrlU:
		m.deleteRange(m.lineStart(m.cursor), m.cursor)
	case tea.KeyCtrlK:
		end := m.lineEnd(m.cursor)
		cur := m.cursor
		m.deleteRange(cur, end)
		m.cursor = cur
	case tea.KeyCtrlW:
		i := m.cursor
		for i > 0 && m.buf[i-1] != '\n' && unicode.IsSpace(m.buf[i-1]) {
			i--
		}
		for i > 0 && !unicode.IsSpace(m.buf[i-1]) {
			i--
		}
		m.deleteRange(i, m.cursor)
	case tea.KeyUp:
		start := m.lineStart(m.cursor)
		if start == 0 {
			return
		}
		col := m.cursor - start
		prevStart := m.lineStart(start - 1)
		m.cursor = min(prevStart+col, start-1)
	case tea.KeyDown:
		end := m.lineEnd(m.cursor)
		if end >= len(m.buf) {
			return
		}
		col := m.cursor - m.lineStart(m.cursor)
		nextStart := end + 1
		m.cursor = min(nextStart+col, m.lineEnd(nextStart))
	}
}

// insert copies rather than appending in place, so earlier model values never
// alias a mutated buffer.
func (m *secretPromptModel) insert(rs []rune) {
	if len(rs) == 0 {
		return
	}
	nb := make([]rune, 0, len(m.buf)+len(rs))
	nb = append(nb, m.buf[:m.cursor]...)
	nb = append(nb, rs...)
	nb = append(nb, m.buf[m.cursor:]...)
	m.buf = nb
	m.cursor += len(rs)
}

func (m *secretPromptModel) deleteRange(from, to int) {
	from = max(from, 0)
	to = min(to, len(m.buf))
	if from >= to {
		return
	}
	nb := make([]rune, 0, len(m.buf)-(to-from))
	nb = append(nb, m.buf[:from]...)
	nb = append(nb, m.buf[to:]...)
	m.buf = nb
	m.cursor = from
}

func (m secretPromptModel) lineStart(pos int) int {
	for pos > 0 && m.buf[pos-1] != '\n' {
		pos--
	}
	return pos
}

func (m secretPromptModel) lineEnd(pos int) int {
	for pos < len(m.buf) && m.buf[pos] != '\n' {
		pos++
	}
	return pos
}

// displayRune maps control characters to visible Unicode Control Pictures so
// a revealed value never sends raw control bytes to the terminal. It affects
// rendering only, never the captured value.
func displayRune(r rune) (rune, bool) {
	switch {
	case r >= 0 && r < 0x20:
		return 0x2400 + r, true
	case r == 0x7f:
		return '␡', true
	case r >= 0x80 && r < 0xa0:
		return '�', true
	}
	return r, false
}

func runeCellWidth(r rune) int {
	g, _ := displayRune(r)
	return lipgloss.Width(string(g))
}

// visualRow is one rendered row of the multiline area: buf[start:end] of
// logical line `line`, soft-wrapped to the area width.
type visualRow struct {
	start, end int
	line       int
	first      bool
}

func (m secretPromptModel) areaWidth() int {
	if m.width <= 0 {
		return defaultAreaWidth
	}
	return max(m.width-areaGutterWidth-1, minAreaWidth)
}

// areaHeightCap caps the revealed rows so the whole frame (label, rows,
// footer, trailing newline) always fits on screen. Taller frames would push
// revealed lines into scrollback, where they cannot be masked again.
func (m secretPromptModel) areaHeightCap() int {
	h := maxAreaHeight
	if m.height > 0 {
		h = min(h, m.height-3)
	}
	return max(h, 1)
}

func (m secretPromptModel) visualRows() []visualRow {
	wrap := m.areaWidth()
	var rows []visualRow
	line, start := 1, 0
	for {
		end := m.lineEnd(start)
		rowStart, w, first := start, 0, true
		for i := start; i < end; i++ {
			cw := runeCellWidth(m.buf[i])
			if w+cw > wrap && i > rowStart {
				rows = append(rows, visualRow{start: rowStart, end: i, line: line, first: first})
				rowStart, w, first = i, 0, false
			}
			w += cw
		}
		rows = append(rows, visualRow{start: rowStart, end: end, line: line, first: first})
		if end >= len(m.buf) {
			return rows
		}
		start = end + 1
		line++
	}
}

func cursorRowIndex(rows []visualRow, cursor int) int {
	for i, r := range rows {
		if cursor >= r.start && cursor < r.end {
			return i
		}
		if cursor == r.end && (i == len(rows)-1 || rows[i+1].start != cursor) {
			return i
		}
	}
	return len(rows) - 1
}

func (m *secretPromptModel) ensureCursorVisible() {
	if !m.multiline {
		return
	}
	rows := m.visualRows()
	limit := m.areaHeightCap()
	cur := cursorRowIndex(rows, m.cursor)
	if cur < m.scroll {
		m.scroll = cur
	}
	if cur >= m.scroll+limit {
		m.scroll = cur - limit + 1
	}
	m.scroll = max(0, min(m.scroll, len(rows)-limit))
}

func (m secretPromptModel) inputWidth() int {
	if m.width <= 0 {
		return defaultInputWidth
	}
	return min(max(m.width-lipgloss.Width(m.label)-2, 16), 80)
}

func (m secretPromptModel) renderLabel() string {
	if m.label == "" {
		return ""
	}
	return promptLabelStyle.Render(m.label) + " "
}

// renderRune renders buf[i] (masked or revealed) with the cursor highlight.
func (m secretPromptModel) renderRune(i int, masked bool) string {
	var s string
	ctrl := false
	if masked {
		s = "•"
	} else {
		g, isCtrl := displayRune(m.buf[i])
		s, ctrl = string(g), isCtrl
	}
	switch {
	case i == m.cursor:
		return promptCursorStyle.Render(s)
	case ctrl:
		return promptMutedStyle.Render(s)
	}
	return s
}

func (m secretPromptModel) renderSingleLineField() string {
	capacity := m.inputWidth() - 1
	start := max(0, m.cursor-capacity)
	end := min(len(m.buf), start+capacity)
	var b strings.Builder
	for i := start; i < end; i++ {
		b.WriteString(m.renderRune(i, !m.revealed))
	}
	if m.cursor == end {
		if end < len(m.buf) {
			b.WriteString(m.renderRune(end, !m.revealed))
		} else {
			b.WriteString(promptCursorStyle.Render(" "))
		}
	}
	return b.String()
}

func (m secretPromptModel) renderArea() (string, int, int, int) {
	rows := m.visualRows()
	limit := m.areaHeightCap()
	cur := cursorRowIndex(rows, m.cursor)
	scroll := max(0, min(m.scroll, len(rows)-limit))
	last := min(len(rows), scroll+limit)

	var b strings.Builder
	for idx := scroll; idx < last; idx++ {
		r := rows[idx]
		gutter := strings.Repeat(" ", areaGutterWidth)
		if r.first {
			gutter = fmt.Sprintf("%*d ", areaGutterWidth-1, r.line)
		}
		b.WriteString(promptMutedStyle.Render(gutter))
		for i := r.start; i < r.end; i++ {
			b.WriteString(m.renderRune(i, false))
		}
		if idx == cur && m.cursor == r.end {
			b.WriteString(promptCursorStyle.Render(" "))
		}
		b.WriteString("\n")
	}
	return b.String(), scroll + 1, last, len(rows)
}

func (m secretPromptModel) View() string {
	if m.cancelled {
		return m.renderLabel() + promptMutedStyle.Render("(cancelled)") + "\n"
	}

	if m.submitted {
		if m.generate {
			return m.renderLabel() + promptMutedStyle.Render("(generated)") + "\n"
		}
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
		lines := countLines(string(m.buf))
		counts := fmt.Sprintf("%s, %s", promptPlural(lines, "line", "lines"), promptPlural(len(m.buf), "char", "chars"))
		const keys = "ctrl+s/ctrl+d save • ctrl+r show/hide • esc/ctrl+c cancel"
		header := promptLabelStyle.Render(m.label)
		if !m.revealed {
			return header + "\n  " + promptMutedStyle.Render("["+counts+" — "+keys+"]") + "\n"
		}
		area, first, last, total := m.renderArea()
		if total > last-first+1 {
			counts += fmt.Sprintf(" • rows %d–%d of %d", first, last, total)
		}
		footer := promptMutedStyle.Render("["+counts+" — "+keys+"]") + " " + promptWarnStyle.Render("[visible]")
		return header + "\n" + area + footer + "\n"
	}

	countText := promptMutedStyle.Render(promptPlural(len(m.buf), "char", "chars"))
	if m.revealed {
		countText += " " + promptWarnStyle.Render("[visible]")
	}
	help := []string{"enter submit"}
	if m.opts.AllowSwitchMultiline {
		help = append(help, "ctrl+e multiline")
	}
	if m.opts.AllowGenerate {
		help = append(help, "ctrl+g generate")
	}
	help = append(help, "ctrl+r show/hide", "esc/ctrl+c cancel")
	return m.renderLabel() + m.renderSingleLineField() + "\n" + countText + promptMutedStyle.Render(" • ") + promptMutedStyle.Render(strings.Join(help, " • ")) + "\n"
}

// promptSecretTUI opens the terminal R/W via openTTYIOFn and runs the inline
// Bubble Tea secret prompt. When the opened handles are not real terminals
// (e.g., piped test doubles), it falls back cleanly without failing.
func promptSecretTUI(label string, allowMultiline bool) (string, error) {
	res, err := promptSecretTUIWithOptions(label, secretPromptOptions{AllowMultiline: allowMultiline})
	return res.Value, err
}

// promptSecretTUIWithOptions is promptSecretTUI with Ctrl+G/Ctrl+E shortcuts
// and direct multiline entry controlled by opts.
func promptSecretTUIWithOptions(label string, opts secretPromptOptions) (secretPromptResult, error) {
	in, out, closeFn, err := openTTYIOFn()
	if err != nil {
		return secretPromptResult{}, fmt.Errorf("cannot open terminal for password prompt: %w", err)
	}
	defer closeFn()

	if !isTerminalFile(in) || !isTerminalFile(out) {
		if opts.StartMultiline {
			v, err := promptMultilineFallback(in, out, label)
			return secretPromptResult{Value: v}, err
		}
		v, err := promptSecretFallback(in, out, label)
		return secretPromptResult{Value: v}, err
	}

	m := newSecretPromptModelWithOptions(label, opts)
	p := tea.NewProgram(
		m,
		tea.WithInput(in),
		tea.WithOutput(out),
	)
	final, err := p.Run()
	if err != nil {
		return secretPromptResult{}, fmt.Errorf("reading password: %w", err)
	}
	fm, ok := final.(secretPromptModel)
	if !ok {
		return secretPromptResult{}, fmt.Errorf("unexpected prompt model type %T", final)
	}
	if fm.cancelled || !fm.submitted {
		return secretPromptResult{}, ErrCancelled
	}
	return secretPromptResult{Value: fm.value, Generate: fm.generate}, nil
}

// promptMultilineFallback reads a multiline value until EOF from a
// non-terminal handle, verbatim.
func promptMultilineFallback(in, out *os.File, label string) (string, error) {
	if out != nil && label != "" {
		fmt.Fprint(out, label)
	}
	data, err := io.ReadAll(in)
	if err != nil {
		return "", fmt.Errorf("reading secret: %w", err)
	}
	return string(data), nil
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
	enterHint := "enter = no"
	if m.defaultYes {
		enterHint = "enter = yes"
	}
	return label + "\n" + promptMutedStyle.Render("y/n • "+enterHint+" • esc/ctrl+c cancel") + "\n"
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
