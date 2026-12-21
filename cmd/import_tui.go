package cmd

import (
	"fmt"
	"os"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// importKeyStatus classifies a parsed key relative to the target namespace.
type importKeyStatus int

const (
	// importKeyNew is a key not yet stored in the namespace.
	importKeyNew importKeyStatus = iota
	// importKeyOverwrite is a key that already exists and would be replaced.
	importKeyOverwrite
	// importKeyEmpty is a key with an empty value; it is never imported.
	importKeyEmpty
)

func (s importKeyStatus) badge() string {
	switch s {
	case importKeyOverwrite:
		return importOverwriteBadge.Render("[overwrite]")
	case importKeyEmpty:
		return promptMutedStyle.Render("[empty]")
	default:
		return importNewBadge.Render("[new]")
	}
}

// importKeyItem is one row of the key picker. It deliberately carries only
// the key name and status, never the value, so the picker cannot render it.
type importKeyItem struct {
	Key      string
	Status   importKeyStatus
	Selected bool
}

func (i importKeyItem) selectable() bool { return i.Status != importKeyEmpty }

var (
	// ANSI-16 styles consistent with cmd/backend_tui.go.
	importNewBadge       = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	importOverwriteBadge = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	importCursorStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("6")).Bold(true)
)

const (
	importPickerDefaultRows = 10
	// importPickerChrome is the number of non-item rows: title, two scroll
	// indicators, and the footer.
	importPickerChrome = 4
)

// runImportPickerFn is the test seam for the interactive key picker. It
// returns the selected key names, or ErrCancelled.
var runImportPickerFn = runImportPicker

// importInteractiveFn is the test seam reporting whether import may show its
// interactive picker.
var importInteractiveFn = importInteractive

// importInteractive reports whether the key picker can run. A piped stdin
// normally means a scripted run, unless stdin carries the .env data itself
// ("import -"); either way the UI needs a real terminal from openTTYIOFn.
func importInteractive(fromStdin bool) bool {
	if !fromStdin && !isTerminalFile(os.Stdin) {
		return false
	}
	in, out, closeFn, err := openTTYIOFn()
	if err != nil {
		return false
	}
	defer closeFn()
	return isTerminalFile(in) && isTerminalFile(out)
}

// importPickerModel is an inline Bubble Tea multi-select checkbox list of key
// names with [new]/[overwrite]/[empty] badges.
type importPickerModel struct {
	items     []importKeyItem
	cursor    int
	offset    int
	rows      int
	submitted bool
	cancelled bool
}

func newImportPickerModel(items []importKeyItem) importPickerModel {
	m := importPickerModel{items: append([]importKeyItem(nil), items...), rows: importPickerDefaultRows}
	for i, it := range m.items {
		if !it.selectable() {
			m.items[i].Selected = false
		}
	}
	m.clampRows()
	return m
}

func (m *importPickerModel) clampRows() {
	if m.rows > len(m.items) {
		m.rows = len(m.items)
	}
	if m.rows < 1 {
		m.rows = 1
	}
}

func (m *importPickerModel) scrollToCursor() {
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+m.rows {
		m.offset = m.cursor - m.rows + 1
	}
	maxOffset := len(m.items) - m.rows
	if maxOffset < 0 {
		maxOffset = 0
	}
	if m.offset > maxOffset {
		m.offset = maxOffset
	}
	if m.offset < 0 {
		m.offset = 0
	}
}

func (m *importPickerModel) moveCursor(delta int) {
	if len(m.items) == 0 {
		return
	}
	m.cursor += delta
	if m.cursor < 0 {
		m.cursor = 0
	}
	if m.cursor > len(m.items)-1 {
		m.cursor = len(m.items) - 1
	}
	m.scrollToCursor()
}

// toggleAll selects every selectable key, or clears them all when every
// selectable key is already selected.
func (m *importPickerModel) toggleAll() {
	all := true
	for _, it := range m.items {
		if it.selectable() && !it.Selected {
			all = false
			break
		}
	}
	for i := range m.items {
		if m.items[i].selectable() {
			m.items[i].Selected = !all
		}
	}
}

func (m importPickerModel) Init() tea.Cmd { return nil }

func (m importPickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.rows = msg.Height - importPickerChrome
		if m.rows > importPickerDefaultRows*2 {
			m.rows = importPickerDefaultRows * 2
		}
		m.clampRows()
		m.scrollToCursor()
		return m, nil
	case tea.KeyMsg:
		// Fast typing (or tmux send-keys) can deliver several runes in one
		// message; apply them one at a time. Pasted text is ignored.
		if msg.Type == tea.KeyRunes && len(msg.Runes) > 1 {
			if msg.Paste {
				return m, nil
			}
			var next tea.Model = m
			for _, r := range msg.Runes {
				var cmd tea.Cmd
				next, cmd = next.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				if cmd != nil {
					return next, cmd
				}
			}
			return next, nil
		}
		switch msg.String() {
		case "ctrl+c", "esc", "q":
			m.cancelled = true
			return m, tea.Quit
		case "enter":
			m.submitted = true
			return m, tea.Quit
		case "up", "k":
			m.moveCursor(-1)
		case "down", "j":
			m.moveCursor(1)
		case "pgup":
			m.moveCursor(-m.rows)
		case "pgdown":
			m.moveCursor(m.rows)
		case "home", "g":
			m.moveCursor(-len(m.items))
		case "end", "G":
			m.moveCursor(len(m.items))
		case " ", "x":
			if len(m.items) > 0 && m.items[m.cursor].selectable() {
				m.items[m.cursor].Selected = !m.items[m.cursor].Selected
			}
		case "a":
			m.toggleAll()
		}
	}
	return m, nil
}

func (m importPickerModel) selectedCount() int {
	n := 0
	for _, it := range m.items {
		if it.Selected {
			n++
		}
	}
	return n
}

func (m importPickerModel) selectableCount() int {
	n := 0
	for _, it := range m.items {
		if it.selectable() {
			n++
		}
	}
	return n
}

// selectedKeys returns the selected key names in display order.
func (m importPickerModel) selectedKeys() []string {
	var keys []string
	for _, it := range m.items {
		if it.Selected {
			keys = append(keys, it.Key)
		}
	}
	return keys
}

func (m importPickerModel) View() string {
	title := promptLabelStyle.Render("Select keys to import")
	if m.cancelled {
		return title + " " + promptMutedStyle.Render("(cancelled)") + "\n"
	}
	counts := fmt.Sprintf("(%d of %d selected)", m.selectedCount(), m.selectableCount())
	if m.submitted {
		return title + " " + promptMutedStyle.Render(counts) + "\n"
	}

	var b strings.Builder
	b.WriteString(title + " " + promptMutedStyle.Render(counts) + "\n")

	end := m.offset + m.rows
	if end > len(m.items) {
		end = len(m.items)
	}
	if m.offset > 0 {
		b.WriteString(promptMutedStyle.Render(fmt.Sprintf("  ↑ %d more", m.offset)) + "\n")
	} else {
		b.WriteString("\n")
	}
	for i := m.offset; i < end; i++ {
		it := m.items[i]
		cursor := "  "
		if i == m.cursor {
			cursor = importCursorStyle.Render("› ")
		}
		box := "[ ]"
		switch {
		case !it.selectable():
			box = promptMutedStyle.Render("[-]")
		case it.Selected:
			box = importNewBadge.Render("[x]")
		}
		name := it.Key
		if !it.selectable() {
			name = promptMutedStyle.Render(name)
		}
		b.WriteString(cursor + box + " " + name + " " + it.Status.badge() + "\n")
	}
	if rest := len(m.items) - end; rest > 0 {
		b.WriteString(promptMutedStyle.Render(fmt.Sprintf("  ↓ %d more", rest)) + "\n")
	} else {
		b.WriteString("\n")
	}
	b.WriteString(promptMutedStyle.Render("↑/↓ move • space toggle • a all/none • enter confirm • esc cancel") + "\n")
	return b.String()
}

// runImportPicker shows the key picker on the terminal from openTTYIOFn (never
// stdin, which may carry the .env data). It returns ErrNonInteractive when no
// terminal is available and ErrCancelled when the user aborts.
func runImportPicker(items []importKeyItem) ([]string, error) {
	in, out, closeFn, err := openTTYIOFn()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNonInteractive, err)
	}
	defer closeFn()
	if !isTerminalFile(in) || !isTerminalFile(out) {
		return nil, ErrNonInteractive
	}

	final, err := tea.NewProgram(
		newImportPickerModel(items),
		tea.WithInput(in),
		tea.WithOutput(out),
	).Run()
	if err != nil {
		return nil, fmt.Errorf("running import key picker: %w", err)
	}
	fm, ok := final.(importPickerModel)
	if !ok {
		return nil, fmt.Errorf("unexpected picker model type %T", final)
	}
	if fm.cancelled || !fm.submitted {
		return nil, ErrCancelled
	}
	return fm.selectedKeys(), nil
}
