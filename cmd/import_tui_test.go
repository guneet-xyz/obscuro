package cmd

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func pickerKey(m importPickerModel, key string) (importPickerModel, tea.Cmd) {
	var msg tea.KeyMsg
	switch key {
	case "space":
		msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
	case "enter":
		msg = tea.KeyMsg{Type: tea.KeyEnter}
	case "esc":
		msg = tea.KeyMsg{Type: tea.KeyEsc}
	case "ctrl+c":
		msg = tea.KeyMsg{Type: tea.KeyCtrlC}
	case "up":
		msg = tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		msg = tea.KeyMsg{Type: tea.KeyDown}
	case "pgdown":
		msg = tea.KeyMsg{Type: tea.KeyPgDown}
	case "home":
		msg = tea.KeyMsg{Type: tea.KeyHome}
	case "end":
		msg = tea.KeyMsg{Type: tea.KeyEnd}
	default:
		msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(key)}
	}
	next, cmd := m.Update(msg)
	return next.(importPickerModel), cmd
}

func samplePickerItems() []importKeyItem {
	return []importKeyItem{
		{Key: "API_KEY", Status: importKeyNew, Selected: true},
		{Key: "DB_URL", Status: importKeyOverwrite},
		{Key: "EMPTY", Status: importKeyEmpty, Selected: true},
		{Key: "TOKEN", Status: importKeyNew, Selected: true},
	}
}

func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func TestImportPicker_RendersBadgesAndLocksEmpty(t *testing.T) {
	m := newImportPickerModel(samplePickerItems())
	if m.items[2].Selected {
		t.Fatal("empty rows must never start selected")
	}
	v := m.View()
	for _, want := range []string{"Select keys to import", "(2 of 3 selected)", "API_KEY", "[new]", "DB_URL", "[overwrite]", "EMPTY", "[empty]", "space toggle", "a all/none", "esc cancel"} {
		if !strings.Contains(v, want) {
			t.Fatalf("View missing %q:\n%s", want, v)
		}
	}
	if got := strings.Join(m.selectedKeys(), ","); got != "API_KEY,TOKEN" {
		t.Fatalf("selected = %s", got)
	}
}

func TestImportPicker_ToggleAndNavigate(t *testing.T) {
	m := newImportPickerModel(samplePickerItems())
	m, _ = pickerKey(m, "space") // deselect API_KEY
	m, _ = pickerKey(m, "down")
	m, _ = pickerKey(m, "x") // select DB_URL
	m, _ = pickerKey(m, "j")
	m, _ = pickerKey(m, "space") // EMPTY is locked
	if m.cursor != 2 {
		t.Fatalf("cursor = %d, want 2", m.cursor)
	}
	if got := strings.Join(m.selectedKeys(), ","); got != "DB_URL,TOKEN" {
		t.Fatalf("selected = %s", got)
	}
	m, _ = pickerKey(m, "k")
	m, _ = pickerKey(m, "up")
	m, _ = pickerKey(m, "up") // clamps at top
	if m.cursor != 0 {
		t.Fatalf("cursor = %d, want 0", m.cursor)
	}
	m, _ = pickerKey(m, "end")
	if m.cursor != 3 {
		t.Fatalf("end cursor = %d", m.cursor)
	}
	m, _ = pickerKey(m, "home")
	if m.cursor != 0 {
		t.Fatalf("home cursor = %d", m.cursor)
	}
}

func TestImportPicker_GroupedRunes(t *testing.T) {
	m := newImportPickerModel(samplePickerItems())
	next, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("jx")})
	m = next.(importPickerModel)
	if m.cursor != 1 || !m.items[1].Selected {
		t.Fatalf("grouped runes: cursor=%d DB_URL selected=%v", m.cursor, m.items[1].Selected)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("jjx"), Paste: true})
	if next.(importPickerModel).cursor != 1 {
		t.Fatal("pasted text must be ignored")
	}
	next, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("aq")})
	if !next.(importPickerModel).cancelled || !isQuit(cmd) {
		t.Fatal("q inside grouped runes must cancel")
	}
}

func TestImportPicker_SelectAllNone(t *testing.T) {
	m := newImportPickerModel(samplePickerItems())
	m, _ = pickerKey(m, "a")
	if got := strings.Join(m.selectedKeys(), ","); got != "API_KEY,DB_URL,TOKEN" {
		t.Fatalf("select all = %s", got)
	}
	m, _ = pickerKey(m, "a")
	if got := m.selectedKeys(); len(got) != 0 {
		t.Fatalf("select none = %v", got)
	}
	m, _ = pickerKey(m, "a")
	if m.selectedCount() != 3 {
		t.Fatalf("reselect all count = %d", m.selectedCount())
	}
}

func TestImportPicker_EnterSubmits(t *testing.T) {
	m := newImportPickerModel(samplePickerItems())
	m, cmd := pickerKey(m, "enter")
	if !m.submitted || m.cancelled || !isQuit(cmd) {
		t.Fatalf("enter: submitted=%v cancelled=%v quit=%v", m.submitted, m.cancelled, isQuit(cmd))
	}
	if v := m.View(); !strings.Contains(v, "(2 of 3 selected)") || strings.Contains(v, "API_KEY") {
		t.Fatalf("collapsed View = %q", v)
	}
}

func TestImportPicker_Cancel(t *testing.T) {
	for _, key := range []string{"esc", "ctrl+c", "q"} {
		t.Run(key, func(t *testing.T) {
			m := newImportPickerModel(samplePickerItems())
			m, cmd := pickerKey(m, key)
			if !m.cancelled || m.submitted || !isQuit(cmd) {
				t.Fatalf("%s: cancelled=%v submitted=%v quit=%v", key, m.cancelled, m.submitted, isQuit(cmd))
			}
			if !strings.Contains(m.View(), "(cancelled)") {
				t.Fatalf("View = %q", m.View())
			}
		})
	}
}

func TestImportPicker_ScrollsLongLists(t *testing.T) {
	items := make([]importKeyItem, 50)
	for i := range items {
		items[i] = importKeyItem{Key: fmt.Sprintf("KEY_%02d", i), Status: importKeyNew, Selected: true}
	}
	m := newImportPickerModel(items)
	if m.rows != importPickerDefaultRows {
		t.Fatalf("rows = %d", m.rows)
	}
	v := m.View()
	if !strings.Contains(v, "KEY_09") || strings.Contains(v, "KEY_10") || !strings.Contains(v, "↓ 40 more") || strings.Contains(v, "↑ ") {
		t.Fatalf("initial window wrong:\n%s", v)
	}
	for i := 0; i < 15; i++ {
		m, _ = pickerKey(m, "down")
	}
	if m.cursor != 15 || m.offset != 6 {
		t.Fatalf("cursor=%d offset=%d, want 15/6", m.cursor, m.offset)
	}
	v = m.View()
	for _, want := range []string{"↑ 6 more", "↓ 34 more", "KEY_06", "› ", "KEY_15"} {
		if !strings.Contains(v, want) {
			t.Fatalf("View missing %q:\n%s", want, v)
		}
	}
	if strings.Contains(v, "KEY_05") || strings.Contains(v, "KEY_16") {
		t.Fatalf("View shows rows outside window:\n%s", v)
	}
	m, _ = pickerKey(m, "pgdown")
	if m.cursor != 25 {
		t.Fatalf("pgdown cursor = %d", m.cursor)
	}
	m, _ = pickerKey(m, "end")
	if m.offset != 40 || !strings.Contains(m.View(), "KEY_49") {
		t.Fatalf("end offset = %d", m.offset)
	}

	// A small terminal shrinks the window but keeps the cursor visible.
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 8})
	m = next.(importPickerModel)
	if m.rows != 8-importPickerChrome {
		t.Fatalf("rows after resize = %d", m.rows)
	}
	if m.cursor < m.offset || m.cursor >= m.offset+m.rows {
		t.Fatalf("cursor %d outside window [%d,%d)", m.cursor, m.offset, m.offset+m.rows)
	}
	if lines := strings.Count(m.View(), "\n"); lines > 8 {
		t.Fatalf("View has %d lines on an 8-row terminal", lines)
	}

	// A tiny terminal never drops below one row.
	next, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 2})
	if next.(importPickerModel).rows != 1 {
		t.Fatalf("rows on tiny terminal = %d", next.(importPickerModel).rows)
	}
}

func TestImportPicker_ShortListDoesNotPad(t *testing.T) {
	m := newImportPickerModel(samplePickerItems())
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 60})
	if rows := next.(importPickerModel).rows; rows != len(samplePickerItems()) {
		t.Fatalf("rows = %d, want %d", rows, len(samplePickerItems()))
	}
}

// TestImportPicker_NeverRendersValues drives pickImportKeys with values that
// contain a sentinel and renders every picker state; the sentinel must never
// appear. importKeyItem has no value field, so this guards against one being
// added later.
func TestImportPicker_NeverRendersValues(t *testing.T) {
	const sentinel = "SENTINEL_view_4b8a"
	parsed := map[string]string{
		"API_KEY": sentinel + "-1",
		"DB_URL":  "postgres://u:" + sentinel + "@h/db",
		"EMPTY":   "",
		"TOKEN":   sentinel,
	}
	existing := map[string]string{"DB_URL": "v2:ciphertext"}

	var shown []importKeyItem
	orig := runImportPickerFn
	runImportPickerFn = func(items []importKeyItem) ([]string, error) {
		shown = items
		return nil, ErrCancelled
	}
	t.Cleanup(func() { runImportPickerFn = orig })

	if _, err := pickImportKeys(parsed, existing, []string{"EMPTY"}, "fail"); !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v", err)
	}
	if len(shown) != 4 {
		t.Fatalf("items = %+v", shown)
	}
	if s := fmt.Sprintf("%+v", shown); strings.Contains(s, sentinel) {
		t.Fatalf("items carry values: %s", s)
	}

	m := newImportPickerModel(shown)
	views := []string{m.View()}
	for _, k := range []string{"space", "down", "space", "a", "end", "a"} {
		m, _ = pickerKey(m, k)
		views = append(views, m.View())
	}
	sub, _ := pickerKey(m, "enter")
	can, _ := pickerKey(m, "esc")
	views = append(views, sub.View(), can.View())
	for i, v := range views {
		if strings.Contains(v, sentinel) || strings.Contains(v, "postgres") {
			t.Fatalf("view %d leaked a value:\n%s", i, v)
		}
	}
}

func TestImportInteractive_RequiresTerminal(t *testing.T) {
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pipeR.Close(); _ = pipeW.Close() })

	origStdin := os.Stdin
	os.Stdin = pipeR
	t.Cleanup(func() { os.Stdin = origStdin })

	opened := 0
	origOpen := openTTYIOFn
	t.Cleanup(func() { openTTYIOFn = origOpen })

	// File source with piped stdin: scripted run, the terminal is not probed.
	openTTYIOFn = func() (*os.File, *os.File, func(), error) {
		opened++
		return nil, nil, nil, errors.New("no tty")
	}
	if importInteractive(false) || opened != 0 {
		t.Fatalf("file source with piped stdin: interactive or probed (opened=%d)", opened)
	}

	// Stdin source with no controlling terminal.
	if importInteractive(true) || opened != 1 {
		t.Fatalf("stdin source without tty: want false after one probe (opened=%d)", opened)
	}

	// Stdin source where the "terminal" handles are pipes.
	openTTYIOFn = func() (*os.File, *os.File, func(), error) {
		return pipeR, pipeW, func() {}, nil
	}
	if importInteractive(true) {
		t.Fatal("pipe handles must not count as a terminal")
	}
	if _, err := runImportPicker(samplePickerItems()); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("runImportPicker on pipes err = %v, want ErrNonInteractive", err)
	}

	openTTYIOFn = func() (*os.File, *os.File, func(), error) {
		return nil, nil, nil, errors.New("no tty")
	}
	if _, err := runImportPicker(samplePickerItems()); !errors.Is(err, ErrNonInteractive) {
		t.Fatalf("runImportPicker without tty err = %v, want ErrNonInteractive", err)
	}
}
