package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/guneet-xyz/obscuro/internal/store"
)

// promptKeyNameFn is the test seam for the key-name prompt used by
// interactive multi-secret entry. Production wiring points to promptKeyNameTUI.
var promptKeyNameFn = promptKeyNameTUI

// validateSecretKeyName applies the key-name rule used by import (and inject
// placeholders): an uppercase letter, then uppercase letters, digits, or '_'.
func validateSecretKeyName(name string) error {
	if name == "" {
		return errors.New("key name cannot be empty")
	}
	if !importKeyRe.MatchString(name) {
		return fmt.Errorf("invalid key name %q: use uppercase letters, digits, and '_', starting with a letter", name)
	}
	return nil
}

// runSetInteractive implements 'obscuro set' with no KEY in a terminal: it
// authenticates once, then repeatedly asks for a key name, an overwrite
// confirmation when the key exists, and a masked value, until the user stops.
// Each secret is saved as soon as it is entered. The closing summary lists
// key names only, never values.
func runSetInteractive() error {
	key, err := authenticate()
	if err != nil {
		return err
	}
	defer clear(key)

	fmt.Fprintf(os.Stderr, "Adding secrets to namespace '%s'. Press Esc at the name prompt to finish.\n", namespace)

	var created, updated []string
	seen := map[string]bool{}
	record := func(name string, existed bool) {
		if seen[name] {
			return
		}
		seen[name] = true
		if existed {
			updated = append(updated, name)
		} else {
			created = append(created, name)
		}
	}
	defer func() { writeSetSummary(os.Stderr, created, updated) }()

	for {
		name, err := promptKeyNameFn("Secret name:")
		if errors.Is(err, ErrCancelled) {
			return nil
		}
		if err != nil {
			return err
		}

		if err := setOneInteractive(key, name, record); err != nil {
			return err
		}

		another, err := promptConfirmYN("Add another secret?", false)
		if err != nil && !errors.Is(err, ErrCancelled) {
			return err
		}
		if !another {
			return nil
		}
	}
}

// setOneInteractive runs the overwrite check and value prompt for one key in
// the multi-secret loop. Declining or cancelling skips the key and returns nil.
func setOneInteractive(key []byte, name string, record func(string, bool)) error {
	secrets, err := store.LoadNamespaceSecrets(namespace)
	if err != nil {
		return err
	}
	_, exists := secrets[name]

	if exists {
		if setNoOverwrite {
			fmt.Fprintf(os.Stderr, "Secret '%s' already exists; skipped (--no-overwrite).\n", name)
			return nil
		}
		if !setForce {
			ok, err := promptConfirmYN(fmt.Sprintf("Overwrite existing secret '%s'?", name), false)
			if err != nil && !errors.Is(err, ErrCancelled) {
				return err
			}
			if !ok {
				fmt.Fprintf(os.Stderr, "Secret '%s' was not changed.\n", name)
				return nil
			}
		}
	}

	plaintext, err := promptSetValue(fmt.Sprintf("Value for %s:", name), true)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			fmt.Fprintf(os.Stderr, "Secret '%s' was not changed.\n", name)
			return nil
		}
		return fmt.Errorf("reading secret: %w", err)
	}
	defer clear(plaintext)
	if len(plaintext) == 0 {
		fmt.Fprintf(os.Stderr, "Secret value cannot be empty; '%s' was not changed.\n", name)
		return nil
	}

	if err := storeSecret(key, secrets, name, plaintext); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, setResultMessage(name, exists))
	record(name, exists)
	return nil
}

// writeSetSummary prints which keys were created or updated, never values.
func writeSetSummary(w io.Writer, created, updated []string) {
	if len(created) == 0 && len(updated) == 0 {
		fmt.Fprintln(w, "No secrets were set.")
		return
	}
	if len(created) > 0 {
		fmt.Fprintf(w, "Created %s%s: %s\n", promptPlural(len(created), "secret", "secrets"), namespaceSuffix(), strings.Join(created, ", "))
	}
	if len(updated) > 0 {
		fmt.Fprintf(w, "Updated %s%s: %s\n", promptPlural(len(updated), "secret", "secrets"), namespaceSuffix(), strings.Join(updated, ", "))
	}
}

// keyNamePromptModel is an inline Bubble Tea prompt for a secret key name
// with inline validation. Key names are not secret, so input is visible.
type keyNamePromptModel struct {
	label     string
	input     textinput.Model
	errMsg    string
	value     string
	submitted bool
	cancelled bool
}

func newKeyNamePromptModel(label string) keyNamePromptModel {
	ti := textinput.New()
	ti.Prompt = ""
	ti.CharLimit = 256
	ti.Width = defaultInputWidth
	ti.Focus()
	return keyNamePromptModel{label: strings.TrimRight(label, " "), input: ti}
}

func (m keyNamePromptModel) Init() tea.Cmd { return textinput.Blink }

func (m keyNamePromptModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if msg, ok := msg.(tea.KeyMsg); ok {
		switch msg.Type {
		case tea.KeyCtrlC, tea.KeyEsc:
			m.cancelled = true
			m.input.Blur()
			return m, tea.Quit
		case tea.KeyEnter:
			name := strings.TrimSpace(m.input.Value())
			if err := validateSecretKeyName(name); err != nil {
				m.errMsg = err.Error()
				return m, nil
			}
			m.value = name
			m.submitted = true
			m.input.Blur()
			return m, tea.Quit
		}
		m.errMsg = ""
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m keyNamePromptModel) View() string {
	label := promptLabelStyle.Render(m.label) + " "
	if m.cancelled {
		return label + promptMutedStyle.Render("(done)") + "\n"
	}
	if m.submitted {
		return label + m.value + "\n"
	}
	status := promptMutedStyle.Render("A-Z, 0-9, _ • enter confirm • esc/ctrl+c finish")
	if m.errMsg != "" {
		status = promptErrStyle.Render(m.errMsg)
	}
	return label + m.input.View() + "\n" + status + "\n"
}

// promptKeyNameTUI prompts for a valid key name on the terminal. Esc or
// Ctrl+C returns ErrCancelled.
func promptKeyNameTUI(label string) (string, error) {
	in, out, closeFn, err := openTTYIOFn()
	if err != nil {
		return "", fmt.Errorf("cannot open terminal for key prompt: %w", err)
	}
	defer closeFn()

	if !isTerminalFile(in) || !isTerminalFile(out) {
		return promptKeyNameFallback(in, out, label)
	}

	p := tea.NewProgram(newKeyNamePromptModel(label), tea.WithInput(in), tea.WithOutput(out))
	final, err := p.Run()
	if err != nil {
		return "", fmt.Errorf("reading key name: %w", err)
	}
	fm, ok := final.(keyNamePromptModel)
	if !ok {
		return "", fmt.Errorf("unexpected key prompt model type %T", final)
	}
	if fm.cancelled || !fm.submitted {
		return "", ErrCancelled
	}
	return fm.value, nil
}

func promptKeyNameFallback(in, out *os.File, label string) (string, error) {
	if out != nil && label != "" {
		fmt.Fprint(out, label+" ")
	}
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("reading key name: %w", err)
	}
	name := strings.TrimSpace(line)
	if errors.Is(err, io.EOF) && name == "" {
		return "", ErrCancelled
	}
	if err := validateSecretKeyName(name); err != nil {
		return "", err
	}
	return name, nil
}
