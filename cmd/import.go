package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/guneet-xyz/obscuro/internal/crypto"
	"github.com/guneet-xyz/obscuro/internal/store"
	"github.com/spf13/cobra"
)

var onConflict string
var importSkipEmpty bool

var importCmd = &cobra.Command{
	Use:   "import FILE|-",
	Short: "Import secrets from a .env file (or - for stdin)",
	Long: `Import secrets from a .env file, or from stdin when FILE is "-".

In a terminal, an interactive picker lists key names (never values) with
[new]/[overwrite]/[empty] badges so you can choose which keys to import. The
picker and password prompt use the terminal even when the .env data is piped
on stdin. Passing --on-conflict explicitly skips the picker and imports every
key using that policy, as do non-interactive runs.

Keys with empty values are never imported: pass --skip-empty to skip them,
otherwise non-interactive runs fail. The input is validated before the master
password is requested, and parse errors report only a line number.`,
	Args:         cobra.ExactArgs(1),
	SilenceUsage: true,
	RunE:         runImport,
}

func init() {
	importCmd.Flags().StringVar(&onConflict, "on-conflict", "fail", "how to handle pre-existing keys: skip, overwrite, or fail (passing it skips the interactive picker)")
	importCmd.Flags().BoolVar(&importSkipEmpty, "skip-empty", false, "skip keys with empty values instead of failing")
	rootCmd.AddCommand(importCmd)
}

// importPlan is the outcome of key selection: which keys to write and how
// many were skipped for each reason.
type importPlan struct {
	keys            []string
	skippedExisting int
	skippedEmpty    int
	notSelected     int
}

func runImport(cmd *cobra.Command, args []string) error {
	errOut := cmd.ErrOrStderr()
	src := args[0]
	fromStdin := src == importStdinSource

	policy := onConflict
	if policy == "" {
		policy = "fail"
	}
	switch policy {
	case "skip", "overwrite", "fail":
	default:
		return fmt.Errorf("invalid --on-conflict %q: must be one of skip, overwrite, fail", onConflict)
	}
	explicitPolicy := cmd.Flags().Changed("on-conflict")

	if fromStdin && passwordFile == "-" {
		return fmt.Errorf("cannot read both the .env data and --password-file from stdin; pass the password via a --password-file path, OBSCURO_PASSWORD, or the interactive prompt")
	}

	// Read, parse, and validate everything before authenticating so a bad
	// input never costs a password prompt or an Argon2id unlock.
	if fromStdin && isTerminalFile(os.Stdin) {
		fmt.Fprintln(errOut, "Reading .env data from stdin; press Ctrl+D when done.")
	}
	data, err := readImportInput(src, os.Stdin)
	if err != nil {
		return err
	}
	defer clear(data)
	parsed, err := parseImportData(data)
	if err != nil {
		return err
	}
	label := importSourceLabel(src)
	if len(parsed) == 0 {
		fmt.Fprintf(errOut, "No keys found in %s. No changes made.\n", label)
		return nil
	}

	if !store.IsInitialized() {
		return fmt.Errorf("not initialized — run 'obscuro init' first")
	}
	existing, err := store.LoadNamespaceSecrets(namespace)
	if err != nil {
		return err
	}

	var newKeys, existingKeys []string
	emptyKeys := emptyImportKeys(parsed)
	for k, v := range parsed {
		if v == "" {
			continue
		}
		if _, ok := existing[k]; ok {
			existingKeys = append(existingKeys, k)
		} else {
			newKeys = append(newKeys, k)
		}
	}
	sort.Strings(newKeys)
	sort.Strings(existingKeys)

	emptyNote := ""
	if len(emptyKeys) > 0 {
		emptyNote = fmt.Sprintf(" (%d with empty values)", len(emptyKeys))
	}
	fmt.Fprintf(errOut, "Found %d new secrets and %d pre-existing secrets in %s%s.\n", len(newKeys), len(existingKeys), label, emptyNote)

	var plan importPlan
	if !explicitPolicy && importInteractiveFn(fromStdin) {
		plan, err = pickImportKeys(parsed, existing, emptyKeys, policy)
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				fmt.Fprint(errOut, "Import cancelled. No changes made.\n")
				return nil
			}
			if errors.Is(err, ErrNonInteractive) {
				hint := "pass --on-conflict=skip|overwrite to import without it"
				if len(emptyKeys) > 0 && !importSkipEmpty {
					hint += ", and --skip-empty to skip keys with empty values"
				}
				return fmt.Errorf("cannot show the import key picker: no terminal available (%s)", hint)
			}
			return err
		}
	} else {
		plan, err = planNonInteractiveImport(newKeys, existingKeys, emptyKeys, policy, explicitPolicy)
		if err != nil {
			return err
		}
	}

	if len(plan.keys) == 0 {
		writeImportSummary(errOut, "No changes made", 0, 0, plan)
		return nil
	}

	key, err := authenticate()
	if err != nil {
		return err
	}
	defer clear(key)

	merged := make(map[string]string, len(existing)+len(plan.keys))
	for k, v := range existing {
		merged[k] = v
	}
	var added, overwritten int
	for _, k := range plan.keys {
		plaintext := []byte(parsed[k])
		enc, err := crypto.EncryptSecret(key, plaintext, namespace, k)
		clear(plaintext)
		if err != nil {
			return fmt.Errorf("encrypting %q: %w", k, err)
		}
		if _, exists := existing[k]; exists {
			overwritten++
		} else {
			added++
		}
		merged[k] = enc
	}

	if err := store.SaveNamespaceSecrets(namespace, merged); err != nil {
		return err
	}

	writeImportSummary(errOut, "Import complete", added, overwritten, plan)
	return nil
}

// planNonInteractiveImport selects every non-empty key, applying the
// --on-conflict policy and --skip-empty without prompting.
func planNonInteractiveImport(newKeys, existingKeys, emptyKeys []string, policy string, explicitPolicy bool) (importPlan, error) {
	if len(emptyKeys) > 0 && !importSkipEmpty {
		return importPlan{}, fmt.Errorf("empty values not allowed for keys: %s (pass --skip-empty to skip them)", strings.Join(emptyKeys, ", "))
	}
	if len(existingKeys) > 0 && policy == "fail" {
		hint := "pass --on-conflict=skip|overwrite"
		if !explicitPolicy {
			hint = "rerun in a terminal to pick keys, or pass --on-conflict=skip|overwrite"
		}
		return importPlan{}, fmt.Errorf("existing keys would be overwritten: %s (%s)", strings.Join(existingKeys, ", "), hint)
	}

	plan := importPlan{skippedEmpty: len(emptyKeys)}
	plan.keys = append(plan.keys, newKeys...)
	if policy == "overwrite" {
		plan.keys = append(plan.keys, existingKeys...)
	} else {
		plan.skippedExisting = len(existingKeys)
	}
	return plan, nil
}

// pickImportKeys runs the interactive key picker. New keys start selected;
// pre-existing keys start selected only under --on-conflict=overwrite. Empty
// values are listed as locked [empty] rows unless --skip-empty hides them.
func pickImportKeys(parsed, existing map[string]string, emptyKeys []string, policy string) (importPlan, error) {
	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	items := make([]importKeyItem, 0, len(keys))
	for _, k := range keys {
		_, exists := existing[k]
		switch {
		case parsed[k] == "":
			if !importSkipEmpty {
				items = append(items, importKeyItem{Key: k, Status: importKeyEmpty})
			}
		case exists:
			items = append(items, importKeyItem{Key: k, Status: importKeyOverwrite, Selected: policy == "overwrite"})
		default:
			items = append(items, importKeyItem{Key: k, Status: importKeyNew, Selected: true})
		}
	}

	plan := importPlan{skippedEmpty: len(emptyKeys)}
	if len(keys) == len(emptyKeys) {
		return plan, nil
	}

	selected, err := runImportPickerFn(items)
	if err != nil {
		return importPlan{}, err
	}
	chosen := make(map[string]bool, len(selected))
	for _, k := range selected {
		if v, ok := parsed[k]; ok && v != "" {
			chosen[k] = true
		}
	}
	for _, it := range items {
		if it.Status == importKeyEmpty {
			continue
		}
		switch {
		case chosen[it.Key]:
			plan.keys = append(plan.keys, it.Key)
		case it.Status == importKeyOverwrite:
			plan.skippedExisting++
		default:
			plan.notSelected++
		}
	}
	return plan, nil
}

func writeImportSummary(w io.Writer, prefix string, added, overwritten int, plan importPlan) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d added, %d overwritten, %d skipped (existing), %d skipped (empty)",
		prefix, added, overwritten, plan.skippedExisting, plan.skippedEmpty)
	if plan.notSelected > 0 {
		fmt.Fprintf(&b, ", %d not selected", plan.notSelected)
	}
	if namespace != store.DefaultNamespace {
		fmt.Fprintf(&b, " in namespace %q", namespace)
	}
	b.WriteString(".\n")
	fmt.Fprint(w, b.String())
}
