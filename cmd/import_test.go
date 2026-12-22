package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeEnvFile writes content to a .env file inside t.TempDir() and returns
// the absolute path.
func writeEnvFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	return path
}

// resetImportFlags restores import flag state and installs safe seams.
// setup() clears onConflict to "" and Cobra never resets flag vars or their
// Changed bits between execCmd calls, so each import test starts here. The
// default seams report "no terminal" and fail the test if the picker runs.
func resetImportFlags(t *testing.T) {
	t.Helper()
	reset := func() {
		onConflict = "fail"
		importSkipEmpty = false
		for _, name := range []string{"on-conflict", "skip-empty"} {
			if f := importCmd.Flags().Lookup(name); f != nil {
				f.Changed = false
			}
		}
	}
	reset()
	withImportInteractive(t, false)
	withImportPicker(t, func(items []importKeyItem) ([]string, error) {
		t.Fatalf("import key picker should not run (items: %v)", importItemKeys(items))
		return nil, nil
	})
	t.Cleanup(reset)
}

// withImportInteractive forces importInteractiveFn to report interactive.
func withImportInteractive(t *testing.T, interactive bool) {
	t.Helper()
	orig := importInteractiveFn
	importInteractiveFn = func(bool) bool { return interactive }
	t.Cleanup(func() { importInteractiveFn = orig })
}

// withImportPicker replaces runImportPickerFn for one test.
func withImportPicker(t *testing.T, fn func([]importKeyItem) ([]string, error)) {
	t.Helper()
	orig := runImportPickerFn
	runImportPickerFn = fn
	t.Cleanup(func() { runImportPickerFn = orig })
}

// acceptPickerDefaults is a picker stub returning the default selection and
// recording the items it was shown.
func acceptPickerDefaults(seen *[]importKeyItem) func([]importKeyItem) ([]string, error) {
	return func(items []importKeyItem) ([]string, error) {
		*seen = append([]importKeyItem(nil), items...)
		return newImportPickerModel(items).selectedKeys(), nil
	}
}

func importItemKeys(items []importKeyItem) []string {
	keys := make([]string, len(items))
	for i, it := range items {
		keys[i] = it.Key
	}
	return keys
}

// withImportStdin replaces os.Stdin with a pipe carrying content.
func withImportStdin(t *testing.T, content string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	go func() {
		_, _ = w.Write([]byte(content))
		_ = w.Close()
	}()
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = orig
		_ = r.Close()
	})
}

func seedSecret(t *testing.T, key, value string) {
	t.Helper()
	resetSetFlags()
	if _, _, err := execCmd(t, "set", key, "--password", testPassword, "--value", value); err != nil {
		t.Fatalf("seed set %s failed: %v", key, err)
	}
	resetSetFlags()
}

func mustGet(t *testing.T, key, want string) {
	t.Helper()
	got, _, err := execCmd(t, "get", key, "--password", testPassword)
	if err != nil {
		t.Fatalf("get %s failed: %v", key, err)
	}
	if got != want {
		t.Fatalf("get %s = %q, want %q", key, got, want)
	}
}

func TestImportNamespaceConflictsAreScoped(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	seedSecret(t, "API_KEY", "default-value")
	path := writeEnvFile(t, "API_KEY=imported-value\nNEW_KEY=new-value\n")
	// The matching default key must not cause a conflict in production.
	_, stderr, err := execCmd(t, "import", path, "-n", "production", "--password", testPassword, "--on-conflict", "fail")
	if err != nil || !strings.Contains(stderr, `2 added, 0 overwritten, 0 skipped (existing), 0 skipped (empty) in namespace "production".`) {
		t.Fatalf("initial namespaced import: %v, %s", err, stderr)
	}
	if _, _, err := execCmd(t, "import", path, "-n", "production", "--password", testPassword, "--on-conflict", "fail"); err == nil {
		t.Fatal("expected conflicts within production")
	}
	for ns, want := range map[string]string{"default": "default-value", "production": "imported-value"} {
		out, _, err := execCmd(t, "get", "API_KEY", "-n", ns, "--password", testPassword)
		if err != nil || out != want {
			t.Fatalf("get in %s = %q, %v; want %q", ns, out, err, want)
		}
	}
}

func TestImport_Picker_NoConflictsAddsAll(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	withImportInteractive(t, true)
	var seen []importKeyItem
	withImportPicker(t, acceptPickerDefaults(&seen))

	envPath := writeEnvFile(t, "K1=val1\nK2=val2\nK3=val3\n")
	stdout, stderr, err := execCmd(t, "import", envPath, "--password", testPassword)
	if err != nil {
		t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout must stay clean, got %q", stdout)
	}
	if !strings.Contains(stderr, "Found 3 new secrets and 0 pre-existing secrets") {
		t.Fatalf("stderr missing found line: %s", stderr)
	}
	if !strings.Contains(stderr, "Import complete: 3 added, 0 overwritten, 0 skipped (existing), 0 skipped (empty).") {
		t.Fatalf("stderr missing completion line: %s", stderr)
	}
	if got := strings.Join(importItemKeys(seen), ","); got != "K1,K2,K3" {
		t.Fatalf("picker keys = %s", got)
	}
	mustGet(t, "K1", "val1")
}

func TestImport_Picker_DefaultsSkipExisting(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	seedSecret(t, "EXISTING", "oldvalue")
	withImportInteractive(t, true)
	var seen []importKeyItem
	withImportPicker(t, acceptPickerDefaults(&seen))

	envPath := writeEnvFile(t, "EXISTING=newvalue\nNEWKEY=fresh\n")
	_, stderr, err := execCmd(t, "import", envPath, "--password", testPassword)
	if err != nil {
		t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
	}
	want := []importKeyItem{
		{Key: "EXISTING", Status: importKeyOverwrite, Selected: false},
		{Key: "NEWKEY", Status: importKeyNew, Selected: true},
	}
	if fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Fatalf("picker items = %+v, want %+v", seen, want)
	}
	if !strings.Contains(stderr, "Import complete: 1 added, 0 overwritten, 1 skipped (existing), 0 skipped (empty).") {
		t.Fatalf("stderr missing completion line: %s", stderr)
	}
	mustGet(t, "EXISTING", "oldvalue")
	mustGet(t, "NEWKEY", "fresh")
}

func TestImport_Picker_SelectedOverwrite(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	seedSecret(t, "EXISTING", "oldvalue")
	withImportInteractive(t, true)
	withImportPicker(t, func(items []importKeyItem) ([]string, error) {
		return []string{"EXISTING"}, nil
	})

	envPath := writeEnvFile(t, "EXISTING=newvalue\nNEWKEY=fresh\n")
	_, stderr, err := execCmd(t, "import", envPath, "--password", testPassword)
	if err != nil {
		t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Import complete: 0 added, 1 overwritten, 0 skipped (existing), 0 skipped (empty), 1 not selected.") {
		t.Fatalf("stderr missing completion line: %s", stderr)
	}
	mustGet(t, "EXISTING", "newvalue")
	if out, _, _ := execCmd(t, "list"); strings.Contains(out, "NEWKEY") {
		t.Fatalf("deselected NEWKEY was imported: %s", out)
	}
}

func TestImport_Picker_CancelMakesNoChangesAndNeverAuthenticates(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	seedSecret(t, "EXISTING", "oldvalue")
	withImportInteractive(t, true)
	withImportPicker(t, func([]importKeyItem) ([]string, error) { return nil, ErrCancelled })
	forbidPasswordPrompt(t)

	envPath := writeEnvFile(t, "EXISTING=newvalue\nNEWKEY=fresh\n")
	_, stderr, err := execCmd(t, "import", envPath)
	if err != nil {
		t.Fatalf("import returned error on cancel: %v\nstderr: %s", err, stderr)
	}
	if !strings.Contains(stderr, "Import cancelled. No changes made.") {
		t.Fatalf("stderr missing cancel line: %s", stderr)
	}
	if out, _, _ := execCmd(t, "list"); strings.Contains(out, "NEWKEY") {
		t.Fatalf("list contains NEWKEY after cancel: %s", out)
	}
	mustGet(t, "EXISTING", "oldvalue")
}

func TestImport_Picker_NothingSelectedSkipsAuth(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	withImportInteractive(t, true)
	withImportPicker(t, func([]importKeyItem) ([]string, error) { return nil, nil })
	forbidPasswordPrompt(t)

	envPath := writeEnvFile(t, "A=1\nB=2\n")
	_, stderr, err := execCmd(t, "import", envPath)
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if !strings.Contains(stderr, "No changes made: 0 added, 0 overwritten, 0 skipped (existing), 0 skipped (empty), 2 not selected.") {
		t.Fatalf("stderr = %s", stderr)
	}
}

func TestImport_Picker_LostTerminalIsActionable(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	withImportInteractive(t, true)
	withImportPicker(t, func([]importKeyItem) ([]string, error) { return nil, ErrNonInteractive })

	_, _, err := execCmd(t, "import", writeEnvFile(t, "A=1\n"), "--password", testPassword)
	if err == nil || !strings.Contains(err.Error(), "--on-conflict") {
		t.Fatalf("err = %v, want hint mentioning --on-conflict", err)
	}
	if strings.Contains(err.Error(), "--skip-empty") {
		t.Fatalf("err = %v, want no --skip-empty hint without empty keys", err)
	}
}

func TestImport_Picker_LostTerminalSuggestsSkipEmpty(t *testing.T) {
	for _, tc := range []struct {
		name          string
		extraArgs     []string
		wantSkipEmpty bool
	}{
		{"without --skip-empty", nil, true},
		{"with --skip-empty", []string{"--skip-empty"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			resetImportFlags(t)
			withImportInteractive(t, true)
			withImportPicker(t, func([]importKeyItem) ([]string, error) { return nil, ErrNonInteractive })

			args := append([]string{"import", writeEnvFile(t, "A=1\nEMPTY=\n"), "--password", testPassword}, tc.extraArgs...)
			_, _, err := execCmd(t, args...)
			if err == nil || !strings.Contains(err.Error(), "--on-conflict") {
				t.Fatalf("err = %v, want hint mentioning --on-conflict", err)
			}
			if got := strings.Contains(err.Error(), "--skip-empty"); got != tc.wantSkipEmpty {
				t.Fatalf("err = %v, mentions --skip-empty = %v, want %v", err, got, tc.wantSkipEmpty)
			}
		})
	}
}

func TestImport_ExplicitOnConflictSkipsPickerInTTY(t *testing.T) {
	for _, tc := range []struct {
		policy       string
		wantExisting string
		wantSummary  string
	}{
		{"overwrite", "newvalue", "Import complete: 1 added, 1 overwritten, 0 skipped (existing), 0 skipped (empty)."},
		{"skip", "oldvalue", "Import complete: 1 added, 0 overwritten, 1 skipped (existing), 0 skipped (empty)."},
	} {
		t.Run(tc.policy, func(t *testing.T) {
			setup(t)
			initVault(t)
			resetImportFlags(t)
			seedSecret(t, "EXISTING", "oldvalue")
			// Interactive terminal available, but the picker stub installed by
			// resetImportFlags fails the test if it is shown.
			withImportInteractive(t, true)

			envPath := writeEnvFile(t, "EXISTING=newvalue\nNEWKEY=fresh\n")
			_, stderr, err := execCmd(t, "import", envPath, "--password", testPassword, "--on-conflict", tc.policy)
			if err != nil {
				t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
			}
			if !strings.Contains(stderr, tc.wantSummary) {
				t.Fatalf("stderr = %s, want %q", stderr, tc.wantSummary)
			}
			mustGet(t, "EXISTING", tc.wantExisting)
		})
	}

	t.Run("fail", func(t *testing.T) {
		setup(t)
		initVault(t)
		resetImportFlags(t)
		seedSecret(t, "EXISTING", "oldvalue")
		withImportInteractive(t, true)
		forbidPasswordPrompt(t)

		envPath := writeEnvFile(t, "EXISTING=newvalue\n")
		_, _, err := execCmd(t, "import", envPath, "--on-conflict", "fail")
		if err == nil || !strings.Contains(err.Error(), "existing keys would be overwritten: EXISTING (pass --on-conflict=skip|overwrite)") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestImport_OnConflict_NonTTY_table(t *testing.T) {
	cases := []struct {
		name            string
		conflict        string
		envContent      string
		wantErr         bool
		errContains     string
		existingGetsNew bool
	}{
		{name: "skip", conflict: "skip", envContent: "EXISTING=newvalue\nNEWKEY=fresh\n"},
		{name: "overwrite", conflict: "overwrite", envContent: "EXISTING=newvalue\nNEWKEY=fresh\n", existingGetsNew: true},
		{name: "fail-with-conflicts", conflict: "fail", envContent: "EXISTING=newvalue\nNEWKEY=fresh\n", wantErr: true, errContains: "existing keys would be overwritten"},
		{name: "fail-no-conflicts", conflict: "fail", envContent: "ONLYNEW=x\nANOTHER=y\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			resetImportFlags(t)
			seedSecret(t, "EXISTING", "oldvalue")

			envPath := writeEnvFile(t, tc.envContent)
			_, stderr, err := execCmd(t, "import", envPath, "--password", testPassword, "--on-conflict", tc.conflict)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil\nstderr: %s", stderr)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("error = %q, want it to contain %q", err.Error(), tc.errContains)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v\nstderr: %s", err, stderr)
			}
			want := "oldvalue"
			if tc.existingGetsNew {
				want = "newvalue"
			}
			mustGet(t, "EXISTING", want)
		})
	}
}

func TestImport_DefaultPolicyNonTTYConflictHint(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	seedSecret(t, "EXISTING", "oldvalue")
	forbidPasswordPrompt(t)

	_, _, err := execCmd(t, "import", writeEnvFile(t, "EXISTING=new\n"))
	if err == nil || !strings.Contains(err.Error(), "rerun in a terminal to pick keys, or pass --on-conflict=skip|overwrite") {
		t.Fatalf("err = %v", err)
	}
}

func TestImport_Stdin_NoTTY(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	withImportStdin(t, "A=1\nB=two words\n")

	stdout, stderr, err := execCmd(t, "import", "-", "--password", testPassword)
	if err != nil {
		t.Fatalf("import - failed: %v\nstderr: %s", err, stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout must stay clean, got %q", stdout)
	}
	if !strings.Contains(stderr, "Found 2 new secrets and 0 pre-existing secrets in stdin.") {
		t.Fatalf("stderr = %s", stderr)
	}
	mustGet(t, "A", "1")
	mustGet(t, "B", "two words")
}

func TestImport_Stdin_NoTTYConflictNeedsFlag(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	seedSecret(t, "A", "old")
	withImportStdin(t, "A=1\n")
	forbidPasswordPrompt(t)

	_, _, err := execCmd(t, "import", "-")
	if err == nil || !strings.Contains(err.Error(), "--on-conflict=skip|overwrite") {
		t.Fatalf("err = %v, want --on-conflict hint", err)
	}
}

func TestImport_Stdin_WithTTYSeam(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	withImportStdin(t, "A=1\nB=\nC=3\n")

	var gotFromStdin []bool
	orig := importInteractiveFn
	importInteractiveFn = func(fromStdin bool) bool {
		gotFromStdin = append(gotFromStdin, fromStdin)
		return true
	}
	t.Cleanup(func() { importInteractiveFn = orig })

	var seen []importKeyItem
	withImportPicker(t, acceptPickerDefaults(&seen))

	// The master password comes from the TTY prompt seam, never stdin.
	useMockKeyring(t)
	password = ""
	passwordFile = ""
	t.Setenv("OBSCURO_PASSWORD", "")
	prompts := 0
	origPrompt := promptPasswordFn
	promptPasswordFn = func(string) (string, error) {
		prompts++
		return testPassword, nil
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	_, stderr, err := execCmd(t, "import", "-")
	if err != nil {
		t.Fatalf("import - failed: %v\nstderr: %s", err, stderr)
	}
	if len(gotFromStdin) != 1 || !gotFromStdin[0] {
		t.Fatalf("importInteractiveFn calls = %v, want [true]", gotFromStdin)
	}
	if prompts != 1 {
		t.Fatalf("password prompts = %d, want 1", prompts)
	}
	want := []importKeyItem{
		{Key: "A", Status: importKeyNew, Selected: true},
		{Key: "B", Status: importKeyEmpty},
		{Key: "C", Status: importKeyNew, Selected: true},
	}
	if fmt.Sprint(seen) != fmt.Sprint(want) {
		t.Fatalf("picker items = %+v, want %+v", seen, want)
	}
	if !strings.Contains(stderr, "Import complete: 2 added, 0 overwritten, 0 skipped (existing), 1 skipped (empty).") {
		t.Fatalf("stderr = %s", stderr)
	}
	mustGet(t, "A", "1")
	mustGet(t, "C", "3")
}

func TestImport_Stdin_PasswordFileStdinRejected(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	withImportStdin(t, "A=1\n")

	_, _, err := execCmd(t, "import", "-", "--password-file", "-")
	if err == nil || !strings.Contains(err.Error(), "--password-file") {
		t.Fatalf("err = %v", err)
	}
}

func TestImport_Stdin_SizeCap(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	forbidPasswordPrompt(t)
	orig := importMaxInputBytes
	importMaxInputBytes = 64
	t.Cleanup(func() { importMaxInputBytes = orig })

	withImportStdin(t, "A="+strings.Repeat("x", 4096)+"\n")
	_, _, err := execCmd(t, "import", "-")
	if err == nil || !strings.Contains(err.Error(), "exceeds the 64-byte import size limit") {
		t.Fatalf("err = %v", err)
	}

	resetImportFlags(t)
	withImportStdin(t, "A="+strings.Repeat("x", 32)+"\n")
	if _, stderr, err := execCmd(t, "import", "-", "--password", testPassword); err != nil {
		t.Fatalf("under-limit import failed: %v\n%s", err, stderr)
	}
}

func TestImport_DefaultSizeCapIs10MiB(t *testing.T) {
	if importMaxInputBytes != 10<<20 {
		t.Fatalf("importMaxInputBytes = %d, want 10 MiB", importMaxInputBytes)
	}
	if got := formatImportLimit(importMaxInputBytes); got != "10 MiB" {
		t.Fatalf("formatImportLimit = %q", got)
	}
}

func TestImport_SkipEmpty(t *testing.T) {
	t.Run("non-interactive", func(t *testing.T) {
		setup(t)
		initVault(t)
		resetImportFlags(t)
		envPath := writeEnvFile(t, "A=1\nB=\nC=3\n")

		_, stderr, err := execCmd(t, "import", envPath, "--password", testPassword, "--skip-empty")
		if err != nil {
			t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
		}
		if !strings.Contains(stderr, "Import complete: 2 added, 0 overwritten, 0 skipped (existing), 1 skipped (empty).") {
			t.Fatalf("stderr = %s", stderr)
		}
		if out, _, _ := execCmd(t, "list"); strings.Contains(out, "B") {
			t.Fatalf("empty key B was imported: %q", out)
		}
	})

	t.Run("interactive hides empty keys", func(t *testing.T) {
		setup(t)
		initVault(t)
		resetImportFlags(t)
		withImportInteractive(t, true)
		var seen []importKeyItem
		withImportPicker(t, acceptPickerDefaults(&seen))

		_, stderr, err := execCmd(t, "import", writeEnvFile(t, "A=1\nB=\n"), "--password", testPassword, "--skip-empty")
		if err != nil {
			t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
		}
		if got := strings.Join(importItemKeys(seen), ","); got != "A" {
			t.Fatalf("picker keys = %s, want A", got)
		}
		if !strings.Contains(stderr, "1 skipped (empty)") {
			t.Fatalf("stderr = %s", stderr)
		}
	})

	t.Run("picker cannot select empty keys", func(t *testing.T) {
		setup(t)
		initVault(t)
		resetImportFlags(t)
		withImportInteractive(t, true)
		withImportPicker(t, func([]importKeyItem) ([]string, error) { return []string{"A", "B"}, nil })

		_, stderr, err := execCmd(t, "import", writeEnvFile(t, "A=1\nB=\n"), "--password", testPassword)
		if err != nil {
			t.Fatalf("import failed: %v\nstderr: %s", err, stderr)
		}
		if !strings.Contains(stderr, "1 added, 0 overwritten, 0 skipped (existing), 1 skipped (empty).") {
			t.Fatalf("stderr = %s", stderr)
		}
	})

	t.Run("all empty skips auth", func(t *testing.T) {
		setup(t)
		initVault(t)
		resetImportFlags(t)
		forbidPasswordPrompt(t)
		_, stderr, err := execCmd(t, "import", writeEnvFile(t, "A=\nB=\n"), "--skip-empty")
		if err != nil {
			t.Fatalf("import failed: %v", err)
		}
		if !strings.Contains(stderr, "No changes made: 0 added, 0 overwritten, 0 skipped (existing), 2 skipped (empty).") {
			t.Fatalf("stderr = %s", stderr)
		}
	})
}

func TestImport_PreAuthValidation(t *testing.T) {
	cases := []struct {
		name    string
		content string
		args    []string
		wantErr string
	}{
		{name: "invalid key", content: "foo=bar\n", wantErr: "invalid key names"},
		{name: "malformed syntax", content: "GOOD=1\nBAD-KEY=x\n", wantErr: "line 2: invalid character in key name"},
		{name: "unterminated quote", content: "A=\"open\n", wantErr: "line 1: unterminated quoted value"},
		{name: "empty value", content: "A=\n", wantErr: "--skip-empty"},
		{name: "missing file", args: []string{"/nonexistent/path.env"}, wantErr: "reading .env file"},
		{name: "invalid on-conflict", content: "A=1\n", args: []string{"--on-conflict", "explode"}, wantErr: "must be one of skip, overwrite, fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			resetImportFlags(t)
			forbidPasswordPrompt(t)

			args := []string{"import"}
			if tc.name != "missing file" {
				args = append(args, writeEnvFile(t, tc.content))
			}
			args = append(args, tc.args...)
			listBefore, _, _ := execCmd(t, "list")
			_, _, err := execCmd(t, args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
			}
			if listAfter, _, _ := execCmd(t, "list"); listAfter != listBefore {
				t.Fatalf("list changed after failed import: %q -> %q", listBefore, listAfter)
			}
		})
	}
}

func TestImport_SanitizedParseErrors(t *testing.T) {
	const sentinel = "SENTINEL_s3cr3t_9f2c"
	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{name: "bad key char", content: "OK=1\nBAD-KEY=" + sentinel + "\nAFTER=" + sentinel + "\n", wantErr: "line 2: invalid character in key name"},
		{name: "unterminated", content: "OK=1\n\nTOKEN=\"" + sentinel + "\nNEXT=" + sentinel + "\n", wantErr: "line 3: unterminated quoted value"},
		{name: "bare secret line", content: "OK=1\n" + sentinel + "\nNEXT=1\n", wantErr: "line 2: invalid character in key name"},
		{name: "bare secret last line", content: "OK=1\n" + sentinel + "\n", wantErr: "line 2: invalid character in key name"},
		{name: "bare secret no newline", content: "OK=1\n" + sentinel, wantErr: "invalid key names"},
		{name: "key with spaces", content: "MY KEY=" + sentinel + "\n", wantErr: "invalid key names"},
		{name: "value with lowercase key", content: "lower=" + sentinel + "\n", wantErr: "invalid key names"},
		{name: "secret line as key", content: "OK=1\n" + sentinel + "==\n", wantErr: "line 2"},
		{name: "secret line as yaml key", content: "OK=1\n\n" + sentinel + ":\n", wantErr: "line 3"},
		{name: "secret as exported key", content: "export " + sentinel + "=1\n", wantErr: "line 1"},
	}
	for _, tc := range cases {
		for _, viaStdin := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stdin=%v", tc.name, viaStdin), func(t *testing.T) {
				setup(t)
				initVault(t)
				resetImportFlags(t)
				forbidPasswordPrompt(t)

				src := "-"
				if viaStdin {
					withImportStdin(t, tc.content)
				} else {
					src = writeEnvFile(t, tc.content)
				}
				stdout, stderr, err := execCmd(t, "import", src)
				if err == nil {
					t.Fatal("expected parse error")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %q, want it to contain %q", err, tc.wantErr)
				}
				for what, s := range map[string]string{"error": err.Error(), "stdout": stdout, "stderr": stderr} {
					if strings.Contains(s, sentinel) {
						t.Fatalf("sentinel leaked into %s: %q", what, s)
					}
				}
			})
		}
	}
}

func TestImport_EmptyInput(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)
	forbidPasswordPrompt(t)
	_, stderr, err := execCmd(t, "import", writeEnvFile(t, "# only a comment\n\n"))
	if err != nil {
		t.Fatalf("import failed: %v", err)
	}
	if !strings.Contains(stderr, "No keys found") {
		t.Fatalf("stderr = %s", stderr)
	}
}

func TestImport_WrongPassword_MakesNoChanges(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)

	envPath := writeEnvFile(t, "GOODKEY=value\n")
	listBefore, _, err := execCmd(t, "list")
	if err != nil {
		t.Fatalf("list (before) failed: %v", err)
	}
	_, _, err = execCmd(t, "import", envPath, "--password", "wrongpassword")
	if err == nil || !strings.Contains(err.Error(), "incorrect password") {
		t.Fatalf("err = %v, want incorrect password", err)
	}
	if listAfter, _, _ := execCmd(t, "list"); listAfter != listBefore {
		t.Fatalf("list changed after failed import\nbefore: %q\nafter:  %q", listBefore, listAfter)
	}
}

func TestImport_NotInitialized(t *testing.T) {
	setup(t)
	resetImportFlags(t)
	forbidPasswordPrompt(t)
	_, _, err := execCmd(t, "import", writeEnvFile(t, "A=1\n"))
	if err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("err = %v", err)
	}
}

func TestImport_MissingArg_ReturnsError(t *testing.T) {
	setup(t)
	initVault(t)
	resetImportFlags(t)

	if _, _, err := execCmd(t, "import", "--password", testPassword); err == nil {
		t.Fatalf("expected cobra arg error, got nil")
	}
}
