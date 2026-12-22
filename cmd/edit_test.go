package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestParseEditorCommand(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    []string
		wantErr string
	}{
		{
			name:  "simple binary",
			input: "vim",
			want:  []string{"vim"},
		},
		{
			name:  "surrounding whitespace",
			input: "  nano  \t ",
			want:  []string{"nano"},
		},
		{
			name:  "binary with flag",
			input: "code --wait",
			want:  []string{"code", "--wait"},
		},
		{
			name:  "binary with multiple flags",
			input: "vim -n -u NONE",
			want:  []string{"vim", "-n", "-u", "NONE"},
		},
		{
			name:  "double-quoted path with spaces",
			input: `"/path with spaces/ed" --wait`,
			want:  []string{"/path with spaces/ed", "--wait"},
		},
		{
			name:  "single-quoted path and quoted arg value",
			input: `'/path with spaces/ed' --flag='hello world'`,
			want:  []string{"/path with spaces/ed", "--flag=hello world"},
		},
		{
			name:  "escaped quote inside double quotes",
			input: `"/path/ed" --title="say \"hi\""`,
			want:  []string{"/path/ed", `--title=say "hi"`},
		},
		{
			name:  "empty quoted argument preserved",
			input: `vim -u ""`,
			want:  []string{"vim", "-u", ""},
		},
		{
			name:    "empty string",
			input:   "",
			wantErr: "empty",
		},
		{
			name:    "whitespace only",
			input:   "   \t  ",
			wantErr: "empty",
		},
		{
			name:    "empty quoted executable",
			input:   `"" --wait`,
			wantErr: "empty",
		},
		{
			name:    "unterminated double quote",
			input:   `"/path with spaces/ed --wait`,
			wantErr: "unterminated quote",
		},
		{
			name:    "unterminated single quote",
			input:   `'/path with spaces/ed`,
			wantErr: "unterminated quote",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseEditorCommand(tc.input)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("parseEditorCommand(%q) = %v, nil; want error containing %q", tc.input, got, tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("parseEditorCommand(%q) error = %q; want substring %q", tc.input, err.Error(), tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseEditorCommand(%q) unexpected error: %v", tc.input, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseEditorCommand(%q) = %#v; want %#v", tc.input, got, tc.want)
			}
		})
	}

	if runtime.GOOS != "windows" {
		t.Run("backslash-escaped spaces on unix", func(t *testing.T) {
			got, err := parseEditorCommand(`/path\ with\ spaces/ed --wait`)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			want := []string{"/path with spaces/ed", "--wait"}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v; want %#v", got, want)
			}
		})
		t.Run("trailing backslash error on unix", func(t *testing.T) {
			_, err := parseEditorCommand(`vim \`)
			if err == nil || !strings.Contains(err.Error(), "unterminated escape") {
				t.Fatalf("expected unterminated escape error, got: %v", err)
			}
		})
	}
}

func makeExecutableInDir(t *testing.T, dir, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" && !strings.HasSuffix(name, ".cmd") && !strings.HasSuffix(name, ".exe") {
		name += ".cmd"
	}
	p := filepath.Join(dir, name)
	body := "#!/bin/sh\nexit 0\n"
	if runtime.GOOS == "windows" {
		body = "@echo off\r\nexit /b 0\r\n"
	}
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatalf("writing fake binary %s: %v", p, err)
	}
	return p
}

func TestResolveEditorPriorityAndValidation(t *testing.T) {
	binDir := t.TempDir()
	visualBin := makeExecutableInDir(t, binDir, "fake-visual")
	editorBin := makeExecutableInDir(t, binDir, "fake-editor")
	viBin := makeExecutableInDir(t, binDir, "vi")

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	t.Run("VISUAL beats EDITOR and preserves args", func(t *testing.T) {
		t.Setenv("VISUAL", "fake-visual --wait -n")
		t.Setenv("EDITOR", "fake-editor --other")

		bin, args, err := resolveEditor()
		if err != nil {
			t.Fatalf("resolveEditor: %v", err)
		}
		if bin != visualBin {
			t.Fatalf("bin = %q; want %q", bin, visualBin)
		}
		wantArgs := []string{"--wait", "-n"}
		if !reflect.DeepEqual(args, wantArgs) {
			t.Fatalf("args = %#v; want %#v", args, wantArgs)
		}
	})

	t.Run("EDITOR used when VISUAL unset or whitespace", func(t *testing.T) {
		t.Setenv("VISUAL", "   ")
		t.Setenv("EDITOR", "fake-editor --flag")

		bin, args, err := resolveEditor()
		if err != nil {
			t.Fatalf("resolveEditor: %v", err)
		}
		if bin != editorBin {
			t.Fatalf("bin = %q; want %q", bin, editorBin)
		}
		wantArgs := []string{"--flag"}
		if !reflect.DeepEqual(args, wantArgs) {
			t.Fatalf("args = %#v; want %#v", args, wantArgs)
		}
	})

	t.Run("defaults to vi when VISUAL and EDITOR unset", func(t *testing.T) {
		t.Setenv("VISUAL", "")
		t.Setenv("EDITOR", "")

		bin, args, err := resolveEditor()
		if err != nil {
			t.Fatalf("resolveEditor: %v", err)
		}
		if bin != viBin {
			t.Fatalf("bin = %q; want %q", bin, viBin)
		}
		if len(args) != 0 {
			t.Fatalf("args = %#v; want empty", args)
		}
	})

	t.Run("missing binary returns actionable error mentioning VISUAL and EDITOR", func(t *testing.T) {
		t.Setenv("VISUAL", "")
		t.Setenv("EDITOR", "definitely-nonexistent-obscuro-editor-9999 --wait")

		_, _, err := resolveEditor()
		if err == nil {
			t.Fatal("expected error for missing editor binary")
		}
		msg := err.Error()
		for _, want := range []string{"definitely-nonexistent-obscuro-editor-9999", "$VISUAL", "$EDITOR"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("error %q missing expected substring %q", msg, want)
			}
		}
	})

	t.Run("malformed quote returns actionable error", func(t *testing.T) {
		t.Setenv("VISUAL", `"/unterminated`)
		t.Setenv("EDITOR", "")

		_, _, err := resolveEditor()
		if err == nil {
			t.Fatal("expected error for malformed VISUAL")
		}
		if !strings.Contains(err.Error(), "unterminated quote") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestEditPreValidatesEditorBeforeAuthAndTempfile(t *testing.T) {
	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "API_KEY", "--password", testPassword, "--value", "secret-val"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	// Ensure no password is supplied so authenticate() would have to call promptPasswordFn.
	password = ""
	passwordFile = ""
	t.Setenv("OBSCURO_PASSWORD", "")
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "no-such-obscuro-editor-binary-xyz")

	promptCalls := 0
	origPrompt := promptPasswordFn
	promptPasswordFn = func(prompt string) (string, error) {
		promptCalls++
		return "", nil
	}
	t.Cleanup(func() { promptPasswordFn = origPrompt })

	countEditDirs := func() int {
		entries, err := os.ReadDir(os.TempDir())
		if err != nil {
			t.Fatalf("ReadDir(TempDir): %v", err)
		}
		n := 0
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "obscuro-edit-") {
				n++
			}
		}
		return n
	}
	beforeDirs := countEditDirs()

	_, _, err := execCmd(t, "edit", "API_KEY")
	if err == nil {
		t.Fatal("expected edit to fail for missing editor binary")
	}
	for _, want := range []string{"no-such-obscuro-editor-binary-xyz", "$VISUAL", "$EDITOR"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err.Error(), want)
		}
	}
	if promptCalls != 0 {
		t.Fatalf("promptPasswordFn called %d times; want 0 (editor must validate before auth)", promptCalls)
	}
	if afterDirs := countEditDirs(); afterDirs != beforeDirs {
		t.Fatalf("expected no temp dirs created (before=%d, after=%d)", beforeDirs, afterDirs)
	}
}

func TestNormalizeEditorOutput(t *testing.T) {
	tests := []struct {
		name     string
		original []byte
		edited   []byte
		want     []byte
	}{
		{
			name:     "single-line original without newline + editor appends LF",
			original: []byte("my-secret"),
			edited:   []byte("my-secret\n"),
			want:     []byte("my-secret"),
		},
		{
			name:     "single-line original without newline + editor appends CRLF",
			original: []byte("my-secret"),
			edited:   []byte("my-secret\r\n"),
			want:     []byte("my-secret"),
		},
		{
			name:     "single-line modified + editor appends LF",
			original: []byte("old-secret"),
			edited:   []byte("new-secret\n"),
			want:     []byte("new-secret"),
		},
		{
			name:     "single-line modified without trailing newline",
			original: []byte("old-secret"),
			edited:   []byte("new-secret"),
			want:     []byte("new-secret"),
		},
		{
			name:     "original already ended with LF preserved verbatim",
			original: []byte("my-secret\n"),
			edited:   []byte("new-secret\n"),
			want:     []byte("new-secret\n"),
		},
		{
			name:     "single-line turned into multiline preserved verbatim",
			original: []byte("my-secret"),
			edited:   []byte("line1\nline2\n"),
			want:     []byte("line1\nline2\n"),
		},
		{
			name:     "explicit blank trailing line preserved verbatim",
			original: []byte("my-secret"),
			edited:   []byte("my-secret\n\n"),
			want:     []byte("my-secret\n\n"),
		},
		{
			name:     "multiline original preserved verbatim",
			original: []byte("line1\nline2\n"),
			edited:   []byte("line1\nline2\nline3\n"),
			want:     []byte("line1\nline2\nline3\n"),
		},
		{
			name:     "new secret (nil original) single-line with LF stripped",
			original: nil,
			edited:   []byte("brand-new\n"),
			want:     []byte("brand-new"),
		},
		{
			name:     "new secret (nil original) single-line with CRLF stripped",
			original: nil,
			edited:   []byte("brand-new\r\n"),
			want:     []byte("brand-new"),
		},
		{
			name:     "new secret (nil original) multiline preserved verbatim",
			original: nil,
			edited:   []byte("-----BEGIN KEY-----\nabc\n-----END KEY-----\n"),
			want:     []byte("-----BEGIN KEY-----\nabc\n-----END KEY-----\n"),
		},
		{
			name:     "cleared buffer with single LF normalizes to empty",
			original: []byte("my-secret"),
			edited:   []byte("\n"),
			want:     []byte(""),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := normalizeEditorOutput(tc.original, tc.edited)
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("normalizeEditorOutput(%q, %q) = %q; want %q", tc.original, tc.edited, got, tc.want)
			}
		})
	}
}

// windowsReservedStem reports whether name would resolve to a Windows DOS
// device: the stem before the first '.', with trailing dots/spaces stripped,
// compared case-insensitively against the reserved set.
func windowsReservedStem(name string) bool {
	stem := strings.TrimRight(name, ". ")
	if i := strings.IndexByte(stem, '.'); i >= 0 {
		stem = stem[:i]
	}
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) {
		return stem[3] >= '0' && stem[3] <= '9'
	}
	return false
}

func TestEditorTempFilenameSanitization(t *testing.T) {
	const fallback = "obscuro-secret.txt"
	tests := []struct {
		in   string
		want string
	}{
		{"DATABASE_URL", "obscuro-DATABASE_URL.txt"},
		{"api-key.v1", "obscuro-api-key.v1.txt"},
		{"", fallback},
		{strings.Repeat("A", 64), "obscuro-" + strings.Repeat("A", 64) + ".txt"},
		{strings.Repeat("A", 65), fallback},

		// Path traversal and separators.
		{"../escape", fallback},
		{"..", fallback},
		{".", fallback},
		{"a/b", fallback},
		{"a/../b", fallback},
		{`a\b`, fallback},
		{`..\escape`, fallback},
		{`C:\Windows\win.ini`, fallback},
		{"C:evil", fallback},
		{"/etc/passwd", fallback},
		{"a\x00b", fallback},
		{"\x00", fallback},
		{"-flag", fallback},
		{".hidden", fallback},
		{"has space", fallback},
		{"trailing ", fallback},
		{"tab\tname", fallback},
		{"new\nline", fallback},
		{"ümlaut", fallback},

		// Windows reserved device names: any case, with extensions, trailing dot/space.
		{"CON", "obscuro-CON.txt"},
		{"con", "obscuro-con.txt"},
		{"Con", "obscuro-Con.txt"},
		{"PRN", "obscuro-PRN.txt"},
		{"prn.log", "obscuro-prn.log.txt"},
		{"AUX", "obscuro-AUX.txt"},
		{"aux", "obscuro-aux.txt"},
		{"Aux.txt", "obscuro-Aux.txt.txt"},
		{"NUL", "obscuro-NUL.txt"},
		{"nul", "obscuro-nul.txt"},
		{"NUL.v1", "obscuro-NUL.v1.txt"},
		{"NUL.tar.gz", "obscuro-NUL.tar.gz.txt"},
		{"COM0", "obscuro-COM0.txt"},
		{"COM1", "obscuro-COM1.txt"},
		{"com9", "obscuro-com9.txt"},
		{"Com5.txt", "obscuro-Com5.txt.txt"},
		{"LPT0", "obscuro-LPT0.txt"},
		{"LPT1", "obscuro-LPT1.txt"},
		{"LPT9", "obscuro-LPT9.txt"},
		{"lpt3.dat", "obscuro-lpt3.dat.txt"},
		{"A.", "obscuro-A..txt"},
		{"CON.", "obscuro-CON..txt"},
		{"AUX..", "obscuro-AUX...txt"},
		{"CON ", fallback},
		{"NUL .txt", fallback},
		{"CONIN$", fallback},
		{"conout$", fallback},
		{"CONOUT$.txt", fallback},
	}

	privateDir := filepath.Join(t.TempDir(), "obscuro-edit-private")
	for _, tc := range tests {
		got := editorTempFilename(tc.in)
		if got != tc.want {
			t.Errorf("editorTempFilename(%q) = %q; want %q", tc.in, got, tc.want)
		}
		if !strings.HasPrefix(got, "obscuro-") || !strings.HasSuffix(got, ".txt") {
			t.Errorf("editorTempFilename(%q) = %q; want obscuro-*.txt", tc.in, got)
		}
		if windowsReservedStem(got) {
			t.Errorf("editorTempFilename(%q) = %q is a Windows reserved device name", tc.in, got)
		}
		if strings.ContainsAny(got, "/\\:\x00 ") || got == "." || got == ".." {
			t.Errorf("editorTempFilename(%q) = %q contains a path separator or unsafe byte", tc.in, got)
		}
		joined := filepath.Join(privateDir, got)
		if filepath.Dir(joined) != privateDir || filepath.Base(joined) != got {
			t.Errorf("editorTempFilename(%q) = %q escapes private dir: %q", tc.in, got, joined)
		}
		rel, err := filepath.Rel(privateDir, joined)
		if err != nil || rel != got {
			t.Errorf("editorTempFilename(%q) = %q not a direct child of private dir (rel=%q, err=%v)", tc.in, got, rel, err)
		}
	}

	// Sanity-check the reserved-name detector used above.
	for _, name := range []string{"CON", "con.txt", "Aux.", "NUL .v1", "COM0", "lpt9.x", "CONIN$", "conout$"} {
		if !windowsReservedStem(name) {
			t.Errorf("windowsReservedStem(%q) = false; want true", name)
		}
	}
	for _, name := range []string{"obscuro-CON.txt", "CONSOLE", "COM10", "LPT", "secret"} {
		if windowsReservedStem(name) {
			t.Errorf("windowsReservedStem(%q) = true; want false", name)
		}
	}
}

func TestStopEditorSignalsReportsPendingSignal(t *testing.T) {
	pending := make(chan os.Signal, 1)
	pending <- os.Interrupt
	err := stopEditorSignals(pending)
	if err == nil || !strings.Contains(err.Error(), "interrupted by signal") {
		t.Fatalf("stopEditorSignals with pending signal = %v; want interrupted error", err)
	}

	empty := make(chan os.Signal, 1)
	if err := stopEditorSignals(empty); err != nil {
		t.Fatalf("stopEditorSignals with no pending signal = %v; want nil", err)
	}
}

func TestEditEndToEndWithFlagsWritableTTYPermsAndZeroCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell and permission bits test skipped on Windows")
	}

	setup(t)
	initVault(t)

	if _, _, err := execCmd(t, "set", "DB_PASS", "--password", testPassword, "--value", "initial-secret"); err != nil {
		t.Fatalf("set failed: %v", err)
	}

	workDir := t.TempDir()
	ttyLogPath := filepath.Join(workDir, "tty.log")
	metaPath := filepath.Join(workDir, "meta.out")
	hardlinkPath := filepath.Join(workDir, "inode-link")

	origTTY := editOpenTTYFn
	editOpenTTYFn = func() (*os.File, error) {
		return os.OpenFile(ttyLogPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	}
	t.Cleanup(func() { editOpenTTYFn = origTTY })

	var statCmd string
	switch runtime.GOOS {
	case "darwin":
		statCmd = `DIR_PERM=$(stat -f '%Lp' "$(dirname "$TARGET")"); FILE_PERM=$(stat -f '%Lp' "$TARGET")`
	default:
		statCmd = `DIR_PERM=$(stat -c '%a' "$(dirname "$TARGET")"); FILE_PERM=$(stat -c '%a' "$TARGET")`
	}

	scriptPath := filepath.Join(workDir, "mock-editor.sh")
	script := "#!/bin/sh\nset -e\n" +
		"FLAG=\"$1\"\n" +
		"TARGET=\"$2\"\n" +
		// Real writes to both stdout and stderr — fails immediately with EBADF if TTY is O_RDONLY!
		"printf 'editor-stdout-ok\\n'\n" +
		"printf 'editor-stderr-ok\\n' >&2\n" +
		statCmd + "\n" +
		"ln \"$TARGET\" " + hardlinkPath + " 2>/dev/null || true\n" +
		"printf '%s\\n%s\\n%s\\n%s\\n' \"$FLAG\" \"$DIR_PERM\" \"$FILE_PERM\" \"$TARGET\" > " + metaPath + "\n" +
		// Simulate POSIX editor appending a single trailing newline to a single-line secret.
		"printf 'updated-secret\\n' > \"$TARGET\"\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("writing mock editor: %v", err)
	}

	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", "sh "+scriptPath+" --wait-flag")

	_, stderr, err := execCmd(t, "edit", "DB_PASS", "--password", testPassword)
	if err != nil {
		t.Fatalf("edit failed: %v\nstderr: %s", err, stderr)
	}

	// 1. Verify stdout & stderr were writable (proves O_RDWR, not O_RDONLY).
	ttyBytes, err := os.ReadFile(ttyLogPath)
	if err != nil {
		t.Fatalf("reading tty log: %v", err)
	}
	ttyStr := string(ttyBytes)
	if !strings.Contains(ttyStr, "editor-stdout-ok") || !strings.Contains(ttyStr, "editor-stderr-ok") {
		t.Fatalf("expected stdout and stderr writes in TTY log, got %q", ttyStr)
	}

	// 2. Verify flag forwarding and 0700/0600 permissions.
	metaBytes, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("reading meta output: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(metaBytes)), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 meta lines, got %d: %q", len(lines), string(metaBytes))
	}
	if lines[0] != "--wait-flag" {
		t.Fatalf("flag = %q; want %q", lines[0], "--wait-flag")
	}
	if lines[1] != "700" {
		t.Fatalf("dir perm = %q; want 700", lines[1])
	}
	if lines[2] != "600" {
		t.Fatalf("file perm = %q; want 600", lines[2])
	}

	// 3. Verify tempfile and temp directory were deleted after exit.
	tmpFile := lines[3]
	tmpDir := filepath.Dir(tmpFile)
	if _, err := os.Stat(tmpFile); !os.IsNotExist(err) {
		t.Fatalf("expected temp file %s to be deleted, stat err = %v", tmpFile, err)
	}
	if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected temp dir %s to be deleted, stat err = %v", tmpDir, err)
	}

	// 4. If hardlink succeeded (same filesystem), verify file bytes were zero-overwritten.
	if wiped, err := os.ReadFile(hardlinkPath); err == nil {
		if len(wiped) == 0 {
			t.Fatal("expected non-empty zeroed inode")
		}
		for i, b := range wiped {
			if b != 0 {
				t.Fatalf("expected temp file inode to be zero-overwritten, found non-zero byte %#x at offset %d", b, i)
			}
		}
	}

	// 5. Verify single-line trailing-newline fidelity: updated value stored WITHOUT '\n'.
	got, _, err := execCmd(t, "get", "DB_PASS", "--password", testPassword)
	if err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if got != "updated-secret" {
		t.Fatalf("get DB_PASS = %q; want %q (single editor newline must be stripped)", got, "updated-secret")
	}
}

func TestEditReadOnlyTTYFailsMockEditorWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX O_RDONLY EBADF check skipped on Windows")
	}

	workDir := t.TempDir()
	roPath := filepath.Join(workDir, "ro-tty")
	if err := os.WriteFile(roPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	origTTY := editOpenTTYFn
	editOpenTTYFn = func() (*os.File, error) {
		return os.OpenFile(roPath, os.O_RDONLY, 0)
	}
	t.Cleanup(func() { editOpenTTYFn = origTTY })

	scriptPath := filepath.Join(workDir, "draw.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\nprintf 'screen-draw\\n'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", scriptPath)

	// Confirms our mock-editor stdout-write check genuinely catches the old O_RDONLY EBADF bug.
	_, _, err := launchEditor([]byte("abc"), "TEST_KEY")
	if err == nil {
		t.Fatal("expected error when TTY descriptor is O_RDONLY and editor writes to stdout")
	}
}

// TestEditUpdatedMessageMatchesSet checks that edit reports a saved change
// with the same wording as set, including the namespace outside default.
func TestEditUpdatedMessageMatchesSet(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test skipped on Windows")
	}

	for _, tc := range []struct {
		name string
		ns   []string
		want string
	}{
		{"default namespace", nil, "Updated secret 'MSG_KEY'\n"},
		{"named namespace", []string{"-n", "staging"}, "Updated secret 'MSG_KEY' in namespace 'staging'\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			withFakeEditTTY(t)

			setArgs := append([]string{"set", "MSG_KEY", "--password", testPassword, "--value", "before"}, tc.ns...)
			if _, _, err := execCmd(t, setArgs...); err != nil {
				t.Fatalf("set MSG_KEY: %v", err)
			}
			writeFakeEditor(t, `printf 'after' > "$1"`)

			editArgs := append([]string{"edit", "MSG_KEY", "--password", testPassword}, tc.ns...)
			_, stderr, err := execCmd(t, editArgs...)
			if err != nil {
				t.Fatalf("edit MSG_KEY: %v", err)
			}
			if stderr != tc.want {
				t.Fatalf("edit stderr = %q, want %q", stderr, tc.want)
			}
			if strings.Contains(stderr, "after") {
				t.Fatalf("edit stderr leaked the value: %q", stderr)
			}
		})
	}
}

func TestEditNewlineFidelityEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test skipped on Windows")
	}

	setup(t)
	initVault(t)
	withFakeEditTTY(t)

	// 1. Single-line secret without '\n': POSIX editor adds '\n' on save with no edits -> No changes.
	if _, _, err := execCmd(t, "set", "SINGLE", "--password", testPassword, "--value", "token-123"); err != nil {
		t.Fatalf("set SINGLE: %v", err)
	}
	scriptDir := t.TempDir()
	addLFScript := filepath.Join(scriptDir, "add-lf.sh")
	if err := os.WriteFile(addLFScript, []byte("#!/bin/sh\nprintf '%s\\n' \"$(cat \"$1\")\" > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", addLFScript)

	_, stderr, err := execCmd(t, "edit", "SINGLE", "--password", testPassword)
	if err != nil {
		t.Fatalf("edit SINGLE: %v", err)
	}
	if !strings.Contains(stderr, "No changes.") {
		t.Fatalf("expected 'No changes.' when editor only appended trailing LF, got stderr: %q", stderr)
	}
	got, _, err := execCmd(t, "get", "SINGLE", "--password", testPassword)
	if err != nil || got != "token-123" {
		t.Fatalf("get SINGLE = %q, %v; want %q", got, err, "token-123")
	}

	// 2. Original secret with trailing '\n' preserves '\n' when edited.
	writeWithLF := filepath.Join(scriptDir, "write-with-lf.sh")
	if err := os.WriteFile(writeWithLF, []byte("#!/bin/sh\nprintf 'updated\\n' > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", writeWithLF)

	edited, changed, err := launchEditor([]byte("original\n"), "WITH_LF")
	if err != nil {
		t.Fatalf("launchEditor original-with-LF: %v", err)
	}
	if !changed || string(edited) != "updated\n" {
		t.Fatalf("launchEditor original-with-LF = (%q, %v); want (%q, true)", edited, changed, "updated\n")
	}

	// 3. Multiline edited output is preserved verbatim.
	writeMulti := filepath.Join(scriptDir, "write-multi.sh")
	if err := os.WriteFile(writeMulti, []byte("#!/bin/sh\nprintf 'line1\\nline2\\n' > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", writeMulti)

	edited, changed, err = launchEditor([]byte("token-123"), "MULTI")
	if err != nil {
		t.Fatalf("launchEditor multiline: %v", err)
	}
	if !changed || string(edited) != "line1\nline2\n" {
		t.Fatalf("launchEditor multiline = (%q, %v); want (%q, true)", edited, changed, "line1\nline2\n")
	}

	// 4. Newly created secret (initial == nil, for `set --editor`): single-line LF stripped.
	writeSingle := filepath.Join(scriptDir, "write-single.sh")
	if err := os.WriteFile(writeSingle, []byte("#!/bin/sh\nprintf 'fresh-secret\\n' > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", writeSingle)

	edited, changed, err = launchEditor(nil, "NEW_KEY")
	if err != nil {
		t.Fatalf("launchEditor new single-line: %v", err)
	}
	if !changed || string(edited) != "fresh-secret" {
		t.Fatalf("launchEditor new single-line = (%q, %v); want (%q, true)", edited, changed, "fresh-secret")
	}

	// 5. Newly created secret where editor writes only a newline normalizes to empty/unchanged.
	writeOnlyLF := filepath.Join(scriptDir, "write-only-lf.sh")
	if err := os.WriteFile(writeOnlyLF, []byte("#!/bin/sh\nprintf '\\n' > \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", writeOnlyLF)

	edited, changed, err = launchEditor(nil, "EMPTY_KEY")
	if err != nil {
		t.Fatalf("launchEditor new empty: %v", err)
	}
	if changed || len(edited) != 0 {
		t.Fatalf("launchEditor new empty = (%q, %v); want (\"\", false)", edited, changed)
	}

	// 6. Quoted executable path containing spaces works end-to-end.
	spacedDir := filepath.Join(scriptDir, "dir with spaces")
	if err := os.MkdirAll(spacedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	spacedEditor := filepath.Join(spacedDir, "my editor.sh")
	if err := os.WriteFile(spacedEditor, []byte("#!/bin/sh\nprintf '%s\\n' \"$1\" > \"$2\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EDITOR", `"`+spacedEditor+`" --from-spaced-path`)

	edited, changed, err = launchEditor(nil, "SPACED_KEY")
	if err != nil {
		t.Fatalf("launchEditor spaced path: %v", err)
	}
	if !changed || string(edited) != "--from-spaced-path" {
		t.Fatalf("launchEditor spaced path = (%q, %v); want (%q, true)", edited, changed, "--from-spaced-path")
	}
}
