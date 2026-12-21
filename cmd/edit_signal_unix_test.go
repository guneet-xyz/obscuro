//go:build !windows

package cmd

import (
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLaunchEditorSignalCleanup(t *testing.T) {
	for _, tc := range []struct {
		name string
		sig  syscall.Signal
	}{
		{name: "SIGINT", sig: syscall.SIGINT},
		{name: "SIGTERM", sig: syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFakeEditTTY(t)

			workDir := t.TempDir()
			readyPath := filepath.Join(workDir, "ready")
			readyTmp := readyPath + ".tmp"
			scriptPath := filepath.Join(workDir, "blocking-editor.sh")
			script := "#!/bin/sh\n" +
				"printf '%s' \"$1\" > " + readyTmp + "\n" +
				"mv " + readyTmp + " " + readyPath + "\n" +
				"exec sleep 30\n"
			if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
				t.Fatalf("writing blocking editor: %v", err)
			}

			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", scriptPath)

			type result struct {
				edited  []byte
				changed bool
				err     error
			}
			done := make(chan result, 1)
			go func() {
				ed, ch, err := launchEditor([]byte("super-secret-before-signal"), "SIG_KEY")
				done <- result{ed, ch, err}
			}()

			// Wait for the mock editor to start and record the temp file path.
			var tmpFile string
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if data, err := os.ReadFile(readyPath); err == nil && len(data) > 0 {
					tmpFile = string(data)
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if tmpFile == "" {
				t.Fatal("timed out waiting for mock editor to start")
			}

			tmpDir := filepath.Dir(tmpFile)
			if _, err := os.Stat(tmpFile); err != nil {
				t.Fatalf("expected temp file %s to exist while editor runs: %v", tmpFile, err)
			}

			// Hardlink the temp file (best-effort, same FS) to verify zero-overwrite on signal cleanup.
			hardlinkPath := filepath.Join(workDir, "sig-inode")
			linked := os.Link(tmpFile, hardlinkPath) == nil

			// Send signal to our own process (handled by launchEditor's signal.Notify).
			if err := syscall.Kill(os.Getpid(), tc.sig); err != nil {
				t.Fatalf("sending %s: %v", tc.name, err)
			}

			var res result
			select {
			case res = <-done:
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for launchEditor to handle %s", tc.name)
			}

			if res.err == nil {
				t.Fatalf("expected error on %s, got nil", tc.name)
			}
			if !strings.Contains(res.err.Error(), "interrupted by signal") {
				t.Fatalf("expected 'interrupted by signal' error, got: %v", res.err)
			}
			if res.changed || res.edited != nil {
				t.Fatalf("expected (nil, false) on signal, got (%q, %v)", res.edited, res.changed)
			}

			if _, err := os.Stat(tmpFile); !os.IsNotExist(err) {
				t.Fatalf("expected temp file %s removed after %s, stat err = %v", tmpFile, tc.name, err)
			}
			if _, err := os.Stat(tmpDir); !os.IsNotExist(err) {
				t.Fatalf("expected temp dir %s removed after %s, stat err = %v", tmpDir, tc.name, err)
			}

			if linked {
				wiped, err := os.ReadFile(hardlinkPath)
				if err != nil {
					t.Fatalf("reading hardlink: %v", err)
				}
				for i, b := range wiped {
					if b != 0 {
						t.Fatalf("expected zeroed inode after %s, found byte %#x at offset %d", tc.name, b, i)
					}
				}
			}
		})
	}
}

// withLateEditorSignal installs editorExitedHook so sig is delivered to this
// process after the editor exits but before launchEditor accepts the edit.
// A test-owned signal.Notify channel both keeps the default disposition from
// killing the test binary and acts as a sync point: once it receives sig,
// os/signal has already queued it to every registered channel.
func withLateEditorSignal(t *testing.T, sig syscall.Signal) {
	t.Helper()
	observed := make(chan os.Signal, 1)
	signal.Notify(observed, sig)
	t.Cleanup(func() { signal.Stop(observed) })

	orig := editorExitedHook
	editorExitedHook = func() {
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Errorf("sending %s: %v", sig, err)
			return
		}
		select {
		case <-observed:
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for %s delivery", sig)
		}
	}
	t.Cleanup(func() { editorExitedHook = orig })
}

func TestLaunchEditorLateSignalDiscardsEdit(t *testing.T) {
	for _, tc := range []struct {
		name string
		sig  syscall.Signal
	}{
		{name: "SIGINT", sig: syscall.SIGINT},
		{name: "SIGTERM", sig: syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFakeEditTTY(t)

			workDir := t.TempDir()
			pathFile := filepath.Join(workDir, "target")
			hardlinkPath := filepath.Join(workDir, "late-inode")
			scriptPath := filepath.Join(workDir, "late-editor.sh")
			script := "#!/bin/sh\n" +
				"printf '%s' \"$1\" > " + pathFile + "\n" +
				"printf 'edited-after-exit' > \"$1\"\n" +
				"ln \"$1\" " + hardlinkPath + " 2>/dev/null || true\n"
			if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
				t.Fatalf("writing late editor: %v", err)
			}
			t.Setenv("VISUAL", "")
			t.Setenv("EDITOR", scriptPath)

			withLateEditorSignal(t, tc.sig)

			edited, changed, err := launchEditor([]byte("before-late-signal"), "LATE_KEY")
			if err == nil || !strings.Contains(err.Error(), "interrupted by signal") {
				t.Fatalf("expected 'interrupted by signal' error, got: %v", err)
			}
			if changed || edited != nil {
				t.Fatalf("expected (nil, false) on late %s, got (%q, %v)", tc.name, edited, changed)
			}

			data, readErr := os.ReadFile(pathFile)
			if readErr != nil || len(data) == 0 {
				t.Fatalf("editor did not record temp path: %v", readErr)
			}
			tmpFile := string(data)
			if _, err := os.Stat(tmpFile); !os.IsNotExist(err) {
				t.Fatalf("expected temp file %s removed after late %s, stat err = %v", tmpFile, tc.name, err)
			}
			if _, err := os.Stat(filepath.Dir(tmpFile)); !os.IsNotExist(err) {
				t.Fatalf("expected temp dir removed after late %s, stat err = %v", tc.name, err)
			}
			if wiped, err := os.ReadFile(hardlinkPath); err == nil {
				for i, b := range wiped {
					if b != 0 {
						t.Fatalf("expected zeroed inode after late %s, found byte %#x at offset %d", tc.name, b, i)
					}
				}
			}
		})
	}
}

func TestEditLateSignalSavesNothing(t *testing.T) {
	setup(t)
	initVault(t)
	withFakeEditTTY(t)

	if _, _, err := execCmd(t, "set", "LATE", "--password", testPassword, "--value", "original-value"); err != nil {
		t.Fatalf("set LATE: %v", err)
	}

	t.Setenv("VISUAL", "")
	t.Setenv("EDITOR", writeAADFakeEditor(t, "edited-but-interrupted"))
	withLateEditorSignal(t, syscall.SIGINT)

	_, _, err := execCmd(t, "edit", "LATE", "--password", testPassword)
	if err == nil || !strings.Contains(err.Error(), "interrupted by signal") {
		t.Fatalf("expected 'interrupted by signal' error, got: %v", err)
	}

	got, _, err := execCmd(t, "get", "LATE", "--password", testPassword)
	if err != nil {
		t.Fatalf("get LATE: %v", err)
	}
	if got != "original-value" {
		t.Fatalf("get LATE = %q; want %q (late signal must discard the edit)", got, "original-value")
	}
}
