//go:build linux

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openImportTestPTY opens a fresh Linux PTY pair. The slave end is a real
// terminal for isatty and Bubble Tea; the test drives it through master.
func openImportTestPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("open /dev/ptmx: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(ptmx.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		ptmx.Close()
		t.Fatalf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(int(ptmx.Fd()), unix.TIOCGPTN)
	if err != nil {
		ptmx.Close()
		t.Fatalf("ptsname: %v", err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		ptmx.Close()
		t.Fatalf("open slave pts: %v", err)
	}
	t.Cleanup(func() {
		_ = pts.Close()
		_ = ptmx.Close()
	})
	return ptmx, pts
}

// syncBuffer collects PTY output from a background reader.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func withPTYAsTTY(t *testing.T, slave *os.File) {
	t.Helper()
	orig := openTTYIOFn
	openTTYIOFn = func() (*os.File, *os.File, func(), error) {
		return slave, slave, func() {}, nil
	}
	t.Cleanup(func() { openTTYIOFn = orig })
}

func TestImportInteractive_PTY(t *testing.T) {
	_, slave := openImportTestPTY(t)
	withPTYAsTTY(t, slave)

	if !importInteractive(true) {
		t.Fatal("stdin source with a PTY terminal should be interactive")
	}

	origStdin := os.Stdin
	t.Cleanup(func() { os.Stdin = origStdin })
	os.Stdin = slave
	if !importInteractive(false) {
		t.Fatal("file source with TTY stdin should be interactive")
	}
}

func runPickerOnPTY(t *testing.T, keys []string) ([]string, string, *unix.Termios, error) {
	t.Helper()
	master, slave := openImportTestPTY(t)
	withPTYAsTTY(t, slave)

	out := &syncBuffer{}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				_, _ = out.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()

	type result struct {
		keys []string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		k, err := runImportPicker([]importKeyItem{
			{Key: "A", Status: importKeyNew, Selected: true},
			{Key: "B", Status: importKeyEmpty},
			{Key: "C", Status: importKeyOverwrite},
		})
		done <- result{k, err}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), "Select keys to import") {
		if time.Now().After(deadline) {
			t.Fatalf("picker never rendered; output: %q", out.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, k := range keys {
		if _, err := master.Write([]byte(k)); err != nil {
			t.Fatalf("write key: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	select {
	case r := <-done:
		termios, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatalf("TCGETS: %v", err)
		}
		return r.keys, out.String(), termios, r.err
	case <-time.After(5 * time.Second):
		t.Fatalf("picker did not exit; output: %q", out.String())
	}
	return nil, "", nil, nil
}

func assertCookedTerminal(t *testing.T, termios *unix.Termios) {
	t.Helper()
	for name, flag := range map[string]uint32{"ECHO": unix.ECHO, "ICANON": unix.ICANON, "ISIG": unix.ISIG} {
		if termios.Lflag&flag == 0 {
			t.Errorf("terminal not restored: %s is off", name)
		}
	}
}

func TestRunImportPicker_PTYSelectAndConfirm(t *testing.T) {
	// Move to C (j j), select it, confirm.
	keys, out, termios, err := runPickerOnPTY(t, []string{"j", "j", " ", "\r"})
	if err != nil {
		t.Fatalf("picker err = %v; output: %q", err, out)
	}
	if got := strings.Join(keys, ","); got != "A,C" {
		t.Fatalf("selected = %s, want A,C", got)
	}
	for _, want := range []string{"[new]", "[empty]", "[overwrite]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q: %q", want, out)
		}
	}
	if !strings.Contains(out, "\x1b[?25h") {
		t.Errorf("cursor was not shown again on exit: %q", out)
	}
	assertCookedTerminal(t, termios)
}

func TestRunImportPicker_PTYEscCancels(t *testing.T) {
	keys, out, termios, err := runPickerOnPTY(t, []string{"\x1b"})
	if !errors.Is(err, ErrCancelled) {
		t.Fatalf("err = %v (keys %v), want ErrCancelled; output: %q", err, keys, out)
	}
	if !strings.Contains(out, "\x1b[?25h") {
		t.Errorf("cursor was not shown again on exit: %q", out)
	}
	assertCookedTerminal(t, termios)
}
