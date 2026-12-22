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

// fakePTY is a Linux pseudo-terminal whose slave end stands in for /dev/tty,
// so the real Bubble Tea prompts run against a genuine terminal line
// discipline (raw mode, bracketed paste, termios restore).
type fakePTY struct {
	master, slave *os.File

	mu  sync.Mutex
	out bytes.Buffer
	pos int
}

func openFakePTY(t *testing.T) *fakePTY {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("open /dev/ptmx: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		master.Close()
		t.Fatalf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		master.Close()
		t.Fatalf("ptsname: %v", err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		master.Close()
		t.Fatalf("open slave: %v", err)
	}
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatalf("set winsize: %v", err)
	}

	p := &fakePTY{master: master, slave: slave}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			if n > 0 {
				p.mu.Lock()
				p.out.Write(buf[:n])
				p.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()

	origOpen := openTTYIOFn
	openTTYIOFn = func() (*os.File, *os.File, func(), error) {
		return slave, slave, func() {}, nil
	}
	t.Cleanup(func() {
		openTTYIOFn = origOpen
		_ = slave.Close()
		_ = master.Close()
	})
	return p
}

// expect waits until substr appears in terminal output after the previous
// match, then consumes output up to and including it.
func (p *fakePTY) expect(t *testing.T, substr string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		rest := p.out.String()[p.pos:]
		if i := strings.Index(rest, substr); i >= 0 {
			p.pos += i + len(substr)
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t.Fatalf("timed out waiting for %q in terminal output:\n%q", substr, p.out.String()[p.pos:])
}

func (p *fakePTY) send(t *testing.T, s string) {
	t.Helper()
	if _, err := p.master.WriteString(s); err != nil {
		t.Fatalf("write to pty: %v", err)
	}
}

func (p *fakePTY) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

const cookedFlags = unix.ICANON | unix.ECHO | unix.ISIG

func (p *fakePTY) lflag(t *testing.T) uint32 {
	t.Helper()
	tio, err := unix.IoctlGetTermios(int(p.slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatalf("tcgets: %v", err)
	}
	return tio.Lflag & cookedFlags
}

type cmdResult struct {
	stdout, stderr string
	err            error
}

func runAsync(t *testing.T, args ...string) <-chan cmdResult {
	t.Helper()
	ch := make(chan cmdResult, 1)
	go func() {
		stdout, stderr, err := execSet(t, args...)
		ch <- cmdResult{stdout, stderr, err}
	}()
	return ch
}

func await(t *testing.T, ch <-chan cmdResult) cmdResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("command did not finish")
	}
	return cmdResult{}
}

const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
)

func TestSetPTY_multilinePasteWithTabsIsByteExact(t *testing.T) {
	setup(t)
	initVault(t)
	p := openFakePTY(t)
	before := p.lflag(t)

	done := runAsync(t, "set", "TSV", "-m", "--password", testPassword)
	p.expect(t, "ctrl+s/ctrl+d save")
	p.send(t, pasteStart+"col1\tcol2\r\n\tv1\tv2\x01\r\n"+pasteEnd)
	p.expect(t, "2 lines, 18 chars")
	p.send(t, "\x12") // ctrl+r reveal
	p.expect(t, "col1␉col2")
	p.send(t, "\x13") // ctrl+s save
	r := await(t, done)
	if r.err != nil {
		t.Fatalf("set -m: %v", r.err)
	}
	if got := getSetSecret(t, "TSV"); got != "col1\tcol2\n\tv1\tv2\x01\n" {
		t.Fatalf("value = %q", got)
	}
	if p.lflag(t) != before {
		t.Fatalf("termios not restored: lflag %#x, want %#x", p.lflag(t), before)
	}
	out := p.output()
	if strings.Contains(out, "\t") || strings.Contains(out, "\x01") {
		t.Fatalf("terminal received raw control bytes from the value: %q", out)
	}
}

func TestSetPTY_masterPasswordWithTab(t *testing.T) {
	setup(t)
	const tabPassword = "tab\tpassword"
	if _, _, err := execCmd(t, "init", "--password", tabPassword); err != nil {
		t.Fatalf("init: %v", err)
	}
	if _, _, err := execSet(t, "set", "K", "--password", tabPassword, "--value", "v"); err != nil {
		t.Fatalf("set: %v", err)
	}
	t.Setenv("OBSCURO_PASSWORD", "")
	password = "" // cobra keeps the earlier --password value
	p := openFakePTY(t)

	ch := make(chan cmdResult, 1)
	go func() {
		stdout, stderr, err := execCmd(t, "get", "K")
		ch <- cmdResult{stdout, stderr, err}
	}()
	p.expect(t, "Enter master password:")
	p.send(t, "tab\tpass")
	p.send(t, pasteStart+"word"+pasteEnd)
	p.expect(t, "12 chars")
	p.send(t, "\r")
	r := await(t, ch)
	if r.err != nil || r.stdout != "v" {
		t.Fatalf("get with tab password: %q, %v", r.stdout, r.err)
	}
}

func TestSetPTY_cancelRestoresTerminal(t *testing.T) {
	for _, key := range []struct{ name, seq string }{{"esc", "\x1b"}, {"ctrl+c", "\x03"}} {
		t.Run(key.name, func(t *testing.T) {
			setup(t)
			initVault(t)
			p := openFakePTY(t)
			before := p.lflag(t)
			if before != cookedFlags {
				t.Fatalf("fresh pty lflag %#x, want cooked %#x", before, cookedFlags)
			}

			done := runAsync(t, "set", "K", "-m", "--password", testPassword)
			p.expect(t, "ctrl+s/ctrl+d save")
			p.send(t, pasteStart+"partial\tsecret"+pasteEnd)
			p.expect(t, "14 chars")
			p.send(t, key.seq)
			r := await(t, done)
			if !errors.Is(r.err, ErrCancelled) {
				t.Fatalf("err = %v, want ErrCancelled", r.err)
			}
			if got := p.lflag(t); got != before {
				t.Fatalf("termios not restored after %s: lflag %#x, want %#x", key.name, got, before)
			}
		})
	}
}

func TestSetPTY_interactiveLoop(t *testing.T) {
	setup(t)
	initVault(t)
	withSetInteractive(t, true)
	p := openFakePTY(t)

	done := runAsync(t, "set", "--password", testPassword)
	p.expect(t, "Secret name:")
	p.send(t, "bad\r")
	p.expect(t, "invalid key name")
	p.send(t, "\x15") // ctrl+u clears the field
	p.send(t, "ALPHA\r")
	p.expect(t, "Value for ALPHA:")
	p.send(t, pasteStart+"a\tb"+pasteEnd)
	p.expect(t, "3 chars")
	p.send(t, "\r")
	p.expect(t, "Add another secret?")
	p.send(t, "y")
	p.expect(t, "Secret name:")
	p.send(t, "BETA\r")
	p.expect(t, "Value for BETA:")
	p.send(t, "x\x05") // type, then ctrl+e to multiline
	p.expect(t, "ctrl+s/ctrl+d save")
	p.send(t, "\r\ty\x04") // newline, tab, y, ctrl+d save
	p.expect(t, "Add another secret?")
	p.send(t, "n")
	r := await(t, done)
	if r.err != nil {
		t.Fatalf("interactive set: %v", r.err)
	}
	if !strings.Contains(r.stderr, "Created 2 secrets: ALPHA, BETA") {
		t.Fatalf("stderr = %q", r.stderr)
	}
	if got := getSetSecret(t, "ALPHA"); got != "a\tb" {
		t.Fatalf("ALPHA = %q", got)
	}
	if got := getSetSecret(t, "BETA"); got != "x\n\ty" {
		t.Fatalf("BETA = %q", got)
	}
	if p.lflag(t) != cookedFlags {
		t.Fatalf("termios not restored: %#x", p.lflag(t))
	}
}
