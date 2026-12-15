//go:build linux || darwin

package terminal

import (
	"bytes"
	"io"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestRealPTYDetectionAndWidth(t *testing.T) {
	t.Parallel()

	_, slave := openPTY(t)

	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 40, Col: 132}); err != nil {
		t.Fatalf("TIOCSWINSZ failed: %v", err)
	}

	p := DefaultProber()
	if !p.IsTerminal(slave) {
		t.Fatal("expected real PTY slave to be reported as native terminal")
	}
	if p.IsCygwinTerminal(slave) {
		t.Fatal("expected Unix PTY slave not to be reported as Cygwin terminal")
	}
	if !p.IsColorTerminal(slave) {
		t.Fatal("expected real PTY slave to be reported as color terminal")
	}
	if w, ok := p.Width(slave, 80); !ok || w != 132 {
		t.Fatalf("real PTY Width = (%d, %v), want (132, true)", w, ok)
	}
}

func TestRealPTYReadPasswordNoEchoAndRestoresTermios(t *testing.T) {
	t.Parallel()

	master, slave := openPTY(t)

	before, err := getTermios(int(slave.Fd()))
	if err != nil {
		t.Fatalf("getTermios before: %v", err)
	}
	if before.Lflag&unix.ECHO == 0 {
		updated := *before
		updated.Lflag |= unix.ECHO
		if err := setTermios(int(slave.Fd()), &updated); err != nil {
			t.Fatalf("enable ECHO before test: %v", err)
		}
		before, err = getTermios(int(slave.Fd()))
		if err != nil {
			t.Fatalf("re-read termios: %v", err)
		}
	}

	type result struct {
		pw  []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		pw, err := DefaultProber().ReadPassword(slave)
		done <- result{pw: pw, err: err}
	}()

	// Wait until x/term.ReadPassword actually clears ECHO on the slave TTY.
	deadline := time.Now().Add(2 * time.Second)
	echoDisabled := false
	for time.Now().Before(deadline) {
		cur, err := getTermios(int(slave.Fd()))
		if err == nil && cur.Lflag&unix.ECHO == 0 {
			echoDisabled = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !echoDisabled {
		t.Fatal("ReadPassword did not disable ECHO on real PTY")
	}

	const secret = "s3cr3t-pass!"
	if _, err := master.WriteString(secret + "\n"); err != nil {
		t.Fatalf("write secret to PTY master: %v", err)
	}

	var res result
	select {
	case res = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("ReadPassword timed out waiting on real PTY")
	}
	if res.err != nil {
		t.Fatalf("ReadPassword error: %v", res.err)
	}
	if string(res.pw) != secret {
		t.Fatalf("ReadPassword = %q, want %q", string(res.pw), secret)
	}

	// Verify terminal ECHO state was restored identically.
	after, err := getTermios(int(slave.Fd()))
	if err != nil {
		t.Fatalf("getTermios after: %v", err)
	}
	if after.Lflag&unix.ECHO == 0 || after.Lflag != before.Lflag {
		t.Fatalf("termios Lflag not restored: before=%#x after=%#x", before.Lflag, after.Lflag)
	}

	// Close slave so reading master terminates cleanly, and verify no secret bytes were echoed.
	_ = slave.Close()
	echoed, _ := io.ReadAll(master)
	if bytes.Contains(echoed, []byte("s3cr3t")) || bytes.Contains(echoed, []byte(secret)) {
		t.Fatalf("secret password echoed to PTY master: %q", string(echoed))
	}
}
