//go:build linux || darwin

package askpass

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/terminal"
	"github.com/charmbracelet/x/xpty"
)

func TestUnixPrompterPTYConfirmAndSecretNoEcho(t *testing.T) {
	t.Run("confirm_prompt_echoes_and_returns_yes", func(t *testing.T) {
		p, err := xpty.NewPty(80, 24)
		if err != nil {
			t.Fatalf("NewPty: %v", err)
		}
		defer p.Close()

		unixPty, ok := p.(*xpty.UnixPty)
		if !ok {
			t.Fatalf("unexpected PTY type %T", p)
		}
		prompter := &unixPrompter{
			prober:  terminal.DefaultProber(),
			ttyPath: unixPty.Slave().Name(),
		}

		const prompt = "Are you sure you want to continue connecting (yes/no/[fingerprint])? "
		resCh := make(chan struct {
			ans []byte
			err error
		}, 1)
		go func() {
			ans, perr := prompter.Prompt(prompt, PromptConfirm)
			resCh <- struct {
				ans []byte
				err error
			}{ans, perr}
		}()

		// Wait for prompt on master side, then send "yes\n".
		var seen bytes.Buffer
		buf := make([]byte, 256)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			n, rerr := p.Read(buf)
			if n > 0 {
				seen.Write(buf[:n])
				if strings.Contains(seen.String(), prompt) {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if !strings.Contains(seen.String(), prompt) {
			t.Fatalf("did not see prompt on PTY master: %q", seen.String())
		}
		if _, err := io.WriteString(p, "yes\n"); err != nil {
			t.Fatalf("write yes: %v", err)
		}

		res := <-resCh
		if res.err != nil || string(res.ans) != "yes" {
			t.Fatalf("PromptConfirm = (%q, %v), want (\"yes\", nil)", string(res.ans), res.err)
		}
	})

	t.Run("secret_prompt_hides_echo_and_returns_passphrase", func(t *testing.T) {
		p, err := xpty.NewPty(80, 24)
		if err != nil {
			t.Fatalf("NewPty: %v", err)
		}
		defer p.Close()

		unixPty := p.(*xpty.UnixPty)
		prompter := &unixPrompter{
			prober:  terminal.DefaultProber(),
			ttyPath: unixPty.Slave().Name(),
		}

		const prompt = "Enter passphrase for key '/tmp/test_key': "
		resCh := make(chan struct {
			ans []byte
			err error
		}, 1)
		go func() {
			ans, perr := prompter.Prompt(prompt, PromptSecret)
			resCh <- struct {
				ans []byte
				err error
			}{ans, perr}
		}()

		// Drain master in background so we can verify password is NOT echoed.
		var masterBuf bytes.Buffer
		promptSeen := make(chan struct{})
		doneRead := make(chan struct{})
		go func() {
			defer close(doneRead)
			tmp := make([]byte, 256)
			notified := false
			for {
				n, rerr := p.Read(tmp)
				if n > 0 {
					masterBuf.Write(tmp[:n])
					if !notified && strings.Contains(masterBuf.String(), prompt) {
						notified = true
						close(promptSeen)
					}
				}
				if rerr != nil {
					return
				}
			}
		}()

		select {
		case <-promptSeen:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for passphrase prompt")
		}
		// Small pause so ReadPassword has applied tcsetattr(ECHO=off) on the PTY slave.
		time.Sleep(40 * time.Millisecond)
		if _, err := io.WriteString(p, "my-secret-passphrase\n"); err != nil {
			t.Fatalf("write passphrase: %v", err)
		}

		res := <-resCh
		_ = p.Close()
		<-doneRead
		if res.err != nil || string(res.ans) != "my-secret-passphrase" {
			t.Fatalf("PromptSecret = (%q, %v), want (\"my-secret-passphrase\", nil)", string(res.ans), res.err)
		}
		if strings.Contains(masterBuf.String(), "my-secret-passphrase") {
			t.Fatalf("secret leaked/echoed onto PTY output: %q", masterBuf.String())
		}
	})

	t.Run("missing_tty_returns_tty_required", func(t *testing.T) {
		prompter := &unixPrompter{
			prober:  terminal.DefaultProber(),
			ttyPath: "/nonexistent/tty/path",
		}
		_, err := prompter.Prompt("user@host's password: ", PromptSecret)
		var ttyErr *terminal.TTYRequiredError
		if !errors.As(err, &ttyErr) || ttyErr.Reason != terminal.ReasonNotTTY {
			t.Fatalf("want TTYRequiredError(not_tty), got %v", err)
		}
	})

	t.Run("eof_on_empty_confirm_returns_cancelled", func(t *testing.T) {
		p, err := xpty.NewPty(80, 24)
		if err != nil {
			t.Fatalf("NewPty: %v", err)
		}
		defer p.Close()
		unixPty := p.(*xpty.UnixPty)
		prompter := &unixPrompter{
			prober:  terminal.DefaultProber(),
			ttyPath: unixPty.Slave().Name(),
		}
		resCh := make(chan error, 1)
		go func() {
			_, perr := prompter.Prompt("Confirm? ", PromptConfirm)
			resCh <- perr
		}()
		buf := make([]byte, 128)
		_, _ = p.Read(buf)
		// Send Ctrl-D (EOF in canonical mode).
		_, _ = p.Write([]byte{0x04})
		select {
		case perr := <-resCh:
			if !errors.Is(perr, ErrCancelled) {
				t.Fatalf("expected ErrCancelled on EOF, got %v", perr)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for EOF cancel")
		}
	})
}
