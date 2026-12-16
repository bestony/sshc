//go:build !windows

package askpass

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/bestony/sshc/internal/terminal"
	"golang.org/x/term"
)

type unixPrompter struct {
	prober  terminal.Prober
	ttyPath string
}

func newNativePrompter(prober terminal.Prober) TerminalPrompter {
	return &unixPrompter{
		prober:  prober,
		ttyPath: "/dev/tty",
	}
}

func (p *unixPrompter) Prompt(prompt string, kind PromptKind) ([]byte, error) {
	path := p.ttyPath
	if path == "" {
		path = "/dev/tty"
	}
	tty, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY, Err: err}
	}
	defer tty.Close()

	if !p.prober.IsTerminal(tty) {
		return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
	}

	if prompt != "" {
		if _, err := io.WriteString(tty, prompt); err != nil {
			return nil, err
		}
	}

	fd := int(tty.Fd())
	oldState, stateErr := term.GetState(fd)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	type readRes struct {
		data []byte
		err  error
	}
	done := make(chan readRes, 1)

	go func() {
		switch kind {
		case PromptConfirm, PromptNone:
			line, rerr := bufio.NewReader(tty).ReadBytes('\n')
			if rerr != nil {
				if errors.Is(rerr, io.EOF) && len(line) > 0 {
					done <- readRes{data: bytes.TrimRight(line, "\r\n")}
					return
				}
				if errors.Is(rerr, io.EOF) {
					done <- readRes{err: ErrCancelled}
					return
				}
				done <- readRes{err: rerr}
				return
			}
			done <- readRes{data: bytes.TrimRight(line, "\r\n")}
		default:
			pw, rerr := p.prober.ReadPassword(tty)
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					done <- readRes{err: ErrCancelled}
					return
				}
				done <- readRes{err: rerr}
				return
			}
			_, _ = io.WriteString(tty, "\n")
			done <- readRes{data: pw}
		}
	}()

	select {
	case <-sigCh:
		if stateErr == nil && oldState != nil {
			_ = term.Restore(fd, oldState)
		}
		_, _ = io.WriteString(tty, "\n")
		_ = tty.Close()
		return nil, ErrCancelled
	case res := <-done:
		if res.err != nil {
			if stateErr == nil && oldState != nil {
				_ = term.Restore(fd, oldState)
			}
			return nil, res.err
		}
		return res.data, nil
	}
}
