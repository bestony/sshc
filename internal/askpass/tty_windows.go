//go:build windows

package askpass

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"

	"github.com/bestony/sshc/internal/terminal"
	"golang.org/x/term"
)

type windowsPrompter struct {
	prober terminal.Prober
}

func newNativePrompter(prober terminal.Prober) TerminalPrompter {
	return &windowsPrompter{prober: prober}
}

func (p *windowsPrompter) Prompt(prompt string, kind PromptKind) ([]byte, error) {
	isMintty := p.prober.IsCygwinTerminal(os.Stdin) || p.prober.IsCygwinTerminal(os.Stderr)

	conIn, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		if isMintty {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonMintty, Err: err}
		}
		return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY, Err: err}
	}
	defer conIn.Close()

	if !p.prober.IsTerminal(conIn) {
		if isMintty {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonMintty}
		}
		return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
	}

	conOut, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY, Err: err}
	}
	defer conOut.Close()

	if prompt != "" {
		if _, err := io.WriteString(conOut, prompt); err != nil {
			return nil, err
		}
	}

	fd := int(conIn.Fd())
	oldState, stateErr := term.GetState(fd)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	type readRes struct {
		data []byte
		err  error
	}
	done := make(chan readRes, 1)

	go func() {
		switch kind {
		case PromptConfirm, PromptNone:
			line, rerr := bufio.NewReader(conIn).ReadBytes('\n')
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
			pw, rerr := p.prober.ReadPassword(conIn)
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					done <- readRes{err: ErrCancelled}
					return
				}
				done <- readRes{err: rerr}
				return
			}
			_, _ = io.WriteString(conOut, "\r\n")
			done <- readRes{data: pw}
		}
	}()

	select {
	case <-sigCh:
		if stateErr == nil && oldState != nil {
			_ = term.Restore(fd, oldState)
		}
		_, _ = io.WriteString(conOut, "\r\n")
		_ = conIn.Close()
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
