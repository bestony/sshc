package askpass

import (
	"errors"

	"github.com/bestony/sshc/internal/terminal"
)

// ErrCancelled reports that interactive terminal prompting was cancelled (Ctrl-C or EOF).
var ErrCancelled = errors.New("prompt cancelled")

// TerminalPrompter prompts the user on a native interactive terminal when askpass
// declines to auto-fill a prompt.
type TerminalPrompter interface {
	Prompt(prompt string, kind PromptKind) ([]byte, error)
}

// TerminalPrompterFunc adapts a function to TerminalPrompter.
type TerminalPrompterFunc func(prompt string, kind PromptKind) ([]byte, error)

func (f TerminalPrompterFunc) Prompt(prompt string, kind PromptKind) ([]byte, error) {
	return f(prompt, kind)
}

// DefaultPrompter returns the platform-native TerminalPrompter backed by prober.
func DefaultPrompter(prober terminal.Prober) TerminalPrompter {
	return newNativePrompter(prober)
}
