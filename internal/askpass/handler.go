package askpass

import (
	"context"
	"errors"
	"os"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

// Result holds the outcome and answer bytes of a single askpass Handle call.
// Callers MUST clear(Result.Answer) promptly after writing to stdout.
type Result struct {
	Outcome Outcome
	Answer  []byte
	Account string
	Alias   string
}

// Handler orchestrates OpenSSH SSH_ASKPASS evaluation, single-response tracking,
// credential lookup, and native terminal passthrough.
type Handler struct {
	Getenv           func(string) string
	UserHomeDir      func() (string, error)
	ConfigPath       string
	LoadOptions      []sc.LoadOption
	EvalContext      *sc.EvalContext
	DetectSSHVersion func(context.Context) (hosts.OpenSSHVersion, bool)
	Inspector        ProcessInspector
	Secrets          SecretReader
	State            StateStore
	Prompter         TerminalPrompter
	OnWarning        func(Warning)
}

func (h *Handler) getenv(key string) string {
	if h.Getenv != nil {
		return h.Getenv(key)
	}
	return os.Getenv(key)
}

func (h *Handler) emitWarning(w Warning) {
	if h.OnWarning != nil {
		h.OnWarning(w)
	}
}

func (h *Handler) fallback(prompt string, kind PromptKind) (Result, error) {
	prompter := h.Prompter
	if prompter == nil {
		prompter = DefaultPrompter(terminal.DefaultProber())
	}
	ans, err := prompter.Prompt(prompt, kind)
	if err != nil {
		return Result{Outcome: OutcomeRefused}, err
	}
	return Result{Outcome: OutcomePrompted, Answer: ans}, nil
}

// Handle processes one OpenSSH askpass prompt.
func (h *Handler) Handle(ctx context.Context, prompt string) (Result, error) {
	promptEnv := h.getenv(EnvAskpassPrompt)
	kind := ClassifyPrompt(promptEnv)

	detectVer := h.DetectSSHVersion
	if detectVer == nil {
		detectVer = hosts.DetectLocalOpenSSHVersion
	}
	if ver, ok := detectVer(ctx); ok && IsOpenSSHTooOld(ver) {
		h.emitWarning(Warning{
			Code:    WarnSSHTooOld,
			Version: ver.String(),
		})
		return h.fallback(prompt, kind)
	}

	user, host, ok := ParsePasswordPrompt(prompt, promptEnv)
	if !ok {
		return h.fallback(prompt, kind)
	}

	inspector := h.Inspector
	if inspector == nil {
		inspector = DefaultInspector()
	}
	parent := inspector.InspectParent()
	if parent.IsJumpHost() {
		return h.fallback(prompt, kind)
	}

	tree, err := h.loadConfigTree()
	if err != nil || tree == nil || tree.Root == nil {
		return h.fallback(prompt, kind)
	}
	for _, d := range tree.Diagnostics {
		if d.Severity == sc.SeverityError {
			return h.fallback(prompt, kind)
		}
	}

	evalCtx := hosts.Context()
	if h.EvalContext != nil {
		evalCtx = *h.EvalContext
	} else if h.UserHomeDir != nil {
		if home, err := h.UserHomeDir(); err == nil && home != "" {
			evalCtx.HomeDir = home
		}
	}

	match := ResolveCandidate(tree, evalCtx, user, host)
	switch match.Status {
	case MatchNone:
		return h.fallback(prompt, kind)
	case MatchAmbiguous:
		h.emitWarning(Warning{
			Code:    WarnAmbiguousHost,
			User:    user,
			Host:    host,
			Aliases: match.Aliases,
			Ports:   match.Ports,
		})
		return h.fallback(prompt, kind)
	}

	stateDir, err := ResolveStateDir(tree, h.getenv, h.UserHomeDir)
	if err != nil {
		return h.fallback(prompt, kind)
	}
	sessKey := SessionKey(h.getenv(EnvAskpassSession), parent)
	consumed, err := h.State.IsConsumed(stateDir, sessKey)
	if err != nil || consumed {
		return h.fallback(prompt, kind)
	}

	if h.Secrets == nil {
		return h.fallback(prompt, kind)
	}
	secret, err := h.Secrets.Get(ctx, match.Account)
	if err != nil {
		if !errors.Is(err, ErrSecretNotFound) {
			h.emitWarning(Warning{
				Code:   WarnSecretReadFailed,
				Detail: err.Error(),
			})
		}
		return h.fallback(prompt, kind)
	}
	if len(secret) == 0 {
		return h.fallback(prompt, kind)
	}

	claimed, err := h.State.Claim(stateDir, sessKey)
	if err != nil || !claimed {
		clear(secret)
		return h.fallback(prompt, kind)
	}

	return Result{
		Outcome: OutcomeAutoFilled,
		Answer:  secret,
		Account: match.Account,
		Alias:   match.Alias,
	}, nil
}

func (h *Handler) loadConfigTree() (*sc.ConfigTree, error) {
	opts := append([]sc.LoadOption(nil), h.LoadOptions...)
	if h.UserHomeDir != nil {
		if home, err := h.UserHomeDir(); err == nil && home != "" {
			opts = append(opts, sc.WithHomeDir(home))
		}
	}
	cfgPath := h.ConfigPath
	if cfgPath == "" {
		cfgPath = h.getenv("SSHC_CONFIG")
	}
	if cfgPath != "" {
		return sc.LoadFile(cfgPath, opts...)
	}
	return sc.LoadDefault(opts...)
}
