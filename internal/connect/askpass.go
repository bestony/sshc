package connect

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/hosts"
)

// AskpassHookOptions configures AskpassEnvHook for sshc connect.
type AskpassHookOptions struct {
	Context          context.Context
	Executable       func() (string, error)
	DetectSSHVersion func(context.Context) (hosts.OpenSSHVersion, bool)
	NewSessionID     func() (string, error)
	OnTooOld         func(ver hosts.OpenSSHVersion)
}

// AskpassEnvHook injects SSH_ASKPASS, SSH_ASKPASS_REQUIRE=force, and a unique
// SSHC_ASKPASS_SESSION into the child ssh process environment when block carries
// a valid `# sshc: auth=password` tag and the local OpenSSH version is >= 8.4.
// When local OpenSSH is strictly older than 8.4, OnTooOld is invoked and no
// askpass environment variables are injected. Hosts without auth=password are untouched.
func AskpassEnvHook(opts AskpassHookOptions) Hook {
	return func(l *Launch, block *hosts.Block) error {
		if block == nil || block.InvalidMeta || block.Auth == nil || *block.Auth != "password" {
			return nil
		}
		ctx := opts.Context
		if ctx == nil {
			ctx = context.Background()
		}
		detectVer := opts.DetectSSHVersion
		if detectVer == nil {
			detectVer = hosts.DetectLocalOpenSSHVersion
		}
		if ver, ok := detectVer(ctx); ok && askpass.IsOpenSSHTooOld(ver) {
			if opts.OnTooOld != nil {
				opts.OnTooOld(ver)
			}
			return nil
		}

		exe, err := askpass.ResolveExecutable(opts.Executable)
		if err != nil {
			return nil
		}
		newSess := opts.NewSessionID
		if newSess == nil {
			newSess = defaultAskpassSessionID
		}
		sessionID, err := newSess()
		if err != nil || sessionID == "" {
			return nil
		}

		l.Env = append(l.Env,
			askpass.EnvAskpass+"="+exe,
			askpass.EnvAskpassRequire+"="+askpass.RequireValue,
			askpass.EnvAskpassSession+"="+sessionID,
		)
		return nil
	}
}

func defaultAskpassSessionID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}
