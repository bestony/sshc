package sshconfig

import (
	"crypto/sha1"
	"encoding/hex"
	"testing"
)

func TestExpandTokensAllowlistAndHash(t *testing.T) {
	ctx := TokenContext{
		OriginalHost: "gitea-lan",
		RemoteHost:   "127.0.0.1",
		RemotePort:   "2222",
		RemoteUser:   "git",
		LocalUser:    "dev",
		LocalHost:    "workstation.example.com",
		HomeDir:      "/home/dev",
		LocalUID:     "1000",
		HostKeyAlias: "gitea-lan",
		ProxyJump:    "homelab",
		Env: func(k string) (string, bool) {
			if k == "SSH_KEY_DIR" {
				return "/keys", true
			}
			return "", false
		},
	}

	// Verify %C formula matches OpenSSH: SHA-1(%l%h%p%r%j).
	rawSum := sha1.Sum([]byte("workstation.example.com" + "127.0.0.1" + "2222" + "git" + "homelab"))
	wantHash := hex.EncodeToString(rawSum[:])
	if got := ctx.ConnectionHash(); got != wantHash {
		t.Fatalf("ConnectionHash() = %q, want %q", got, wantHash)
	}

	// ControlPath supports TokensStandard + ${ENV}.
	cpSpec, _ := LookupDirective("ControlPath")
	gotCP := ExpandTokens(cpSpec, "${SSH_KEY_DIR}/cm-%C-%r@%h:%p-%n-%u-%L-%d-%i-%k-%j-%%", ctx)
	wantCP := "/keys/cm-" + wantHash + "-git@127.0.0.1:2222-gitea-lan-dev-workstation-/home/dev-1000-gitea-lan-homelab-%"
	if gotCP != wantCP {
		t.Errorf("ControlPath expanded = %q, want %q", gotCP, wantCP)
	}

	// HostName ONLY permits %% and %h (must NOT expand %u or ${SSH_KEY_DIR}).
	hnSpec, _ := LookupDirective("HostName")
	gotHN := ExpandTokens(hnSpec, "%h.internal-%u-${SSH_KEY_DIR}-%%", TokenContext{
		OriginalHost: "api",
		RemoteHost:   "api",
		LocalUser:    "dev",
		Env:          ctx.Env,
	})
	wantHN := "api.internal-%u-${SSH_KEY_DIR}-%"
	if gotHN != wantHN {
		t.Errorf("HostName expanded = %q, want %q", gotHN, wantHN)
	}

	// ProxyCommand ONLY permits %%, %h, %n, %p, %r (must NOT expand %u or %d).
	pcSpec, _ := LookupDirective("ProxyCommand")
	gotPC := ExpandTokens(pcSpec, "ssh -W %h:%p -l %r %n %u %d %%", ctx)
	wantPC := "ssh -W 127.0.0.1:2222 -l git gitea-lan %u %d %"
	if gotPC != wantPC {
		t.Errorf("ProxyCommand expanded = %q, want %q", gotPC, wantPC)
	}

	// User does not permit any token or env expansion.
	uSpec, _ := LookupDirective("User")
	if got := ExpandTokens(uSpec, "%r-${SSH_KEY_DIR}", ctx); got != "%r-${SSH_KEY_DIR}" {
		t.Errorf("User should not expand tokens/env, got %q", got)
	}
}
