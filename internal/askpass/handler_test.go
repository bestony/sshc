package askpass

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

func setupHandlerFixture(t *testing.T, cfgContent string) (home, stateBase, cfgPath string) {
	t.Helper()
	home = t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatal(err)
	}
	stateBase = filepath.Join(home, "state")
	return home, stateBase, cfgPath
}

func TestHandlerAutoFillOnceAndFallbackOnSecondAttempt(t *testing.T) {
	t.Parallel()
	home, stateBase, _ := setupHandlerFixture(t, "# sshc: auth=password\nHost prod\n  HostName 10.0.1.20\n  User admin\n  Port 2222\n")

	now := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	var secretCalls int
	var promptCalls int
	var gotPromptKind PromptKind

	h := &Handler{
		Getenv: func(k string) string {
			switch k {
			case "XDG_STATE_HOME":
				return stateBase
			case EnvAskpassSession:
				return "session-123"
			}
			return ""
		},
		UserHomeDir:      func() (string, error) { return home, nil },
		EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
		DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		Inspector:        ProcessInspectorFunc(func() ParentInfo { return ParentInfo{PID: 500, Name: "ssh", StartID: "1"} }),
		State:            StateStore{Now: func() time.Time { return now }, TTL: MarkerTTL},
		Secrets: SecretReaderFunc(func(_ context.Context, account string) ([]byte, error) {
			secretCalls++
			if account != "admin@10.0.1.20:2222" {
				return nil, ErrSecretNotFound
			}
			return []byte("wrong-saved-pass"), nil
		}),
		Prompter: TerminalPrompterFunc(func(prompt string, kind PromptKind) ([]byte, error) {
			promptCalls++
			gotPromptKind = kind
			return []byte("user-typed-pass"), nil
		}),
	}

	// 1st attempt: auto-fills stored password.
	res1, err := h.Handle(context.Background(), "admin@10.0.1.20's password: ")
	if err != nil {
		t.Fatalf("1st Handle error: %v", err)
	}
	if res1.Outcome != OutcomeAutoFilled || string(res1.Answer) != "wrong-saved-pass" || res1.Account != "admin@10.0.1.20:2222" {
		t.Fatalf("1st Handle = %+v", res1)
	}
	if secretCalls != 1 || promptCalls != 0 {
		t.Fatalf("calls after 1st = secret:%d prompt:%d", secretCalls, promptCalls)
	}

	// 2nd attempt within 60s: skips auto-fill and prompts user interactively.
	now = now.Add(5 * time.Second)
	res2, err := h.Handle(context.Background(), "admin@10.0.1.20's password: ")
	if err != nil {
		t.Fatalf("2nd Handle error: %v", err)
	}
	if res2.Outcome != OutcomePrompted || string(res2.Answer) != "user-typed-pass" || gotPromptKind != PromptSecret {
		t.Fatalf("2nd Handle = %+v, kind=%v", res2, gotPromptKind)
	}
	if secretCalls != 1 || promptCalls != 1 {
		t.Fatalf("calls after 2nd = secret:%d prompt:%d", secretCalls, promptCalls)
	}
}

func TestHandlerJumpHostDoesNotAutoFillOrConsumeMarker(t *testing.T) {
	t.Parallel()
	home, stateBase, _ := setupHandlerFixture(t,
		"# sshc: auth=password\nHost bastion\n  HostName 10.0.0.1\n  User jump\n\n"+
			"# sshc: auth=password\nHost target\n  HostName 10.0.0.2\n  User app\n  ProxyJump bastion\n",
	)
	var secretCalls int
	env := map[string]string{
		"XDG_STATE_HOME":  stateBase,
		EnvAskpassSession: "jump-sess-1",
	}
	secrets := SecretReaderFunc(func(_ context.Context, account string) ([]byte, error) {
		secretCalls++
		switch account {
		case "jump@10.0.0.1:22":
			return []byte("bastion-secret"), nil
		case "app@10.0.0.2:22":
			return []byte("target-secret"), nil
		}
		return nil, ErrSecretNotFound
	})

	// Step 1: jump hop (inner ssh -W ... bastion with grandparent ssh) -> MUST NOT auto-fill or consume marker.
	jumpHandler := &Handler{
		Getenv:           func(k string) string { return env[k] },
		UserHomeDir:      func() (string, error) { return home, nil },
		EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
		DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		Inspector: ProcessInspectorFunc(func() ParentInfo {
			return ParentInfo{
				PID:       901,
				Name:      "ssh",
				StartID:   "2",
				Argv:      []string{"ssh", "-W", "[10.0.0.2]:22", "bastion"},
				Ancestors: []string{"ssh", "sshc"},
			}
		}),
		Secrets: secrets,
		Prompter: TerminalPrompterFunc(func(prompt string, kind PromptKind) ([]byte, error) {
			return []byte("manual-bastion-pass"), nil
		}),
	}
	resJump, err := jumpHandler.Handle(context.Background(), "jump@10.0.0.1's password: ")
	if err != nil {
		t.Fatalf("jump Handle error: %v", err)
	}
	if resJump.Outcome != OutcomePrompted || string(resJump.Answer) != "manual-bastion-pass" || secretCalls != 0 {
		t.Fatalf("jump should prompt without reading secret: res=%+v secretCalls=%d", resJump, secretCalls)
	}

	// Step 2: target host (outer ssh with same SSHC_ASKPASS_SESSION) -> MUST still auto-fill!
	targetHandler := &Handler{
		Getenv:           func(k string) string { return env[k] },
		UserHomeDir:      func() (string, error) { return home, nil },
		EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
		DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		Inspector: ProcessInspectorFunc(func() ParentInfo {
			return ParentInfo{
				PID:       900,
				Name:      "ssh",
				StartID:   "1",
				Argv:      []string{"ssh", "target"},
				Ancestors: []string{"sshc"},
			}
		}),
		Secrets: secrets,
		Prompter: TerminalPrompterFunc(func(prompt string, kind PromptKind) ([]byte, error) {
			t.Fatal("target should auto-fill, not prompt")
			return nil, nil
		}),
	}
	resTarget, err := targetHandler.Handle(context.Background(), "app@10.0.0.2's password: ")
	if err != nil {
		t.Fatalf("target Handle error: %v", err)
	}
	if resTarget.Outcome != OutcomeAutoFilled || string(resTarget.Answer) != "target-secret" {
		t.Fatalf("target Handle = %+v", resTarget)
	}
}

func TestHandlerWarningsAndNonAutoFillPaths(t *testing.T) {
	t.Parallel()
	home, stateBase, _ := setupHandlerFixture(t,
		"# sshc: auth=password\nHost a\n  HostName 10.0.0.5\n  User root\n  Port 22\n\n"+
			"# sshc: auth=password\nHost b\n  HostName 10.0.0.5\n  User root\n  Port 2222\n\n"+
			"# sshc: auth=password\nHost single\n  HostName 10.0.0.9\n  User root\n",
	)

	t.Run("ssh_too_old_warns_and_refuses_without_tty", func(t *testing.T) {
		var warns []Warning
		h := &Handler{
			Getenv:           func(k string) string { return "" },
			UserHomeDir:      func() (string, error) { return home, nil },
			DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 8, Minor: 1}, true },
			Secrets: SecretReaderFunc(func(context.Context, string) ([]byte, error) {
				t.Fatal("must not touch secrets when OpenSSH < 8.4")
				return nil, nil
			}),
			Prompter: TerminalPrompterFunc(func(string, PromptKind) ([]byte, error) {
				return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
			}),
			OnWarning: func(w Warning) { warns = append(warns, w) },
		}
		res, err := h.Handle(context.Background(), "root@10.0.0.9's password: ")
		if res.Outcome != OutcomeRefused || err == nil {
			t.Fatalf("want refused, got res=%+v err=%v", res, err)
		}
		if len(warns) != 1 || warns[0].Code != WarnSSHTooOld || warns[0].Version != "8.1" {
			t.Fatalf("warns = %+v", warns)
		}
	})

	t.Run("ambiguous_host_warns_and_prompts_user", func(t *testing.T) {
		var warns []Warning
		h := &Handler{
			Getenv: func(k string) string {
				if k == "XDG_STATE_HOME" {
					return stateBase
				}
				return ""
			},
			UserHomeDir:      func() (string, error) { return home, nil },
			EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
			DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
			Inspector:        ProcessInspectorFunc(func() ParentInfo { return ParentInfo{PID: 10, Name: "ssh", StartID: "1"} }),
			Secrets: SecretReaderFunc(func(context.Context, string) ([]byte, error) {
				t.Fatal("must not read secret for ambiguous user@host")
				return nil, nil
			}),
			Prompter: TerminalPrompterFunc(func(prompt string, kind PromptKind) ([]byte, error) {
				return []byte("manual"), nil
			}),
			OnWarning: func(w Warning) { warns = append(warns, w) },
		}
		res, err := h.Handle(context.Background(), "root@10.0.0.5's password: ")
		if err != nil || res.Outcome != OutcomePrompted || string(res.Answer) != "manual" {
			t.Fatalf("got res=%+v err=%v", res, err)
		}
		if len(warns) != 1 || warns[0].Code != WarnAmbiguousHost {
			t.Fatalf("warns = %+v", warns)
		}
	})

	t.Run("confirm_and_passphrase_forward_kind_to_prompter", func(t *testing.T) {
		var gotKinds []PromptKind
		for _, tc := range []struct {
			prompt string
			env    string
			want   PromptKind
		}{
			{"Are you sure you want to continue connecting (yes/no/[fingerprint])? ", "confirm", PromptConfirm},
			{"Enter passphrase for key '/tmp/k': ", "", PromptSecret},
		} {
			h := &Handler{
				Getenv: func(k string) string {
					if k == EnvAskpassPrompt {
						return tc.env
					}
					return ""
				},
				UserHomeDir:      func() (string, error) { return home, nil },
				DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
				Secrets: SecretReaderFunc(func(context.Context, string) ([]byte, error) {
					t.Fatal("must not read secret for confirm/passphrase")
					return nil, nil
				}),
				Prompter: TerminalPrompterFunc(func(p string, k PromptKind) ([]byte, error) {
					if p != tc.prompt {
						t.Fatalf("prompt = %q, want %q", p, tc.prompt)
					}
					gotKinds = append(gotKinds, k)
					return []byte("yes"), nil
				}),
			}
			res, err := h.Handle(context.Background(), tc.prompt)
			if err != nil || res.Outcome != OutcomePrompted {
				t.Fatalf("got res=%+v err=%v", res, err)
			}
		}
		if len(gotKinds) != 2 || gotKinds[0] != PromptConfirm || gotKinds[1] != PromptSecret {
			t.Fatalf("gotKinds = %v", gotKinds)
		}
	})

	t.Run("secret_read_error_warns_and_falls_back_to_refused_in_mintty", func(t *testing.T) {
		var warns []Warning
		h := &Handler{
			Getenv: func(k string) string {
				if k == "XDG_STATE_HOME" {
					return stateBase
				}
				return ""
			},
			UserHomeDir:      func() (string, error) { return home, nil },
			EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
			DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
			Inspector:        ProcessInspectorFunc(func() ParentInfo { return ParentInfo{PID: 11, Name: "ssh", StartID: "1"} }),
			Secrets: SecretReaderFunc(func(context.Context, string) ([]byte, error) {
				return nil, errors.New("backend locked")
			}),
			Prompter: TerminalPrompterFunc(func(string, PromptKind) ([]byte, error) {
				return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonMintty}
			}),
			OnWarning: func(w Warning) { warns = append(warns, w) },
		}
		res, err := h.Handle(context.Background(), "root@10.0.0.9's password: ")
		var ttyErr *terminal.TTYRequiredError
		if res.Outcome != OutcomeRefused || !errors.As(err, &ttyErr) || ttyErr.Reason != terminal.ReasonMintty {
			t.Fatalf("want mintty refusal, got res=%+v err=%v", res, err)
		}
		if len(warns) != 1 || warns[0].Code != WarnSecretReadFailed {
			t.Fatalf("warns = %+v", warns)
		}
	})
}

func TestHandlerReadsConfigTomlAndPrecedence(t *testing.T) {
	t.Parallel()
	home := t.TempDir()
	stateBase := filepath.Join(home, "state")
	xdgCfg := filepath.Join(home, "xdg-cfg")
	sshcDir := filepath.Join(xdgCfg, "sshc")
	if err := os.MkdirAll(sshcDir, 0700); err != nil {
		t.Fatal(err)
	}
	// Relative config path in config.toml resolves relative to config.toml's dir.
	workCfg := filepath.Join(sshcDir, "work_ssh_config")
	if err := os.WriteFile(workCfg, []byte("# sshc: auth=password\nHost work-box\n  HostName 10.9.0.1\n  User alice\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshcDir, "config.toml"), []byte("config = \"./work_ssh_config\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Separate env config for SSHC_CONFIG precedence check.
	envCfg := filepath.Join(home, "env_ssh_config")
	if err := os.WriteFile(envCfg, []byte("# sshc: auth=password\nHost env-box\n  HostName 10.9.0.2\n  User bob\n"), 0600); err != nil {
		t.Fatal(err)
	}

	secrets := SecretReaderFunc(func(_ context.Context, account string) ([]byte, error) {
		switch account {
		case "alice@10.9.0.1:22":
			return []byte("work-secret"), nil
		case "bob@10.9.0.2:22":
			return []byte("env-secret"), nil
		default:
			return nil, ErrSecretNotFound
		}
	})

	// 1. No ConfigPath, no SSHC_CONFIG -> reads config.toml relative path.
	hFile := &Handler{
		Getenv: func(k string) string {
			switch k {
			case "XDG_CONFIG_HOME":
				return xdgCfg
			case "XDG_STATE_HOME":
				return stateBase
			case EnvAskpassSession:
				return "sess-file-1"
			}
			return ""
		},
		UserHomeDir:      func() (string, error) { return home, nil },
		EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
		DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		Inspector:        ProcessInspectorFunc(func() ParentInfo { return ParentInfo{PID: 42, Name: "ssh", StartID: "1"} }),
		Secrets:          secrets,
		Prompter: TerminalPrompterFunc(func(string, PromptKind) ([]byte, error) {
			t.Fatal("must auto-fill from config.toml, not prompt")
			return nil, nil
		}),
	}
	resFile, err := hFile.Handle(context.Background(), "alice@10.9.0.1's password: ")
	if err != nil || resFile.Outcome != OutcomeAutoFilled || string(resFile.Answer) != "work-secret" {
		t.Fatalf("config.toml Handle = %+v err=%v", resFile, err)
	}

	// 2. SSHC_CONFIG overrides config.toml.
	hEnv := &Handler{
		Getenv: func(k string) string {
			switch k {
			case "XDG_CONFIG_HOME":
				return xdgCfg
			case "XDG_STATE_HOME":
				return stateBase
			case "SSHC_CONFIG":
				return envCfg
			case EnvAskpassSession:
				return "sess-env-1"
			}
			return ""
		},
		UserHomeDir:      func() (string, error) { return home, nil },
		EvalContext:      &sc.EvalContext{LocalUser: "dev", HomeDir: home},
		DetectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) { return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true },
		Inspector:        ProcessInspectorFunc(func() ParentInfo { return ParentInfo{PID: 43, Name: "ssh", StartID: "1"} }),
		Secrets:          secrets,
		Prompter: TerminalPrompterFunc(func(string, PromptKind) ([]byte, error) {
			t.Fatal("must auto-fill from SSHC_CONFIG, not prompt")
			return nil, nil
		}),
	}
	resEnv, err := hEnv.Handle(context.Background(), "bob@10.9.0.2's password: ")
	if err != nil || resEnv.Outcome != OutcomeAutoFilled || string(resEnv.Answer) != "env-secret" {
		t.Fatalf("SSHC_CONFIG Handle = %+v err=%v", resEnv, err)
	}
}
