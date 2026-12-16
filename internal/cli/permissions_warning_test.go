//go:build !windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/askpass"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

func TestPermissionWarningsOnAnyCommandUnix(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	orig := []byte("Host demo\n    HostName 10.0.0.1\n")
	if err := os.WriteFile(cfg, orig, 0o600); err != nil {
		t.Fatal(err)
	}

	// Capture baseline stdout & exit codes under safe 0600 permissions.
	commands := [][]string{
		{},
		{"--help"},
		{"ls"},
		{"ls", "--json"},
		{"files", "--json"},
		{"version", "--json"},
		{"cmd", "demo"},
		{"askpass", "init", "--shell", "bash"},
	}
	type baseline struct {
		stdout string
		code   int
	}
	t.Setenv("SSHC_LANG", "en")
	baselines := make([]baseline, len(commands))
	for i, args := range commands {
		out, diag, code := invoke(args...)
		if diag != "" {
			t.Fatalf("safe 0600 command %v unexpected stderr: %q", args, diag)
		}
		baselines[i] = baseline{stdout: out, code: code}
	}

	// Make config 0666: every command must emit 1 warning line on stderr, keep stdout & exit code unchanged, and NOT fix mode.
	if err := os.Chmod(cfg, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cfg, 0o600) })

	for i, args := range commands {
		out, diag, code := invoke(args...)
		if code != baselines[i].code {
			t.Fatalf("0666 command %v exit=%d, want %d", args, code, baselines[i].code)
		}
		if out != baselines[i].stdout {
			t.Fatalf("0666 command %v stdout changed:\nwant:\n%s\ngot:\n%s", args, baselines[i].stdout, out)
		}
		lines := strings.Split(strings.TrimSpace(diag), "\n")
		if len(lines) != 1 || !strings.Contains(lines[0], "!") || !strings.Contains(lines[0], "chmod 600 ~/.ssh/config") {
			t.Fatalf("0666 command %v expected 1 stderr warning line, got %q", args, diag)
		}
		if strings.Contains(out, "\x1b") {
			t.Fatalf("0666 command %v stdout unexpectedly contained ANSI", args)
		}
	}

	// Edit command (set) also emits stderr warning and succeeds normally.
	outSet, diagSet, codeSet := invoke("set", "demo", "Port", "2222", "--dry-run")
	if codeSet != 0 || !strings.Contains(outSet, "+    Port 2222") || !strings.Contains(diagSet, "chmod 600 ~/.ssh/config") {
		t.Fatalf("0666 set --dry-run: code=%d out=%q diag=%q", codeSet, outSet, diagSet)
	}

	// Unknown command error still emits permission warning without changing exit code 2.
	outUnk, diagUnk, codeUnk := invoke("unknown-subcmd", "--json")
	if codeUnk != 2 || !json.Valid([]byte(outUnk)) || !strings.Contains(diagUnk, "chmod 600 ~/.ssh/config") {
		t.Fatalf("0666 unknown-subcmd --json: code=%d out=%q diag=%q", codeUnk, outUnk, diagUnk)
	}

	// Verify file mode was NOT automatically changed.
	st, err := os.Stat(cfg)
	if err != nil || st.Mode().Perm() != 0o666 {
		t.Fatalf("config mode was modified: %v (%v)", st.Mode().Perm(), err)
	}

	// Chinese localization + color degradation check.
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("NO_COLOR", "1")
	_, diagZH, codeZH := invoke("ls")
	if codeZH != 0 || strings.Contains(diagZH, "\x1b") || !strings.Contains(diagZH, "权限过宽") || !strings.Contains(diagZH, "chmod 600 ~/.ssh/config") {
		t.Fatalf("0666 zh-CN NO_COLOR: code=%d diag=%q", codeZH, diagZH)
	}
	t.Setenv("NO_COLOR", "")
	_, diagColor, codeColor := invoke("ls", "--color=always")
	if codeColor != 0 || !strings.Contains(diagColor, "\x1b") || ui.StripANSI(diagColor) != diagZH {
		t.Fatalf("0666 zh-CN --color=always: code=%d diag=%q", codeColor, diagColor)
	}
	// JSON mode stderr warning has no ANSI even with --color=always.
	_, diagJSONColor, codeJSONColor := invoke("ls", "--json", "--color=always")
	if codeJSONColor != 0 || strings.Contains(diagJSONColor, "\x1b") || !strings.Contains(diagJSONColor, "chmod 600 ~/.ssh/config") {
		t.Fatalf("0666 json --color=always stderr must stay colorless: code=%d diag=%q", codeJSONColor, diagJSONColor)
	}

	// Hidden completion/askpass/update-check commands and doctor (which reports permission issues via stdout/JSON findings) must NOT emit root stderr permission warnings.
	for _, exempt := range [][]string{{"__complete", ""}, {"__completeNoDesc", ""}, {"__askpass"}, {"__update-check"}, {"doctor"}, {"doctor", "--json"}} {
		_, diagExempt, _ := invoke(exempt...)
		if strings.Contains(diagExempt, "chmod") {
			t.Fatalf("exempt command %v must not emit root stderr permission warning: %q", exempt, diagExempt)
		}
	}
	var askOut, askDiag bytes.Buffer
	_ = runWithConfig([]string{"__askpass", "user@host's password: "}, &askOut, &askDiag, runConfig{
		askpassPrompter: askpass.TerminalPrompterFunc(func(string, askpass.PromptKind) ([]byte, error) {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
		}),
	})
	if strings.Contains(askDiag.String(), "chmod") {
		t.Fatalf("__askpass with prompt must not emit root stderr permission warning: %q", askDiag.String())
	}

	// Both .ssh (0777) and config (0666) -> 2 lines (chmod 700 ~/.ssh and chmod 600 ~/.ssh/config).
	if err := os.Chmod(sshDir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(sshDir, 0o700) })
	_, diagBoth, codeBoth := invoke("ls")
	if codeBoth != 0 || !strings.Contains(diagBoth, "chmod 700 ~/.ssh") || !strings.Contains(diagBoth, "chmod 600 ~/.ssh/config") {
		t.Fatalf("0777+0666 ls: code=%d diag=%q", codeBoth, diagBoth)
	}

	// Custom config resolved via config.toml with 0666 permissions also triggers root permission warning.
	_ = os.Chmod(sshDir, 0o700)
	_ = os.Chmod(cfg, 0o600)
	t.Setenv("XDG_CONFIG_HOME", "")
	workCfg := filepath.Join(home, "work_ssh_config")
	if err := os.WriteFile(workCfg, orig, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(workCfg, 0o666); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(workCfg, 0o600) })
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("config = \"~/work_ssh_config\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHC_LANG", "en")
	outWork, diagWork, codeWork := invoke("ls")
	if codeWork != 0 || !strings.Contains(outWork, "demo") || !strings.Contains(diagWork, "chmod 600 ~/work_ssh_config") {
		t.Fatalf("config.toml 0666 ls: code=%d out=%q diag=%q", codeWork, outWork, diagWork)
	}
}
