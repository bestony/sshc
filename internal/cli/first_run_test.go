package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
)

func TestFirstRunAcceptanceEmptyHomeLifecycle(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	for _, tc := range []struct {
		lang      string
		wantHint  string
		wantCfgLn string
	}{
		{"zh-CN", "还没有 ~/.ssh/config，用 sshc add 新增第一个主机", "配置文件：~/.ssh/config（默认）"},
		{"en", "sshc add", "Config: ~/.ssh/config (default)"},
	} {
		subHome := t.TempDir()
		t.Setenv("HOME", subHome)
		t.Setenv("USERPROFILE", subHome)
		subState := filepath.Join(subHome, "state")
		t.Setenv("XDG_STATE_HOME", subState)
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("SSHC_CONFIG", "")

		// Step 1: bare `sshc` exits 0, <= 10 lines, last line shows default config path & source, zero dirs created.
		out, diag, code := invoke()
		if code != 0 || diag != "" {
			t.Fatalf("[%s] bare sshc: code=%d out=%q diag=%q", tc.lang, code, out, diag)
		}
		lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
		if len(lines) > 10 || !strings.Contains(lines[len(lines)-1], tc.wantCfgLn) {
			t.Fatalf("[%s] bare sshc lines=%d last=%q", tc.lang, len(lines), lines[len(lines)-1])
		}

		// Step 2: `ls` (text & JSON) exits 0, shows missing-config guidance / config_missing warning, creates no dirs.
		lsOut, lsDiag, lsCode := invoke("ls")
		if lsCode != 0 || lsDiag != "" || !strings.Contains(lsOut, tc.wantHint) {
			t.Fatalf("[%s] initial ls: code=%d out=%q diag=%q", tc.lang, lsCode, lsOut, lsDiag)
		}
		lsJOut, lsJDiag, lsJCode := invoke("ls", "--json")
		if lsJCode != 0 || lsJDiag != "" {
			t.Fatalf("[%s] initial ls --json: code=%d out=%q diag=%q", tc.lang, lsJCode, lsJOut, lsJDiag)
		}
		var lsPayload struct {
			Schema  string `json:"schema"`
			Command string `json:"command"`
			OK      bool   `json:"ok"`
			Data    struct {
				Hosts               []any      `json:"hosts"`
				HiddenPatternBlocks int        `json:"hidden_pattern_blocks"`
				Patterns            [][]string `json:"patterns"`
			} `json:"data"`
			Warnings []WarningItem `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(lsJOut), &lsPayload); err != nil {
			t.Fatalf("[%s] invalid initial ls json: %v (%q)", tc.lang, err, lsJOut)
		}
		if lsPayload.Schema != "sshc/v1" || lsPayload.Command != "ls" || !lsPayload.OK || len(lsPayload.Data.Hosts) != 0 || lsPayload.Data.HiddenPatternBlocks != 0 || len(lsPayload.Data.Patterns) != 0 || len(lsPayload.Warnings) != 1 || lsPayload.Warnings[0].Code != "config_missing" {
			t.Fatalf("[%s] unexpected initial ls json: %+v", tc.lang, lsPayload)
		}
		if _, err := os.Stat(filepath.Join(subHome, ".ssh")); !os.IsNotExist(err) {
			t.Fatalf("[%s] read-only ls created .ssh", tc.lang)
		}

		// Step 3: `add` creates ~/.ssh (0700) & config (0600), exits 0, stores backup under XDG_STATE_HOME/sshc/backups.
		addOut, addDiag, addCode := invoke("add", "first-box", "--hostname", "10.0.0.10", "--user", "ops")
		if addCode != 0 || addDiag != "" || !strings.Contains(addOut, "first-box") {
			t.Fatalf("[%s] add: code=%d out=%q diag=%q", tc.lang, addCode, addOut, addDiag)
		}
		sshDir := filepath.Join(subHome, ".ssh")
		cfgPath := filepath.Join(sshDir, "config")
		if runtime.GOOS != "windows" {
			if st, err := os.Stat(sshDir); err != nil || st.Mode().Perm() != 0o700 {
				t.Fatalf("[%s] .ssh mode = %v (%v), want 0700", tc.lang, st.Mode().Perm(), err)
			}
			if st, err := os.Stat(cfgPath); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("[%s] config mode = %v (%v), want 0600", tc.lang, st.Mode().Perm(), err)
			}
		}
		if _, err := os.Stat(filepath.Join(subState, "sshc", "backups")); err != nil {
			t.Fatalf("[%s] backup dir missing under XDG_STATE_HOME: %v", tc.lang, err)
		}

		// Step 4: `ls` (text & JSON) exits 0, lists first-box, guidance & config_missing no longer appear.
		ls2Out, ls2Diag, ls2Code := invoke("ls")
		if ls2Code != 0 || ls2Diag != "" || !strings.Contains(ls2Out, "first-box") || strings.Contains(ls2Out, tc.wantHint) {
			t.Fatalf("[%s] post-add ls: code=%d out=%q diag=%q", tc.lang, ls2Code, ls2Out, ls2Diag)
		}
		ls2JOut, ls2JDiag, ls2JCode := invoke("ls", "--json")
		if ls2JCode != 0 || ls2JDiag != "" {
			t.Fatalf("[%s] post-add ls --json: code=%d out=%q diag=%q", tc.lang, ls2JCode, ls2JOut, ls2JDiag)
		}
		var ls2Payload struct {
			Schema  string `json:"schema"`
			Command string `json:"command"`
			OK      bool   `json:"ok"`
			Data    struct {
				Hosts []any `json:"hosts"`
			} `json:"data"`
			Warnings []WarningItem `json:"warnings"`
		}
		if err := json.Unmarshal([]byte(ls2JOut), &ls2Payload); err != nil {
			t.Fatalf("[%s] invalid post-add ls json: %v (%q)", tc.lang, err, ls2JOut)
		}
		if ls2Payload.Schema != "sshc/v1" || ls2Payload.Command != "ls" || !ls2Payload.OK || len(ls2Payload.Data.Hosts) != 1 || len(ls2Payload.Warnings) != 0 {
			t.Fatalf("[%s] post-add ls json expected 1 host & 0 warnings, got %+v", tc.lang, ls2Payload)
		}
	}
	// Verify bare help & help --json recognize config.toml source (file) and precedence.
	t.Run("bare_help_and_help_json_config_toml_source", func(t *testing.T) {
		subHome := t.TempDir()
		t.Setenv("HOME", subHome)
		t.Setenv("USERPROFILE", subHome)
		t.Setenv("XDG_CONFIG_HOME", "")
		t.Setenv("SSHC_CONFIG", "")
		cfgDir := filepath.Join(subHome, ".config", "sshc")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("config = \"~/work/ssh_config\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantAbs := filepath.Join(subHome, "work", "ssh_config")

		for _, tc := range []struct {
			lang   string
			substr string
		}{
			{"en", "Config: ~/work/ssh_config (config.toml)"},
			{"zh-CN", "配置文件：~/work/ssh_config（config.toml）"},
		} {
			t.Setenv("SSHC_LANG", tc.lang)
			out, diag, code := invoke()
			if code != 0 || diag != "" || !strings.Contains(out, tc.substr) {
				t.Fatalf("[%s] bare sshc with config.toml: code=%d out=%q diag=%q", tc.lang, code, out, diag)
			}
			jOut, jDiag, jCode := invoke("help", "--json")
			if jCode != 0 || jDiag != "" {
				t.Fatalf("[%s] help --json: code=%d out=%q diag=%q", tc.lang, jCode, jOut, jDiag)
			}
			var payload struct {
				OK   bool `json:"ok"`
				Data struct {
					ConfigFile   string `json:"config_file"`
					ConfigSource string `json:"config_source"`
				} `json:"data"`
			}
			if err := json.Unmarshal([]byte(jOut), &payload); err != nil {
				t.Fatalf("unmarshal help --json: %v", err)
			}
			if !payload.OK || payload.Data.ConfigFile != wantAbs || payload.Data.ConfigSource != "file" {
				t.Fatalf("[%s] help --json data = %+v, want file=%q source=file", tc.lang, payload.Data, wantAbs)
			}
		}
	})
}

func TestFirstRunAcceptanceInsecurePermissionsPreserveStdoutAndExitCode(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_LANG", "en")
	sshDir := filepath.Join(home, ".ssh")
	if err := safewrite.PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfg, []byte("Host web-1\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(cfg); err != nil {
		t.Fatal(err)
	}

	cmds := [][]string{
		{},
		{"ls"},
		{"ls", "--json"},
		{"files", "--json"},
		{"version", "--json"},
	}
	baseOuts := make([]string, len(cmds))
	baseCodes := make([]int, len(cmds))
	for i, args := range cmds {
		out, diag, code := invoke(args...)
		if diag != "" {
			t.Fatalf("baseline %v unexpected stderr: %q", args, diag)
		}
		baseOuts[i] = out
		baseCodes[i] = code
	}

	wantFix := "chmod 600 ~/.ssh/config"
	if runtime.GOOS == "windows" {
		wantFix = "icacls"
		if out, err := exec.Command("icacls", cfg, "/grant", "*S-1-1-0:(W)").CombinedOutput(); err != nil {
			t.Fatalf("icacls grant W: %v %s", err, out)
		}
		t.Cleanup(func() { _ = safewrite.PrivateFile(cfg) })
	} else {
		if err := os.Chmod(cfg, 0o666); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfg, 0o600) })
	}
	beforePerm := configPermissions(t, cfg)

	for i, args := range cmds {
		out, diag, code := invoke(args...)
		if code != baseCodes[i] || out != baseOuts[i] {
			t.Fatalf("insecure %v changed stdout/code: got=(%d, %q) want=(%d, %q)", args, code, out, baseCodes[i], baseOuts[i])
		}
		lines := strings.Split(strings.TrimSpace(diag), "\n")
		if len(lines) != 1 || !strings.Contains(lines[0], wantFix) {
			t.Fatalf("insecure %v expected single warning line containing %q, got %q", args, wantFix, diag)
		}
	}
	if configPermissions(t, cfg) != beforePerm {
		t.Fatalf("permission check auto-modified config permissions")
	}
}

func TestFirstRunAcceptanceMissingSSHConnectFails127WhileAddAndSetWork(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("PATH", "")
	t.Setenv("SSHC_LANG", "en")

	// Empty HOME + missing PATH ssh: sshc, ls, add, set, ls all exit 0; show exits 0 with ssh_not_found warning; connect exits 127.
	if _, diag, code := invoke(); code != 0 || diag != "" {
		t.Fatalf("bare sshc without ssh: code=%d diag=%q", code, diag)
	}
	if out, diag, code := invoke("ls"); code != 0 || diag != "" || !strings.Contains(out, "sshc add") {
		t.Fatalf("initial ls without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	if _, diag, code := invoke("add", "demo", "--hostname", "10.0.0.1"); code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("add without ssh: code=%d diag=%q", code, diag)
	}
	if _, diag, code := invoke("set", "demo", "Port", "2222"); code != 0 || !strings.Contains(diag, "verify_skipped") {
		t.Fatalf("set without ssh: code=%d diag=%q", code, diag)
	}
	impFile := filepath.Join(home, "offline-import.json")
	if err := os.WriteFile(impFile, []byte(`[{"alias":"offline-1","hostname":"10.0.0.2"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, diag, code := invoke("import", "json", impFile); code != 0 || !strings.Contains(diag, "verify_skipped") || !strings.Contains(out, "Added 1 host") {
		t.Fatalf("import json without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("ls"); code != 0 || diag != "" || !strings.Contains(out, "demo") || strings.Contains(out, "sshc add") {
		t.Fatalf("post-add ls without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("show", "demo", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"reason":"ssh_not_found"`) || !strings.Contains(out, `"code":"ssh_not_found"`) {
		t.Fatalf("show without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("connect", "demo"); code != 127 || out != "" || !strings.Contains(diag, "System ssh not found in PATH") {
		t.Fatalf("connect without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("exec", "demo", "--", "hostname"); code != 127 || out != "" || !strings.Contains(diag, "System ssh not found in PATH") {
		t.Fatalf("exec without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	if out, diag, code := invoke("exec", "demo", "--json", "--", "hostname"); code != 127 || diag != "" || !strings.Contains(out, `"code":"ssh_not_found"`) {
		t.Fatalf("exec --json without ssh: code=%d out=%q diag=%q", code, out, diag)
	}
}
