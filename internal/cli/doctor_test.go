package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/ui"
)

type doctorJSONEnvelope struct {
	Schema  string `json:"schema"`
	Command string `json:"command"`
	OK      bool   `json:"ok"`
	Data    *struct {
		ConfigFile     string  `json:"config_file"`
		Exists         bool    `json:"exists"`
		Strict         bool    `json:"strict"`
		OpenSSHVersion *string `json:"openssh_version"`
		Findings       []struct {
			Severity string   `json:"severity"`
			Code     string   `json:"code"`
			File     *string  `json:"file"`
			Line     *int     `json:"line"`
			Aliases  []string `json:"aliases"`
			Message  string   `json:"message"`
			Hint     string   `json:"hint"`
		} `json:"findings"`
		Summary struct {
			Error int `json:"error"`
			Warn  int `json:"warn"`
			Info  int `json:"info"`
			Total int `json:"total"`
		} `json:"summary"`
	} `json:"data"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Warnings []WarningItem `json:"warnings"`
}

func invokeDoctor(rc runConfig, args ...string) (string, string, int) {
	var out, diag bytes.Buffer
	code := runWithConfig(append([]string{"doctor"}, args...), &out, &diag, rc)
	return out.String(), diag.String(), code
}

func doctorBaseRunConfig(home string) runConfig {
	return runConfig{
		userHomeDir: func() (string, error) { return home, nil },
		detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 9, Minor: 9}, true
		},
		lookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
		auditPermissions: func(string, []string, string) []safewrite.PermissionIssue {
			return nil
		},
	}
}

func parseDoctorJSON(t *testing.T, raw string) doctorJSONEnvelope {
	t.Helper()
	if strings.Contains(raw, "\x1b") {
		t.Fatalf("JSON output unexpectedly contains ANSI sequences: %q", raw)
	}
	var env doctorJSONEnvelope
	if err := json.Unmarshal([]byte(raw), &env); err != nil {
		t.Fatalf("invalid doctor JSON (%v): %q", err, raw)
	}
	return env
}

// TestDoctorAllCheckFixtures verifies that every single check category has a synthetic fixture
// producing a stable English code, exact 1-based line (or null for permissions), aliases, and bilingual copy.
func TestDoctorAllCheckFixtures(t *testing.T) {
	t.Run("missing_identity_file", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(sshDir, "config")
		content := "Host web-2\n    HostName 10.0.1.12\n    IdentityFile ~/.ssh/id_old\n"
		if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}

		rc := doctorBaseRunConfig(home)
		t.Setenv("SSHC_LANG", "en")
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 1 || diag != "" {
			t.Fatalf("expected exit 1 and empty stderr, got code=%d diag=%q out=%q", code, diag, out)
		}
		env := parseDoctorJSON(t, out)
		if !env.OK || env.Command != "doctor" || env.Data == nil || len(env.Data.Findings) != 1 {
			t.Fatalf("unexpected envelope: %+v", env)
		}
		f := env.Data.Findings[0]
		if f.Severity != "error" || f.Code != "missing_identity_file" || f.Line == nil || *f.Line != 3 ||
			f.File == nil || !filepath.IsAbs(*f.File) || !slices.Equal(f.Aliases, []string{"web-2"}) ||
			!strings.Contains(f.Message, "IdentityFile") || f.Hint == "" {
			t.Fatalf("unexpected finding: %+v", f)
		}
		if env.Data.Summary.Error != 1 || env.Data.Summary.Total != 1 {
			t.Fatalf("unexpected summary: %+v", env.Data.Summary)
		}

		t.Setenv("SSHC_LANG", "zh-CN")
		zhOut, zhDiag, zhCode := invokeDoctor(rc)
		if zhCode != 1 || zhDiag != "" || !strings.Contains(zhOut, "missing_identity_file") || !strings.Contains(zhOut, "不存在") || !strings.Contains(zhOut, "修复建议：") {
			t.Fatalf("unexpected zh text output: code=%d diag=%q out=%q", zhCode, zhDiag, zhOut)
		}
	})

	t.Run("insecure_permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Unix permission bit test; Windows ACL covered in doctor_permissions_windows_test.go")
		}
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		confD := filepath.Join(sshDir, "config.d")
		if err := os.MkdirAll(confD, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sshDir, 0o777); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(sshDir, 0o700) })
		work := filepath.Join(confD, "work")
		if err := os.WriteFile(work, []byte("Host db\n    HostName 10.0.2.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(work, 0o664); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(work, 0o600) })
		cfg := filepath.Join(sshDir, "config")
		if err := os.WriteFile(cfg, []byte("Include config.d/*\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		rc := doctorBaseRunConfig(home)
		rc.auditPermissions = nil
		t.Setenv("SSHC_LANG", "en")
		out, diag, code := invokeDoctor(rc, "--json")
		// Root stderr permission warning MUST NOT be duplicated for doctor.
		if code != 1 || diag != "" {
			t.Fatalf("expected exit 1 and clean stderr, got code=%d diag=%q out=%q", code, diag, out)
		}
		env := parseDoctorJSON(t, out)
		if !env.OK || env.Data == nil || len(env.Data.Findings) != 2 {
			t.Fatalf("expected 2 insecure_permissions findings (.ssh + config.d/work), got %+v", env)
		}
		for _, f := range env.Data.Findings {
			if f.Severity != "error" || f.Code != "insecure_permissions" || f.Line != nil || f.File == nil || !strings.Contains(f.Hint, "chmod") {
				t.Fatalf("unexpected permission finding: %+v", f)
			}
		}
		// Ensure neither ~/.ssh nor work permissions were changed.
		if st, err := os.Stat(sshDir); err != nil || st.Mode().Perm() != 0o777 {
			t.Fatalf(".ssh mode modified: %v (%v)", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(work); err != nil || st.Mode().Perm() != 0o664 {
			t.Fatalf("work mode modified: %v (%v)", st.Mode().Perm(), err)
		}
	})

	t.Run("shadowed_and_duplicate_option", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		cfg := filepath.Join(sshDir, "config")
		content := strings.Join([]string{
			"Host *",                // 1
			"    User root",         // 2
			"Host web-1",            // 3
			"    HostName 10.0.1.1", // 4
			"    User deploy",       // 5 -> shadowed_option
			"    Port 2222",         // 6
			"    Port 2223",         // 7 -> duplicate_option
			"",
		}, "\n")
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		t.Setenv("SSHC_LANG", "en")
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 0 || diag != "" {
			t.Fatalf("warn-only without --strict should exit 0, got code=%d diag=%q out=%q", code, diag, out)
		}
		env := parseDoctorJSON(t, out)
		if !env.OK || env.Data.Summary.Warn != 2 || env.Data.Summary.Error != 0 {
			t.Fatalf("unexpected summary: %+v", env.Data)
		}
		if env.Data.Findings[0].Code != "shadowed_option" || *env.Data.Findings[0].Line != 5 {
			t.Fatalf("expected shadowed_option at line 5, got %+v", env.Data.Findings[0])
		}
		if env.Data.Findings[1].Code != "duplicate_option" || *env.Data.Findings[1].Line != 7 {
			t.Fatalf("expected duplicate_option at line 7, got %+v", env.Data.Findings[1])
		}
	})

	t.Run("match_exec_conservative_and_never_executed", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		sentinel := filepath.Join(home, "should-not-exist")
		cfg := filepath.Join(sshDir, "config")
		content := strings.Join([]string{
			`Match exec "touch ` + filepath.ToSlash(sentinel) + `"`, // 1
			"    User dynamic", // 2
			"Host web-1",       // 3
			"    User deploy",  // 4 -> possible shadow
			"",
		}, "\n")
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		t.Setenv("SSHC_LANG", "en")
		enOut, enDiag, enCode := invokeDoctor(rc)
		if enCode != 0 || enDiag != "" || !strings.Contains(enOut, "may override") || !strings.Contains(enOut, "shadowed_option") {
			t.Fatalf("unexpected Match EN output: code=%d diag=%q out=%q", enCode, enDiag, enOut)
		}
		t.Setenv("SSHC_LANG", "zh-CN")
		zhOut, zhDiag, zhCode := invokeDoctor(rc)
		if zhCode != 0 || zhDiag != "" || !strings.Contains(zhOut, "可能覆盖") {
			t.Fatalf("unexpected Match ZH output: code=%d diag=%q out=%q", zhCode, zhDiag, zhOut)
		}
		if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
			t.Fatalf("Match exec sentinel created: %v", err)
		}
	})

	t.Run("unknown_keyword_typo_suggestion", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		cfg := filepath.Join(sshDir, "config")
		content := "Host web-1\n    ServerAliveIntervall 30\n"
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		t.Setenv("SSHC_LANG", "en")
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 0 || diag != "" {
			t.Fatalf("unexpected code=%d diag=%q", code, diag)
		}
		env := parseDoctorJSON(t, out)
		if len(env.Data.Findings) != 1 || env.Data.Findings[0].Code != "unknown_keyword" || *env.Data.Findings[0].Line != 2 ||
			!strings.Contains(env.Data.Findings[0].Message, "did you mean ServerAliveInterval?") {
			t.Fatalf("unexpected typo finding: %+v", env.Data.Findings)
		}
		t.Setenv("SSHC_LANG", "zh-CN")
		zhOut, _, _ := invokeDoctor(rc)
		if !strings.Contains(zhOut, "是不是想写 ServerAliveInterval？") {
			t.Fatalf("missing Chinese typo suggestion: %q", zhOut)
		}
	})

	t.Run("duplicate_alias", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		cfg := filepath.Join(sshDir, "config")
		content := "Host web-1\n    HostName 10.0.1.1\n\nHost web-1\n    ServerAliveInterval 30\n"
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 0 || diag != "" {
			t.Fatalf("unexpected code=%d diag=%q", code, diag)
		}
		env := parseDoctorJSON(t, out)
		if len(env.Data.Findings) != 1 || env.Data.Findings[0].Code != "duplicate_alias" || *env.Data.Findings[0].Line != 4 ||
			!slices.Equal(env.Data.Findings[0].Aliases, []string{"web-1"}) {
			t.Fatalf("unexpected duplicate_alias finding: %+v", env.Data.Findings)
		}
	})

	t.Run("include_no_match_and_include_backup_file", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		confD := filepath.Join(sshDir, "config.d")
		_ = os.MkdirAll(confD, 0o700)
		_ = os.WriteFile(filepath.Join(confD, "old.bak"), []byte("Host bak-host\n    HostName 10.0.9.9\n"), 0o600)
		_ = os.WriteFile(filepath.Join(confD, ".hidden.bak"), []byte("Host hidden\n"), 0o600)
		cfg := filepath.Join(sshDir, "config")
		content := "Include config.d/empty/*\nInclude config.d/*\n"
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 0 || diag != "" {
			t.Fatalf("unexpected code=%d diag=%q", code, diag)
		}
		env := parseDoctorJSON(t, out)
		if env.Data.Summary.Warn != 1 || env.Data.Summary.Info != 1 || len(env.Data.Findings) != 2 {
			t.Fatalf("expected 1 warn + 1 info, got %+v", env.Data)
		}
		// Sorted error < warn < info
		if env.Data.Findings[0].Code != "include_backup_file" || *env.Data.Findings[0].Line != 2 {
			t.Fatalf("expected include_backup_file at line 2, got %+v", env.Data.Findings[0])
		}
		if env.Data.Findings[1].Code != "include_no_match" || env.Data.Findings[1].Severity != "info" || *env.Data.Findings[1].Line != 1 {
			t.Fatalf("expected include_no_match info at line 1, got %+v", env.Data.Findings[1])
		}
	})

	t.Run("duplicate_meta_and_invalid_meta", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		cfg := filepath.Join(sshDir, "config")
		content := "# sshc: tags=old\n# sshc: broken\nHost app\n    HostName 10.0.5.1\n"
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 0 || diag != "" {
			t.Fatalf("unexpected code=%d diag=%q", code, diag)
		}
		env := parseDoctorJSON(t, out)
		if len(env.Data.Findings) != 2 {
			t.Fatalf("expected 2 metadata findings, got %+v", env.Data.Findings)
		}
		if env.Data.Findings[0].Code != "duplicate_meta" || *env.Data.Findings[0].Line != 1 || !slices.Equal(env.Data.Findings[0].Aliases, []string{"app"}) {
			t.Fatalf("unexpected duplicate_meta: %+v", env.Data.Findings[0])
		}
		if env.Data.Findings[1].Code != "invalid_meta" || *env.Data.Findings[1].Line != 2 || !slices.Equal(env.Data.Findings[1].Aliases, []string{"app"}) {
			t.Fatalf("unexpected invalid_meta: %+v", env.Data.Findings[1])
		}
	})

	t.Run("sshc_not_in_path_for_knock", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		cfg := filepath.Join(sshDir, "config")
		content := "# sshc: knock=tcp:7000,udp:8000\nHost gate\n    HostName 10.0.6.1\n    ProxyCommand sshc proxy %n %h %p\n"
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc := doctorBaseRunConfig(home)
		rc.lookPath = func(string) (string, error) { return "", errors.New("not found") }
		out, diag, code := invokeDoctor(rc, "--json")
		if code != 1 || diag != "" {
			t.Fatalf("expected exit 1 and empty stderr, got code=%d diag=%q out=%q", code, diag, out)
		}
		env := parseDoctorJSON(t, out)
		if len(env.Data.Findings) != 1 || env.Data.Findings[0].Severity != "error" || env.Data.Findings[0].Code != "sshc_not_in_path" ||
			*env.Data.Findings[0].Line != 4 || !slices.Equal(env.Data.Findings[0].Aliases, []string{"gate"}) {
			t.Fatalf("unexpected sshc_not_in_path finding: %+v", env.Data.Findings)
		}
	})

	t.Run("compat_openssh_version_and_missing_ssh_graceful", func(t *testing.T) {
		home := isolateCleanEnv(t)
		cleanColorEnv(t)
		sshDir := filepath.Join(home, ".ssh")
		_ = os.MkdirAll(sshDir, 0o700)
		cfg := filepath.Join(sshDir, "config")
		content := "Host old-check\n    HostName 10.0.7.1 # inline\n    Tag prod\n"
		_ = os.WriteFile(cfg, []byte(content), 0o600)

		rc81 := doctorBaseRunConfig(home)
		rc81.detectSSHVersion = func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 8, Minor: 1}, true
		}
		out, diag, code := invokeDoctor(rc81, "--json")
		if code != 0 || diag != "" {
			t.Fatalf("expected exit 0, got code=%d diag=%q", code, diag)
		}
		env := parseDoctorJSON(t, out)
		if env.Data.OpenSSHVersion == nil || *env.Data.OpenSSHVersion != "8.1" || len(env.Data.Findings) != 2 {
			t.Fatalf("unexpected 8.1 compat findings: %+v", env.Data)
		}
		if env.Data.Findings[0].Code != "compat_openssh81_inline_comment" || *env.Data.Findings[0].Line != 2 {
			t.Fatalf("expected inline comment warn at line 2, got %+v", env.Data.Findings[0])
		}
		if env.Data.Findings[1].Code != "compat_openssh_version" || *env.Data.Findings[1].Line != 3 {
			t.Fatalf("expected compat_openssh_version at line 3, got %+v", env.Data.Findings[1])
		}

		// Missing ssh -> openssh_version is null, exit 0, No problems found.
		rcNoSSH := doctorBaseRunConfig(home)
		rcNoSSH.detectSSHVersion = func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{}, false
		}
		outNo, diagNo, codeNo := invokeDoctor(rcNoSSH, "--json")
		if codeNo != 0 || diagNo != "" {
			t.Fatalf("missing ssh should not fail: code=%d diag=%q", codeNo, diagNo)
		}
		envNo := parseDoctorJSON(t, outNo)
		if !envNo.OK || envNo.Data.OpenSSHVersion != nil || envNo.Data.Summary.Total != 0 {
			t.Fatalf("expected nil openssh_version and 0 findings, got %+v", envNo.Data)
		}
	})
}

func TestDoctorExitCodesStrictNoProblemsAndConfigPrecedence(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(sshDir, 0o700)

	// 1. Clean config -> "No problems found" / "未发现问题", exit 0 in both normal & --strict.
	cleanCfg := filepath.Join(sshDir, "config")
	_ = os.WriteFile(cleanCfg, []byte("Host ok-host\n    HostName 10.0.0.1\n    User ops\n"), 0o600)
	rc := doctorBaseRunConfig(home)

	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "No problems found"},
		{"zh-CN", "未发现问题"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		for _, extra := range [][]string{nil, {"--strict"}} {
			out, diag, code := invokeDoctor(rc, extra...)
			if code != 0 || diag != "" || strings.TrimSpace(out) != tc.want || strings.Contains(out, "\x1b") {
				t.Fatalf("clean (%s, %v): code=%d diag=%q out=%q", tc.lang, extra, code, diag, out)
			}
		}
		// Color enabled still preserves exact text when ANSI stripped.
		t.Setenv("NO_COLOR", "")
		colorOut, colorDiag, colorCode := invokeDoctor(rc, "--color=always")
		if colorCode != 0 || colorDiag != "" || !strings.Contains(colorOut, "\x1b") || strings.TrimSpace(ui.StripANSI(colorOut)) != tc.want {
			t.Fatalf("clean color (%s): code=%d diag=%q out=%q", tc.lang, colorCode, colorDiag, colorOut)
		}
	}

	// JSON equivalence across --json, --output json, SSHC_OUTPUT=json (even with --color=always).
	for _, tc := range []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"flag_json", nil, []string{"--json", "--color=always"}},
		{"flag_output_json", nil, []string{"--output", "json"}},
		{"env_sshc_output", map[string]string{"SSHC_OUTPUT": "json"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			jOut, jDiag, jCode := invokeDoctor(rc, tc.args...)
			if jCode != 0 || jDiag != "" {
				t.Fatalf("%s: code=%d diag=%q out=%q", tc.name, jCode, jDiag, jOut)
			}
			env := parseDoctorJSON(t, jOut)
			if env.Schema != "sshc/v1" || env.Command != "doctor" || !env.OK || env.Data == nil ||
				!env.Data.Exists || env.Data.Strict || len(env.Data.Findings) != 0 || env.Data.Summary.Total != 0 || env.Warnings == nil {
				t.Fatalf("%s unexpected JSON: %+v", tc.name, env)
			}
		})
	}

	// 2. Info-only config -> exit 0 in both normal & --strict.
	infoCfg := filepath.Join(home, "info.conf")
	_ = os.WriteFile(infoCfg, []byte("Include config.d/missing/*\n"), 0o600)
	for _, args := range [][]string{{"--config", infoCfg, "--json"}, {"--config", infoCfg, "--strict", "--json"}} {
		out, diag, code := invokeDoctor(rc, args...)
		env := parseDoctorJSON(t, out)
		if code != 0 || diag != "" || !env.OK || env.Data.Summary.Info != 1 {
			t.Fatalf("info-only %v: code=%d diag=%q env=%+v", args, code, diag, env)
		}
	}

	// 3. Warn-only config -> exit 0 normally, exit 1 under --strict (with ok: true!).
	warnCfg := filepath.Join(home, "warn.conf")
	_ = os.WriteFile(warnCfg, []byte("Host w\n    ServerAliveIntervall 10\n"), 0o600)
	t.Setenv("SSHC_CONFIG", infoCfg) // --config must override SSHC_CONFIG
	outNormal, diagNormal, codeNormal := invokeDoctor(rc, "--config", warnCfg, "--json")
	envNormal := parseDoctorJSON(t, outNormal)
	if codeNormal != 0 || diagNormal != "" || !envNormal.OK || envNormal.Data.Strict || envNormal.Data.Summary.Warn != 1 {
		t.Fatalf("warn-only normal: code=%d diag=%q env=%+v", codeNormal, diagNormal, envNormal)
	}
	outStrict, diagStrict, codeStrict := invokeDoctor(rc, "--config", warnCfg, "--strict", "--json")
	envStrict := parseDoctorJSON(t, outStrict)
	if codeStrict != 1 || diagStrict != "" || !envStrict.OK || !envStrict.Data.Strict || envStrict.Data.Summary.Warn != 1 {
		t.Fatalf("warn-only strict: code=%d diag=%q env=%+v", codeStrict, diagStrict, envStrict)
	}

	// 4. Error-level config -> exit 1 in both normal & --strict (with ok: true).
	errCfg := filepath.Join(home, "err.conf")
	_ = os.WriteFile(errCfg, []byte("Host e\n    IdentityFile ~/.ssh/no_such_key\n"), 0o600)
	for _, args := range [][]string{{"--config", errCfg, "--json"}, {"--config", errCfg, "--strict", "--json"}} {
		out, diag, code := invokeDoctor(rc, args...)
		env := parseDoctorJSON(t, out)
		if code != 1 || diag != "" || !env.OK || env.Data.Summary.Error != 1 {
			t.Fatalf("error-level %v: code=%d diag=%q env=%+v", args, code, diag, env)
		}
	}
}

func TestDoctorMissingDefaultReadFailedInvalidUsageAndHelp(t *testing.T) {
	// 1. Default ~/.ssh/config missing -> non-destructive exit 0, zero dirs created, config_missing warning in JSON.
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")
	rc := doctorBaseRunConfig(home)
	rc.auditPermissions = nil

	txtOut, txtDiag, txtCode := invokeDoctor(rc)
	if txtCode != 0 || txtDiag != "" || !strings.Contains(txtOut, "No problems found") || !strings.Contains(txtOut, "sshc add") {
		t.Fatalf("missing default text: code=%d diag=%q out=%q", txtCode, txtDiag, txtOut)
	}
	jOut, jDiag, jCode := invokeDoctor(rc, "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("missing default json: code=%d diag=%q out=%q", jCode, jDiag, jOut)
	}
	env := parseDoctorJSON(t, jOut)
	if !env.OK || env.Data == nil || env.Data.Exists || len(env.Data.Findings) != 0 ||
		len(env.Warnings) != 1 || env.Warnings[0].Code != "config_missing" {
		t.Fatalf("unexpected missing default json: %+v", env)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("missing default doctor created files/dirs: %v (%v)", entries, err)
	}

	// 2. read_failed (exit 1, ok: false, data: null): missing explicit --config, directory as --config, unreadable file.
	missingExplicit := filepath.Join(home, "missing.conf")
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		tOut, tDiag, tCode := invokeDoctor(rc, "--config", missingExplicit)
		if tCode != 1 || tOut != "" || tDiag == "" {
			t.Fatalf("read_failed text (%s): code=%d out=%q diag=%q", lang, tCode, tOut, tDiag)
		}
		ejOut, ejDiag, ejCode := invokeDoctor(rc, "--config", missingExplicit, "--json")
		if ejCode != 1 || ejDiag != "" {
			t.Fatalf("read_failed json (%s): code=%d diag=%q out=%q", lang, ejCode, ejDiag, ejOut)
		}
		errEnv := parseDoctorJSON(t, ejOut)
		if errEnv.OK || errEnv.Command != "doctor" || errEnv.Data != nil || errEnv.Error == nil || errEnv.Error.Code != "read_failed" {
			t.Fatalf("unexpected read_failed json (%s): %+v", lang, errEnv)
		}
	}

	// Directory passed as --config -> read_failed (1).
	dirOut, dirDiag, dirCode := invokeDoctor(rc, "--config", home, "--json")
	dirEnv := parseDoctorJSON(t, dirOut)
	if dirCode != 1 || dirDiag != "" || dirEnv.OK || dirEnv.Error == nil || dirEnv.Error.Code != "read_failed" {
		t.Fatalf("dir --config expected read_failed: code=%d diag=%q env=%+v", dirCode, dirDiag, dirEnv)
	}

	// Unreadable root config on Unix -> read_failed (1).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		unreadable := filepath.Join(home, "secret.conf")
		_ = os.WriteFile(unreadable, []byte("Host s\n"), 0o000)
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })
		uOut, uDiag, uCode := invokeDoctor(rc, "--config", unreadable, "--json")
		uEnv := parseDoctorJSON(t, uOut)
		if uCode != 1 || uDiag != "" || uEnv.OK || uEnv.Error == nil || uEnv.Error.Code != "read_failed" {
			t.Fatalf("unreadable --config expected read_failed: code=%d diag=%q env=%+v", uCode, uDiag, uEnv)
		}
	}

	// 3. invalid_usage (exit 2, ok: false, data: null).
	invalidCases := [][]string{
		{"extra-arg"},
		{"--unknown-flag"},
		{"--config", ""},
		{"--output", "xml"},
	}
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, args := range invalidCases {
			tOut, tDiag, tCode := invokeDoctor(rc, args...)
			if tCode != 2 || tOut != "" || tDiag == "" {
				t.Fatalf("invalid_usage text (%s, %v): code=%d out=%q diag=%q", lang, args, tCode, tOut, tDiag)
			}
			if !slices.Contains(args, "--output") {
				jArgs := append(append([]string{}, args...), "--json")
				ijOut, ijDiag, ijCode := invokeDoctor(rc, jArgs...)
				if ijCode != 2 || ijDiag != "" {
					t.Fatalf("invalid_usage json (%s, %v): code=%d diag=%q out=%q", lang, jArgs, ijCode, ijDiag, ijOut)
				}
				errEnv := parseDoctorJSON(t, ijOut)
				if errEnv.OK || errEnv.Command != "doctor" || errEnv.Data != nil || errEnv.Error == nil || errEnv.Error.Code != "invalid_usage" {
					t.Fatalf("unexpected invalid_usage json (%s, %v): %+v", lang, jArgs, errEnv)
				}
			}
		}
	}

	// 4. doctor --help (EN, ZH, JSON) exposes --strict and exits 0.
	t.Setenv("SSHC_LANG", "en")
	hEn, hEnDiag, hEnCode := invokeDoctor(rc, "--help")
	if hEnCode != 0 || hEnDiag != "" || !strings.Contains(hEn, "--strict") {
		t.Fatalf("doctor --help en: code=%d diag=%q out=%q", hEnCode, hEnDiag, hEn)
	}
	t.Setenv("SSHC_LANG", "zh-CN")
	hZh, hZhDiag, hZhCode := invokeDoctor(rc, "--help")
	if hZhCode != 0 || hZhDiag != "" || !strings.Contains(hZh, "--strict") || !strings.Contains(hZh, "静态检查") {
		t.Fatalf("doctor --help zh: code=%d diag=%q out=%q", hZhCode, hZhDiag, hZh)
	}
	hJSON, hJSONDiag, hJSONCode := invokeDoctor(rc, "--help", "--json")
	if hJSONCode != 0 || hJSONDiag != "" || !strings.Contains(hJSON, `"--strict"`) || strings.Contains(hJSON, "\x1b") {
		t.Fatalf("doctor --help --json: code=%d diag=%q out=%q", hJSONCode, hJSONDiag, hJSON)
	}
}

func TestDoctorReadOnlyByteAndPermissionInvariance(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "match-exec-ran")

	// Mix UTF-8 BOM, CRLF/LF, missing trailing newline, Match exec, .bak, typo, missing IdentityFile.
	targetCfg := filepath.Join(sshDir, "real-config")
	rootBytes := append(
		[]byte{0xEF, 0xBB, 0xBF},
		[]byte("Include config.d/*\r\nMatch exec \"touch "+filepath.ToSlash(sentinel)+"\"\r\n    User dyn\nHost web-1\r\n    User deploy\r\n    IdentityFile ~/.ssh/id_missing\r\n    ServerAliveIntervall 30")...,
	)
	if err := os.WriteFile(targetCfg, rootBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(targetCfg, 0o664); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(targetCfg, 0o600) })
	}

	cfgPath := filepath.Join(sshDir, "config")
	hasSymlink := os.Symlink(targetCfg, cfgPath) == nil
	if !hasSymlink {
		cfgPath = targetCfg
	}

	bakPath := filepath.Join(confD, "legacy.bak")
	bakBytes := []byte("Host old-bak\r\n    HostName 10.9.9.9\r\n")
	if err := os.WriteFile(bakPath, bakBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	beforeRootStat, err := os.Stat(targetCfg)
	if err != nil {
		t.Fatal(err)
	}
	beforeBakStat, err := os.Stat(bakPath)
	if err != nil {
		t.Fatal(err)
	}

	rc := doctorBaseRunConfig(home)
	rc.auditPermissions = nil
	if !hasSymlink {
		// Pass explicit --config when symlink unavailable on unprivileged Windows.
		_, _, _ = invokeDoctor(rc, "--config", cfgPath)
		_, _, _ = invokeDoctor(rc, "--config", cfgPath, "--strict", "--json")
	} else {
		_, _, _ = invokeDoctor(rc)
		_, _, _ = invokeDoctor(rc, "--strict", "--json")
	}

	// Verify byte-for-byte content, permissions, and symlink target are completely unchanged.
	gotRoot, err := os.ReadFile(targetCfg)
	if err != nil || !bytes.Equal(gotRoot, rootBytes) {
		t.Fatalf("root config bytes modified! err=%v", err)
	}
	gotBak, err := os.ReadFile(bakPath)
	if err != nil || !bytes.Equal(gotBak, bakBytes) {
		t.Fatalf("bak file bytes modified! err=%v", err)
	}
	afterRootStat, err := os.Stat(targetCfg)
	if err != nil || afterRootStat.Mode().Perm() != beforeRootStat.Mode().Perm() {
		t.Fatalf("root config mode modified: before=%v after=%v err=%v", beforeRootStat.Mode().Perm(), afterRootStat.Mode().Perm(), err)
	}
	afterBakStat, err := os.Stat(bakPath)
	if err != nil || afterBakStat.Mode().Perm() != beforeBakStat.Mode().Perm() {
		t.Fatalf("bak mode modified: before=%v after=%v err=%v", beforeBakStat.Mode().Perm(), afterBakStat.Mode().Perm(), err)
	}
	if hasSymlink {
		linkTarget, err := os.Readlink(cfgPath)
		if err != nil || linkTarget != targetCfg {
			t.Fatalf("symlink modified: got %q err=%v", linkTarget, err)
		}
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec ran during doctor!")
	}
	// Verify zero config/state/cache directories were created.
	for _, untouched := range []string{
		filepath.Join(home, "xdg-cfg"),
		filepath.Join(home, "xdg-state"),
		filepath.Join(home, ".config"),
		filepath.Join(home, ".local"),
		filepath.Join(home, "AppData"),
	} {
		if _, err := os.Stat(untouched); !os.IsNotExist(err) {
			t.Fatalf("unexpected directory created by doctor: %s", untouched)
		}
	}

	// Verify custom auditPermissions hook works cleanly with Windows-style PermissionIssue (Mode == 0).
	rcWinSim := doctorBaseRunConfig(home)
	rcWinSim.streamOpts.GOOS = "windows"
	rcWinSim.auditPermissions = func(_ string, _ []string, _ string) []safewrite.PermissionIssue {
		return []safewrite.PermissionIssue{{
			Path:   targetCfg,
			Target: targetCfg,
			Kind:   safewrite.PermKindFile,
			FixCmd: `icacls "` + targetCfg + `" /inheritance:r /grant:r "%USERNAME%:(F)"`,
		}}
	}
	winOut, winDiag, winCode := invokeDoctor(rcWinSim, "--config", targetCfg, "--json")
	if winCode != 1 || winDiag != "" {
		t.Fatalf("win-sim doctor: code=%d diag=%q out=%q", winCode, winDiag, winOut)
	}
	winEnv := parseDoctorJSON(t, winOut)
	foundACL := false
	for _, f := range winEnv.Data.Findings {
		if f.Code == "insecure_permissions" && strings.Contains(f.Hint, "icacls") && f.Line == nil {
			foundACL = true
		}
	}
	if !foundACL {
		t.Fatalf("expected Windows icacls insecure_permissions finding, got %+v", winEnv.Data.Findings)
	}
}

func TestDoctorConfiguredSSHVersionAndMissingGracefulDegrade(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	sshcDir := filepath.Join(cfgDir, "sshc")
	if err := os.MkdirAll(sshcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host web-1\n    HostName 10.0.1.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "main.go")
	if err := os.WriteFile(srcFile, []byte("package main\nimport (\"fmt\"; \"os\")\nfunc main() {\n\tfmt.Fprintln(os.Stderr, \"OpenSSH_8.7p1, OpenSSL 3.0.0\")\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	fakeSSH := filepath.Join(srcDir, "fake-ssh-doctor"+suffix)
	if b, err := exec.Command("go", "build", "-o", fakeSSH, srcFile).CombinedOutput(); err != nil {
		t.Fatalf("build fake ssh: %v %s", err, b)
	}

	t.Setenv("PATH", "")
	configToml := filepath.Join(sshcDir, "config.toml")
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(fakeSSH)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rc := runConfig{
		userHomeDir: func() (string, error) { return home, nil },
		auditPermissions: func(string, []string, string) []safewrite.PermissionIssue {
			return nil
		},
	}

	// 1. doctor invokes custom ssh -V and reports 8.7.
	out, diag, code := invokeDoctor(rc, "--json")
	if code != 0 || diag != "" {
		t.Fatalf("doctor custom ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	env := parseDoctorJSON(t, out)
	if !env.OK || env.Data == nil || env.Data.OpenSSHVersion == nil || *env.Data.OpenSSHVersion != "8.7" {
		t.Fatalf("expected openssh_version 8.7 from custom ssh, got %+v", env.Data)
	}

	// 2. Missing custom ssh skips version checks and exits 0 (never 127) with openssh_version == null.
	if err := os.WriteFile(configToml, []byte("ssh = "+jsonStringLiteral(filepath.Join(home, "missing-doctor-ssh"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, diag, code = invokeDoctor(rc, "--json")
	if code != 0 || diag != "" {
		t.Fatalf("doctor missing custom ssh: code=%d out=%q diag=%q", code, out, diag)
	}
	env = parseDoctorJSON(t, out)
	if !env.OK || env.Data == nil || env.Data.OpenSSHVersion != nil {
		t.Fatalf("expected openssh_version null when custom ssh missing, got %+v", env.Data)
	}
}

func TestDoctorJumpChainValidationBilingualStrictAndReadOnly(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "jump-match-exec-ran")
	rc := doctorBaseRunConfig(home)

	// 1. All 4 jump diagnostics together (CRLF + Match exec sentinel to verify read-only & no exec).
	cfgAll := filepath.Join(sshDir, "all-jumps.conf")
	bodyAll := strings.Join([]string{
		`Match exec "touch ` + filepath.ToSlash(sentinel) + `"`,
		"    User dyn",
		"Host A",
		"    ProxyJump B",
		"Host B",
		"    ProxyJump A",
		"Host typo-host",
		"    ProxyJump baston",
		"Host direct-ok",
		"    ProxyJump ops@10.0.0.1:2222",
		"Host conflict-host",
		"    ProxyJump edge",
		"    ProxyCommand ssh -W %h:%p other",
		"Host edge",
		"    HostName 203.0.113.10",
		"Host j5",
		"    ProxyJump edge",
		"Host j4",
		"    ProxyJump j5",
		"Host j3",
		"    ProxyJump j4",
		"Host j2",
		"    ProxyJump j3",
		"Host j1",
		"    ProxyJump j2",
		"Host deep-host",
		"    ProxyJump j1",
		"",
	}, "\r\n")
	if err := os.WriteFile(cfgAll, []byte(bodyAll), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		lang            string
		wantMissing     string
		wantCycle       string
		wantConflict    string
		wantDepth       string
	}{
		{"en", "not defined", "cycle detected", "ProxyCommand", "exceeds recommended limit"},
		{"zh-CN", "未在 SSH 配置中定义", "循环跳板", "ProxyCommand", "超过建议上限"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		txtOut, txtDiag, txtCode := invokeDoctor(rc, "--config", cfgAll)
		if txtCode != 1 || txtDiag != "" || strings.Contains(txtOut, "\x1b") {
			t.Fatalf("doctor jump text (%s): code=%d diag=%q out=%q", tc.lang, txtCode, txtDiag, txtOut)
		}
		for _, want := range []string{"[jump_host_missing]", "[jump_cycle]", "[proxy_conflict]", "[jump_depth_exceeded]", "A → B → A", ":8", tc.wantMissing, tc.wantCycle, tc.wantConflict, tc.wantDepth} {
			if !strings.Contains(txtOut, want) {
				t.Fatalf("doctor jump text (%s) missing %q:\n%s", tc.lang, want, txtOut)
			}
		}

		jOut, jDiag, jCode := invokeDoctor(rc, "--config", cfgAll, "--json")
		if jCode != 1 || jDiag != "" || strings.Contains(jOut, "\x1b") {
			t.Fatalf("doctor jump json (%s): code=%d diag=%q out=%q", tc.lang, jCode, jDiag, jOut)
		}
		env := parseDoctorJSON(t, jOut)
		if !env.OK || env.Data == nil || env.Data.Summary.Error != 3 || env.Data.Summary.Warn != 1 {
			t.Fatalf("doctor jump json summary (%s): %+v", tc.lang, env.Data)
		}
	}

	// 2. Warn-only (>5 hops) exits 0 by default and 1 under --strict.
	cfgDeep := filepath.Join(sshDir, "deep-only.conf")
	bodyDeep := strings.Join([]string{
		"Host j6\n    HostName 10.0.0.6",
		"Host j5\n    ProxyJump j6",
		"Host j4\n    ProxyJump j5",
		"Host j3\n    ProxyJump j4",
		"Host j2\n    ProxyJump j3",
		"Host j1\n    ProxyJump j2",
		"Host deep-6\n    ProxyJump j1",
		"",
	}, "\n")
	if err := os.WriteFile(cfgDeep, []byte(bodyDeep), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHC_LANG", "en")
	if out, diag, code := invokeDoctor(rc, "--config", cfgDeep, "--json"); code != 0 || diag != "" {
		t.Fatalf("deep-only default: code=%d diag=%q out=%q", code, diag, out)
	}
	if out, diag, code := invokeDoctor(rc, "--config", cfgDeep, "--strict", "--json"); code != 1 || diag != "" {
		t.Fatalf("deep-only strict: code=%d diag=%q out=%q", code, diag, out)
	}

	// 3. Match exec sentinel never executed; original CRLF bytes untouched; no XDG dirs created.
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec sentinel was executed")
	}
	if after, err := os.ReadFile(cfgAll); err != nil || string(after) != bodyAll {
		t.Fatalf("cfgAll modified during read-only doctor")
	}
	for _, p := range []string{filepath.Join(home, "xdg-cfg"), filepath.Join(home, "xdg-state")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("read-only doctor created %s", p)
		}
	}
}
