package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

func TestHelpCommandRootSubcommandAndMeta(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home)

	// 1. `sshc help` matches `sshc --help` byte-for-byte in text and JSON (EN & ZH).
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		t.Setenv("NO_COLOR", "1")
		wantText, wantDiag, wantCode := invoke("--help")
		gotText, gotDiag, gotCode := invoke("help")
		if wantCode != 0 || gotCode != 0 || wantDiag != "" || gotDiag != "" || gotText != wantText {
			t.Fatalf("help vs --help (%s): code=(%d,%d) diag=(%q,%q)\nwant:\n%s\ngot:\n%s", lang, wantCode, gotCode, wantDiag, gotDiag, wantText, gotText)
		}

		wantJSON, wantJDiag, wantJCode := invoke("--help", "--json")
		gotJSON, gotJDiag, gotJCode := invoke("help", "--json")
		if wantJCode != 0 || gotJCode != 0 || wantJDiag != "" || gotJDiag != "" || gotJSON != wantJSON {
			t.Fatalf("help --json vs --help --json (%s): code=(%d,%d) out=(%q,%q)", lang, wantJCode, gotJCode, wantJSON, gotJSON)
		}
	}

	// 2. `sshc help <subcommand>` shares exact output with `sshc <subcommand> --help` (set, man, help, code, connect, completion).
	for _, sub := range []string{"set", "man", "help", "code", "connect", "completion"} {
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)
			t.Setenv("NO_COLOR", "1")
			wantText, wantDiag, wantCode := invoke(sub, "--help")
			gotText, gotDiag, gotCode := invoke("help", sub)
			if wantCode != 0 || gotCode != 0 || wantDiag != "" || gotDiag != "" || gotText != wantText {
				t.Fatalf("help %s (%s) mismatch:\nwant:\n%s\ngot:\n%s", sub, lang, wantText, gotText)
			}

			wantJSON, wantJDiag, wantJCode := invoke(sub, "--help", "--output", "json")
			gotJSON, gotJDiag, gotJCode := invoke("help", sub, "--output", "json")
			if wantJCode != 0 || gotJCode != 0 || wantJDiag != "" || gotJDiag != "" || gotJSON != wantJSON {
				t.Fatalf("help %s json (%s) mismatch: %q vs %q", sub, lang, wantJSON, gotJSON)
			}
		}
	}

	// 3. `sshc help meta` text (EN/ZH, color/NO_COLOR) and JSON (also via SSHC_OUTPUT=json).
	for _, tc := range []struct {
		lang       string
		wantTokens []string
	}{
		{"en", []string{"sshc-meta(5)", "# sshc:", "duplicate_meta", "invalid_meta", "tags", "group", "knock-delay", "tunnel.<name>", "verify_write", "allow_exec", "output", "update_check", "SSHC_NO_UPDATE_CHECK", "config", "--config > SSHC_CONFIG > config.toml > ~/.ssh/config", "--no-verify", "~/.config/sshc/config.toml", "templates.toml", "secret_store", "identity.age", "secrets.age", "Windows AppData", "sshc(1)", "ssh_config(5)"}},
		{"zh-CN", []string{"sshc-meta(5)", "# sshc:", "duplicate_meta", "invalid_meta", "tags", "group", "knock-delay", "tunnel.<name>", "verify_write", "allow_exec", "output", "update_check", "SSHC_NO_UPDATE_CHECK", "config", "--config > SSHC_CONFIG > config.toml > ~/.ssh/config", "--no-verify", "~/.config/sshc/config.toml", "templates.toml", "secret_store", "identity.age", "secrets.age", "Windows AppData", "另见:", "sshc(1)"}},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		out, diag, code := invoke("help", "meta")
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("help meta text (%s): code=%d diag=%q out=%q", tc.lang, code, diag, out)
		}
		for _, tok := range tc.wantTokens {
			if !strings.Contains(out, tok) {
				t.Errorf("help meta text (%s) missing %q", tc.lang, tok)
			}
		}
		if strings.Contains(out, "future named templates") || strings.Contains(out, "未来命名模板") {
			t.Errorf("help meta text (%s) still contains outdated wording", tc.lang)
		}
		if strings.Contains(out, "read-only in v1") || strings.Contains(out, "可选且只读") {
			t.Errorf("help meta text (%s) still contains outdated read-only config.toml wording", tc.lang)
		}
		if !strings.Contains(out, "sshc settings set") || !strings.Contains(out, "sshc settings unset") {
			t.Errorf("help meta text (%s) missing sshc settings set/unset reference", tc.lang)
		}

		// With --color=always, headings are colored and stripping ANSI preserves full content.
		t.Setenv("NO_COLOR", "")
		cOut, cDiag, cCode := invoke("help", "meta", "--color=always")
		if cCode != 0 || cDiag != "" || !strings.Contains(cOut, "\x1b") || ui.StripANSI(cOut) != out {
			t.Fatalf("help meta color (%s): code=%d diag=%q", tc.lang, cCode, cDiag)
		}

		// JSON mode via --json and SSHC_OUTPUT=json (strictly ANSI-free even with --color=always).
		for _, jCall := range []struct {
			env  string
			args []string
		}{
			{"", []string{"help", "meta", "--json", "--color=always"}},
			{"json", []string{"help", "meta"}},
		} {
			t.Setenv("SSHC_OUTPUT", jCall.env)
			jOut, jDiag, jCode := invoke(jCall.args...)
			if jCode != 0 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("help meta json (%s %v): code=%d diag=%q out=%q", tc.lang, jCall.args, jCode, jDiag, jOut)
			}
			var payload schema.Envelope[schema.MetaHelpData]
			if err := json.Unmarshal([]byte(jOut), &payload); err != nil {
				t.Fatalf("unmarshal help meta json: %v (%q)", err, jOut)
			}
			if payload.Schema != "sshc/v1" || payload.Command != "help" || !payload.OK || payload.Data == nil || payload.Error != nil || payload.Warnings == nil ||
				payload.Data.Name != "sshc-meta" || payload.Data.Section != "5" ||
				payload.Data.Summary == "" || len(payload.Data.Sections) < 4 ||
				!slices.Contains(payload.Data.SeeAlso, "sshc(1)") || !slices.Contains(payload.Data.SeeAlso, "ssh_config(5)") {
				t.Fatalf("unexpected help meta json payload: %+v", payload)
			}
			if strings.Contains(jOut, "future named templates") || strings.Contains(jOut, "未来命名模板") || !strings.Contains(jOut, "templates.toml") {
				t.Fatalf("help meta json (%s %v) templates wording mismatch: %q", tc.lang, jCall.args, jOut)
			}
		}
		t.Setenv("SSHC_OUTPUT", "")
	}

	// Ensure no config/state directories were created.
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("help modified home directory: %v %v", entries, err)
	}
}

func TestHelpRejectsUnknownHiddenAndExtraArgs(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	cases := [][]string{
		{"help", "unknown-topic"},
		{"help", "__complete"},
		{"help", "__update-check"},
		{"help", "proxy"},
		{"help", "set", "extra"},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, args := range cases {
			out, diag, code := invoke(args...)
			if code != 2 || out != "" || diag == "" || !strings.Contains(ui.StripANSI(diag), ui.SymbolError) {
				t.Errorf("help invalid text (%s %v): code=%d out=%q diag=%q", lang, args, code, out, diag)
			}

			jArgs := append(append([]string{}, args...), "--json")
			jOut, jDiag, jCode := invoke(jArgs...)
			if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Errorf("help invalid json (%s %v): code=%d out=%q diag=%q", lang, jArgs, jCode, jOut, jDiag)
			}
			var payload struct {
				Schema string `json:"schema"`
				Error  struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(jOut), &payload); err != nil ||
				payload.Schema != "sshc/v1" || payload.Error.Code != "invalid_usage" || payload.Error.Message == "" {
				t.Errorf("help invalid json payload (%s %v): %q err=%v", lang, jArgs, jOut, err)
			}
		}
	}

	// Verify zero filesystem side effects.
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("invalid help modified home: %v %v", entries, err)
	}
}
