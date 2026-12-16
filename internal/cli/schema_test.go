package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/connect"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knock"
	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/secrets"
	"github.com/bestony/sshc/internal/sshagent"
	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/spf13/cobra"
)

func compileDraft202012(t *testing.T, uri string, raw []byte) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("UnmarshalJSON(%s): %v\n%s", uri, err, string(raw))
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	if err := c.AddResource(uri, doc); err != nil {
		t.Fatalf("AddResource(%s): %v", uri, err)
	}
	sch, err := c.Compile(uri)
	if err != nil {
		t.Fatalf("Compile(%s): %v\n%s", uri, err, string(raw))
	}
	return sch
}

func validateAgainstSchema(t *testing.T, label string, sch *jsonschema.Schema, raw []byte) {
	t.Helper()
	if bytes.Contains(raw, []byte("\x1b")) {
		t.Fatalf("%s: JSON output contains ANSI escape sequence: %q", label, string(raw))
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("%s: output is not valid JSON (%v): %q", label, err, string(raw))
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("%s: JSON output failed schema validation:\nerror: %v\noutput: %s", label, err, string(raw))
	}
}

func assertAdditionalPropertiesTrueRecursive(t *testing.T, path string, node any) {
	t.Helper()
	m, ok := node.(map[string]any)
	if !ok {
		if arr, ok := node.([]any); ok {
			for i, elem := range arr {
				assertAdditionalPropertiesTrueRecursive(t, fmt.Sprintf("%s[%d]", path, i), elem)
			}
		}
		return
	}
	if isTypedObjectSchemaMap(m) {
		ap, exists := m["additionalProperties"]
		if !exists {
			t.Errorf("%s: object schema missing additionalProperties", path)
		} else if _, hasProps := m["properties"]; hasProps {
			if ap != true {
				t.Errorf("%s: struct object schema additionalProperties = %v, want true", path, ap)
			}
		} else if b, isBool := ap.(bool); isBool && !b {
			t.Errorf("%s: map object schema has additionalProperties: false", path)
		}
	}
	for k, v := range m {
		switch k {
		case "properties", "$defs":
			if childMap, ok := v.(map[string]any); ok {
				for ck, cv := range childMap {
					assertAdditionalPropertiesTrueRecursive(t, path+"."+k+"."+ck, cv)
				}
			}
		case "items", "additionalProperties":
			if _, isMap := v.(map[string]any); isMap {
				assertAdditionalPropertiesTrueRecursive(t, path+"."+k, v)
			}
		case "oneOf", "anyOf", "allOf":
			assertAdditionalPropertiesTrueRecursive(t, path+"."+k, v)
		}
	}
}

func isTypedObjectSchemaMap(m map[string]any) bool {
	switch typ := m["type"].(type) {
	case string:
		return typ == "object"
	case []any:
		for _, item := range typ {
			if s, ok := item.(string); ok && s == "object" {
				return true
			}
		}
	}
	return false
}

func TestSchemaCommandAllAndSingle(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")

	wantNames, err := schema.Names(schema.VersionV1)
	if err != nil {
		t.Fatalf("schema.Names: %v", err)
	}

	variants := []struct {
		name string
		env  map[string]string
		args []string
	}{
		{"default", nil, []string{"schema"}},
		{"root_schema_v1", nil, []string{"--schema", "v1", "schema"}},
		{"sub_schema_v1", nil, []string{"schema", "--schema", "v1"}},
		{"flag_json", nil, []string{"schema", "--json"}},
		{"flag_output_json", nil, []string{"schema", "--output", "json"}},
		{"env_output_json", map[string]string{"SSHC_OUTPUT": "json"}, []string{"schema"}},
		{"forced_color", map[string]string{"CLICOLOR_FORCE": "1"}, []string{"schema", "--color=always"}},
	}

	var baseline string
	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			out, diag, code := invoke(tc.args...)
			if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
				t.Fatalf("%v: code=%d diag=%q outLen=%d", tc.args, code, diag, len(out))
			}
			if baseline == "" {
				baseline = out
			} else if out != baseline {
				t.Fatalf("%v output differed from plain `sshc schema`", tc.args)
			}
		})
	}

	var allDocs map[string]json.RawMessage
	if err := json.Unmarshal([]byte(baseline), &allDocs); err != nil {
		t.Fatalf("sshc schema returned invalid JSON: %v", err)
	}
	// Must NOT be wrapped in sshc/v1 envelope.
	for _, forbidden := range []string{"schema", "command", "ok", "data", "error", "warnings"} {
		if _, exists := allDocs[forbidden]; exists {
			t.Fatalf("sshc schema output unexpectedly contains top-level envelope key %q", forbidden)
		}
	}

	gotNames := make([]string, 0, len(allDocs))
	for k := range allDocs {
		gotNames = append(gotNames, k)
	}
	sort.Strings(gotNames)
	if !slices.Equal(gotNames, wantNames) {
		t.Fatalf("sshc schema keys mismatch:\ngot:  %v\nwant: %v", gotNames, wantNames)
	}

	// Verify every single command invocation `sshc schema <cmd> [subcmd]` matches the entry in `sshc schema`.
	for _, name := range wantNames {
		args := append([]string{"schema"}, strings.Fields(name)...)
		out, diag, code := invoke(args...)
		if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("%v: code=%d diag=%q out=%q", args, code, diag, out)
		}
		var singleVal, mapVal any
		if err := json.Unmarshal([]byte(out), &singleVal); err != nil {
			t.Fatalf("%v invalid JSON: %v", args, err)
		}
		if err := json.Unmarshal(allDocs[name], &mapVal); err != nil {
			t.Fatalf("allDocs[%q] invalid JSON: %v", name, err)
		}
		if !reflect.DeepEqual(singleVal, mapVal) {
			t.Fatalf("%v schema differed from entry in full `sshc schema` map", args)
		}
		m, ok := singleVal.(map[string]any)
		if !ok || m["$schema"] != schema.Draft202012 {
			t.Fatalf("%v missing $schema %q: got %v", args, schema.Draft202012, m["$schema"])
		}
		if _, hasOK := m["ok"]; hasOK {
			t.Fatalf("%v output appears wrapped in sshc/v1 envelope instead of raw JSON Schema", args)
		}
	}

	// Single command with --json / --output json / --color=always matches plain `sshc schema ls`.
	plainLS, diag, code := invoke("schema", "ls")
	if code != 0 || diag != "" {
		t.Fatalf("schema ls: code=%d diag=%q", code, diag)
	}
	for _, extra := range [][]string{
		{"schema", "ls", "--json"},
		{"schema", "ls", "--output", "json"},
		{"schema", "ls", "--color=always"},
		{"--schema", "v1", "schema", "ls"},
	} {
		out, diag, code := invoke(extra...)
		if code != 0 || diag != "" || out != plainLS {
			t.Fatalf("%v mismatch: code=%d diag=%q", extra, code, diag)
		}
	}
}

func TestGlobalSchemaFlagValidation(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte("Host demo\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Valid --schema v1 accepted on commands in both root and subcommand positions.
	for _, args := range [][]string{
		{"--schema", "v1", "version", "--json"},
		{"version", "--schema", "v1", "--json"},
		{"--schema=v1", "ls", "--json"},
		{"ls", "--schema=v1", "--json"},
		{"--schema", "v1", "export", "--json"},
		{"--schema", "v1", "settings", "--json"},
		{"--schema", "v1", "help", "--json"},
		{"--help", "--schema", "v1", "--json"},
		{"--version", "--schema", "v1", "--json"},
	} {
		out, diag, code := invoke(args...)
		if code != 0 || diag != "" || !strings.Contains(out, `"schema":"sshc/v1"`) {
			t.Fatalf("valid --schema v1 %v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
	}

	// Invalid --schema values fail with invalid_value (exit 2) across commands and languages.
	badCases := [][]string{
		{"schema", "--schema", "v2"},
		{"--schema", "v2", "schema", "ls"},
		{"--schema", "v2", "ls"},
		{"version", "--schema", "sshc/v1"},
		{"--schema=", "version"},
		{"--schema", "V1", "settings"},
		{"help", "--schema", "v2"},
		{"--help", "--schema", "v2"},
		{"--version", "--schema", "v2"},
		{"connect", "demo", "--schema", "v2"},
	}
	for _, baseArgs := range badCases {
		enMsg, zhMsg := "", ""
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)
			t.Setenv("NO_COLOR", "1")

			// Text mode
			out, diag, code := invoke(baseArgs...)
			if code != 2 || out != "" || diag == "" || strings.Contains(diag, "\x1b") {
				t.Fatalf("invalid --schema text (%s %v): code=%d out=%q diag=%q", lang, baseArgs, code, out, diag)
			}

			// JSON mode
			jArgs := append(append([]string{}, baseArgs...), "--json")
			jOut, jDiag, jCode := invoke(jArgs...)
			if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
				t.Fatalf("invalid --schema json (%s %v): code=%d out=%q diag=%q", lang, jArgs, jCode, jOut, jDiag)
			}
			var env schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(jOut), &env); err != nil {
				t.Fatalf("invalid --schema json decode (%s %v): %v (%q)", lang, jArgs, err, jOut)
			}
			if env.Schema != "sshc/v1" || env.Command == "" || env.OK || env.Data != nil || env.Error == nil ||
				env.Error.Code != "invalid_value" || env.Error.Message == "" || env.Warnings == nil {
				t.Fatalf("unexpected error envelope (%s %v): %+v", lang, jArgs, env)
			}
			if lang == "en" {
				enMsg = env.Error.Message
			} else {
				zhMsg = env.Error.Message
			}
		}
		if enMsg == zhMsg {
			t.Fatalf("invalid --schema message not localized for %v: %q", baseArgs, enMsg)
		}
	}

	// Hidden proxy command also rejects invalid --schema with exit 2 on stderr.
	t.Setenv("SSHC_LANG", "en")
	pOut, pDiag, pCode := invoke("proxy", "--schema", "v2", "demo", "127.0.0.1", "22")
	if pCode != 2 || pOut != "" || !strings.Contains(pDiag, "v2") {
		t.Fatalf("proxy invalid --schema: code=%d out=%q diag=%q", pCode, pOut, pDiag)
	}

	// Missing value for --schema -> invalid_usage (exit 2).
	mOut, mDiag, mCode := invoke("--json", "--schema")
	var mEnv schema.Envelope[struct{}]
	if mCode != 2 || mDiag != "" || json.Unmarshal([]byte(mOut), &mEnv) != nil || mEnv.Error == nil || mEnv.Error.Code != "invalid_usage" {
		t.Fatalf("missing --schema value: code=%d out=%q diag=%q", mCode, mOut, mDiag)
	}
}

func TestSchemaRejectedTargetsAndErrors(t *testing.T) {
	isolateCleanEnv(t)

	rejected := [][]string{
		{"schema", "connect"},
		{"schema", "tunnel"},
		{"schema", "--tui"},
		{"schema", "--", "--tui"},
		{"schema", "tui"},
		{"schema", "proxy"},
		{"schema", "__askpass"},
		{"schema", "__update-check"},
		{"schema", "__complete"},
		{"schema", "__completeNoDesc"},
		{"schema", "agent"},
		{"schema", "askpass"},
		{"schema", "backup"},
		{"schema", "import"},
		{"schema", "include"},
		{"schema", "key"},
		{"schema", "known"},
		{"schema", "pass"},
		{"schema", "template"},
		{"schema", "schema"},
		{"schema", "unknown"},
		{"schema", "ls", "extra"},
		{"schema", "askpass", "unknown"},
		{"schema", "askpass", "init", "extra"},
		{"schema", "backup", "unknown"},
		{"schema", "backup", "ls", "extra"},
		{"schema", "import", "unknown"},
		{"schema", "import", "json", "extra"},
		{"schema", "knock", "unknown"},
		{"schema", "pass", "unknown"},
		{"schema", "pass", "ls", "extra"},
		{"schema", "tunnel", "unknown"},
		{"schema", "known", "unknown"},
		{"schema", "knock", "set", "extra"},
		{"schema", "tunnel", "add", "extra"},
		{"schema", ""},
		{"schema", "--bogus"},
	}

	for _, baseArgs := range rejected {
		enMsg, zhMsg := "", ""
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)

			// Text mode with forced color
			t.Setenv("CLICOLOR_FORCE", "1")
			out, diag, code := invoke(baseArgs...)
			plainDiag := ui.StripANSI(diag)
			if code != 2 || out != "" || plainDiag == "" || !strings.Contains(plainDiag, ui.SymbolError) {
				t.Fatalf("rejected text (%s %v): code=%d out=%q diag=%q", lang, baseArgs, code, out, diag)
			}

			// JSON mode via --json, --output json, SSHC_OUTPUT=json
			jsonVariants := []struct {
				env  string
				args []string
			}{
				{"", append([]string{"--json", "--color=always"}, baseArgs...)},
				{"", append([]string{"--output", "json", "--color=always"}, baseArgs...)},
				{"json", baseArgs},
			}
			for _, jv := range jsonVariants {
				t.Setenv("SSHC_OUTPUT", jv.env)
				jOut, jDiag, jCode := invoke(jv.args...)
				if jCode != 2 || jDiag != "" || strings.Contains(jOut, "\x1b") {
					t.Fatalf("rejected json (%s %v env=%q): code=%d out=%q diag=%q", lang, jv.args, jv.env, jCode, jOut, jDiag)
				}
				var env schema.Envelope[struct{}]
				if err := json.Unmarshal([]byte(jOut), &env); err != nil {
					t.Fatalf("rejected json decode (%s %v): %v (%q)", lang, jv.args, err, jOut)
				}
				if env.Schema != "sshc/v1" || env.Command != "schema" || env.OK || env.Data != nil ||
					env.Error == nil || env.Error.Code != "invalid_usage" || env.Error.Message == "" || env.Warnings == nil {
					t.Fatalf("rejected json envelope (%s %v): %+v", lang, jv.args, env)
				}
				if lang == "en" {
					enMsg = env.Error.Message
				} else {
					zhMsg = env.Error.Message
				}
			}
			t.Setenv("SSHC_OUTPUT", "")
		}
		if enMsg == zhMsg {
			t.Fatalf("rejected error message not localized for %v: %q", baseArgs, enMsg)
		}
	}
}

func TestSchemaCrossPlatformReadOnlyAndHelp(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))

	// Empty HOME without ssh: zero files/directories created.
	for _, args := range [][]string{
		{"schema"},
		{"schema", "ls"},
		{"schema", "knock", "set"},
		{"schema", "--help"},
		{"help", "schema"},
		{"help", "schema", "--json"},
	} {
		if _, diag, code := invoke(args...); code != 0 || diag != "" {
			t.Fatalf("%v on empty home: code=%d diag=%q", args, code, diag)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("schema commands modified empty home: entries=%v err=%v", entries, err)
	}

	// Bilingual help (text & JSON) and schema validation of `sshc help schema --json`.
	helpSchemaRaw, diag, code := invoke("schema", "help")
	if code != 0 || diag != "" {
		t.Fatalf("schema help: code=%d diag=%q", code, diag)
	}
	helpValidator := compileDraft202012(t, "https://sshc.test/schema/help.json", []byte(helpSchemaRaw))

	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Output JSON Schema for command --json responses"},
		{"zh-CN", "输出各命令 --json 结果的 JSON Schema"},
	} {
		t.Setenv("SSHC_LANG", tc.lang)
		t.Setenv("NO_COLOR", "1")
		out1, diag1, code1 := invoke("schema", "--help")
		out2, diag2, code2 := invoke("help", "schema")
		if code1 != 0 || diag1 != "" || code2 != 0 || diag2 != "" || out1 != out2 || !strings.Contains(out1, tc.want) || strings.Contains(out1, "\x1b") {
			t.Fatalf("schema help (%s): code=(%d,%d) diag=(%q,%q) out1=%q out2=%q", tc.lang, code1, code2, diag1, diag2, out1, out2)
		}
		jOut, jDiag, jCode := invoke("help", "schema", "--json", "--color=always")
		if jCode != 0 || jDiag != "" {
			t.Fatalf("help schema --json (%s): code=%d diag=%q out=%q", tc.lang, jCode, jDiag, jOut)
		}
		validateAgainstSchema(t, "help schema --json ("+tc.lang+")", helpValidator, []byte(jOut))
	}

	// Read-only BOM + CRLF + symlink ~/.ssh/config remains untouched byte-for-byte.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sshDir, "target-config")
	raw := []byte("\xef\xbb\xbfHost demo\r\n    HostName 10.0.0.1\r\n")
	if err := os.WriteFile(target, raw, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o600) })
	cfgPath := filepath.Join(sshDir, "config")
	linked := false
	if err := os.Symlink(target, cfgPath); err == nil {
		linked = true
	} else if runtime.GOOS == "windows" {
		if err := os.WriteFile(cfgPath, raw, 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cfgPath, 0o600) })
	} else {
		t.Fatal(err)
	}

	_, _, _ = invoke("schema")
	_, _, _ = invoke("schema", "ls")
	_, _, _ = invoke("schema", "connect")

	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("target config modified: err=%v", err)
	}
	if linked {
		if linkTarget, err := os.Readlink(cfgPath); err != nil || linkTarget != target {
			t.Fatalf("symlink modified: %q %v", linkTarget, err)
		}
	}
}

func TestSchemaConfigWarningsIsolation(t *testing.T) {
	home := isolateCleanEnv(t)
	writeConfigTOML(t, home, "color = \"purple\"\nfuture_opt = 1\n")

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		t.Setenv("CLICOLOR_FORCE", "1")

		// Success paths keep stdout pure raw JSON Schema and route config warnings to stderr.
		for _, args := range [][]string{
			{"schema"},
			{"schema", "ls"},
			{"schema", "ls", "--json", "--color=always"},
			{"schema", "--output", "json", "--color=always"},
		} {
			out, diag, code := invoke(args...)
			if code != 0 || strings.Contains(out, "\x1b") {
				t.Fatalf("%s %v: code=%d diag=%q", lang, args, code, diag)
			}
			if !json.Valid([]byte(out)) {
				t.Fatalf("%s %v stdout is not valid JSON: %q", lang, args, out)
			}
			plainDiag := ui.StripANSI(diag)
			if !strings.Contains(plainDiag, "color") || !strings.Contains(plainDiag, "future_opt") {
				t.Fatalf("%s %v missing config warnings on stderr: %q", lang, args, diag)
			}
			if slices.Contains(args, "--json") || slices.Contains(args, "json") {
				if strings.Contains(diag, "\x1b") {
					t.Fatalf("%s %v stderr leaked ANSI in JSON mode: %q", lang, args, diag)
				}
			}
		}

		// Error paths in JSON mode merge config warnings into top-level envelope `warnings` with empty stderr.
		for _, tc := range []struct {
			args     []string
			wantCode string
		}{
			{[]string{"schema", "connect", "--json", "--color=always"}, "invalid_usage"},
			{[]string{"schema", "--schema", "v2", "--json", "--color=always"}, "invalid_value"},
		} {
			out, diag, code := invoke(tc.args...)
			if code != 2 || diag != "" || strings.Contains(out, "\x1b") {
				t.Fatalf("%s %v: code=%d out=%q diag=%q", lang, tc.args, code, out, diag)
			}
			var env schema.Envelope[struct{}]
			if err := json.Unmarshal([]byte(out), &env); err != nil {
				t.Fatalf("%s %v invalid JSON: %v (%q)", lang, tc.args, err, out)
			}
			if env.Schema != "sshc/v1" || env.Command != "schema" || env.OK || env.Data != nil ||
				env.Error == nil || env.Error.Code != tc.wantCode {
				t.Fatalf("%s %v unexpected error envelope: %+v", lang, tc.args, env)
			}
			var hasColor, hasFuture bool
			for _, w := range env.Warnings {
				if w.Code == "invalid_value" && strings.Contains(w.Message, "color") {
					hasColor = true
				}
				if w.Code == "unknown_key" && strings.Contains(w.Message, "future_opt") {
					hasFuture = true
				}
			}
			if !hasColor || !hasFuture {
				t.Fatalf("%s %v missing merged config warnings in envelope: %+v", lang, tc.args, env.Warnings)
			}
		}
	}
}

func TestSchemaCompletenessMatchesCommandTree(t *testing.T) {
	home := isolateCleanEnv(t)
	var capturedRoot *cobra.Command
	var out, diag bytes.Buffer
	code := runWithConfig([]string{"version"}, &out, &diag, runConfig{
		getenv:        mapEnv(map[string]string{"SSHC_LANG": "en"}),
		userHomeDir:   func() (string, error) { return home, nil },
		onCommandTree: func(root *cobra.Command) { capturedRoot = root },
	})
	if code != 0 || capturedRoot == nil {
		t.Fatalf("failed to capture root command tree: code=%d diag=%q", code, diag.String())
	}

	// Explicit allowlists for commands in the Cobra tree that intentionally have no JSON schema.
	nonJSONVisible := map[string]bool{
		"connect": true,
		"schema":  true,
		"tunnel":  true,
	}
	hiddenInternal := map[string]bool{
		"proxy":            true,
		"__askpass":        true,
		"__update-check":   true,
		"__complete":       true,
		"__completeNoDesc": true,
	}
	actionlessGroups := map[string]bool{
		"agent":    true,
		"askpass":  true,
		"backup":   true,
		"import":   true,
		"include":  true,
		"key":      true,
		"known":    true,
		"pass":     true,
		"template": true,
	}

	seenAllowlisted := map[string]bool{}
	var jsonCapable []string

	var walk func(cmd *cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, child := range cmd.Commands() {
			label := strings.TrimPrefix(child.CommandPath(), "sshc ")
			switch {
			case hiddenInternal[label]:
				if !child.Hidden {
					t.Errorf("command %q in hiddenInternal allowlist is not hidden", label)
				}
				seenAllowlisted[label] = true
			case child.Hidden:
				// Any other hidden command (e.g. Cobra's disabled default help placeholder with empty Use).
				if label != "" && label != "sshc" {
					t.Errorf("unexpected hidden command %q not accounted for in allowlist", label)
				}
			case nonJSONVisible[label]:
				seenAllowlisted[label] = true
			case actionlessGroups[label]:
				if len(child.Commands()) == 0 {
					t.Errorf("command %q in actionlessGroups allowlist has no subcommands", label)
				}
				seenAllowlisted[label] = true
			default:
				if child.Run == nil && child.RunE == nil {
					t.Errorf("command %q has no Run/RunE and is not in actionlessGroups allowlist", label)
				} else {
					jsonCapable = append(jsonCapable, label)
				}
			}
			walk(child)
		}
	}
	walk(capturedRoot)

	// Verify no allowlist entry is stale.
	for name := range nonJSONVisible {
		if !seenAllowlisted[name] {
			t.Errorf("stale nonJSONVisible allowlist entry %q", name)
		}
	}
	for name := range actionlessGroups {
		if !seenAllowlisted[name] {
			t.Errorf("stale actionlessGroups allowlist entry %q", name)
		}
	}
	if !seenAllowlisted["proxy"] {
		t.Errorf("expected hidden command %q in live Cobra tree", "proxy")
	}

	sort.Strings(jsonCapable)
	registryNames, err := schema.Names(schema.VersionV1)
	if err != nil {
		t.Fatalf("schema.Names: %v", err)
	}
	if !slices.Equal(jsonCapable, registryNames) {
		t.Fatalf("JSON-capable command tree does not match embedded v1 schema registry!\ncommand tree (%d): %v\nschema registry (%d): %v",
			len(jsonCapable), jsonCapable, len(registryNames), registryNames)
	}

	// Also verify live CLI `sshc schema` output has the exact same command set.
	rawAll, sDiag, sCode := invoke("schema")
	if sCode != 0 || sDiag != "" {
		t.Fatalf("sshc schema: code=%d diag=%q", sCode, sDiag)
	}
	var allMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawAll), &allMap); err != nil {
		t.Fatalf("sshc schema invalid JSON: %v", err)
	}
	cliNames := make([]string, 0, len(allMap))
	for k := range allMap {
		cliNames = append(cliNames, k)
	}
	sort.Strings(cliNames)
	if !slices.Equal(jsonCapable, cliNames) {
		t.Fatalf("live `sshc schema` keys mismatch command tree:\ntree: %v\ncli:  %v", jsonCapable, cliNames)
	}
}

func TestSchemaDocumentsLoadableByDraft202012Validator(t *testing.T) {
	isolateCleanEnv(t)

	rawAll, diag, code := invoke("schema")
	if code != 0 || diag != "" {
		t.Fatalf("sshc schema: code=%d diag=%q", code, diag)
	}
	var allMap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rawAll), &allMap); err != nil {
		t.Fatalf("unmarshal sshc schema: %v", err)
	}

	names := make([]string, 0, len(allMap))
	for k := range allMap {
		names = append(names, k)
	}
	sort.Strings(names)

	var refErrDef, refWarnDef any
	for _, name := range names {
		rawSingle, sDiag, sCode := invoke(append([]string{"schema"}, strings.Fields(name)...)...)
		if sCode != 0 || sDiag != "" {
			t.Fatalf("sshc schema %s: code=%d diag=%q", name, sCode, sDiag)
		}
		uri := fmt.Sprintf("https://sshc.test/cli-schemas/v1/%s.json", strings.ReplaceAll(name, " ", "_"))
		sch := compileDraft202012(t, uri, []byte(rawSingle))

		var doc map[string]any
		if err := json.Unmarshal([]byte(rawSingle), &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if doc["$schema"] != schema.Draft202012 {
			t.Errorf("%s: $schema = %v, want %q", name, doc["$schema"], schema.Draft202012)
		}
		defs, ok := doc["$defs"].(map[string]any)
		if !ok || defs["error"] == nil || defs["warning"] == nil {
			t.Fatalf("%s: missing shared $defs.error or $defs.warning", name)
		}
		if refErrDef == nil {
			refErrDef = defs["error"]
			refWarnDef = defs["warning"]
		} else {
			if !reflect.DeepEqual(defs["error"], refErrDef) {
				t.Errorf("%s: $defs.error differs from shared definition", name)
			}
			if !reflect.DeepEqual(defs["warning"], refWarnDef) {
				t.Errorf("%s: $defs.warning differs from shared definition", name)
			}
		}
		assertAdditionalPropertiesTrueRecursive(t, name, doc)

		// Forward-compatibility: error envelope with unknown extra fields must validate.
		forwardErr := fmt.Sprintf(
			`{"schema":"sshc/v1","command":%q,"ok":false,"data":null,"error":{"code":"invalid_usage","message":"bad","future_err_field":1},"warnings":[{"code":"w1","message":"m1","future_warn_field":true}],"future_top_field":"ok"}`,
			name,
		)
		validateAgainstSchema(t, name+" forward-compat error", sch, []byte(forwardErr))

		// Negative checks: invalid envelopes must be rejected.
		for _, bad := range []struct {
			desc string
			body string
		}{
			{"ok_true_null_data", fmt.Sprintf(`{"schema":"sshc/v1","command":%q,"ok":true,"data":null,"warnings":[]}`, name)},
			{"legacy_string_warnings", fmt.Sprintf(`{"schema":"sshc/v1","command":%q,"ok":false,"data":null,"error":{"code":"x","message":"y"},"warnings":["legacy"]}`, name)},
			{"wrong_command", `{"schema":"sshc/v1","command":"not-this-command","ok":false,"data":null,"error":{"code":"x","message":"y"},"warnings":[]}`},
			{"missing_schema", fmt.Sprintf(`{"command":%q,"ok":false,"data":null,"error":{"code":"x","message":"y"},"warnings":[]}`, name)},
		} {
			inst, err := jsonschema.UnmarshalJSON(strings.NewReader(bad.body))
			if err != nil {
				t.Fatalf("%s/%s: bad json: %v", name, bad.desc, err)
			}
			if err := sch.Validate(inst); err == nil {
				t.Errorf("%s/%s: expected validation failure, but passed: %s", name, bad.desc, bad.body)
			}
		}
	}
}

func TestAllCommandsRealJSONOutputsMatchSchema(t *testing.T) {
	// Step 1: Compile every command's schema directly from `sshc schema <cmd>`.
	allNames, err := schema.Names(schema.VersionV1)
	if err != nil {
		t.Fatalf("schema.Names: %v", err)
	}
	compiled := make(map[string]*jsonschema.Schema, len(allNames))
	{
		isolateCleanEnv(t)
		for _, name := range allNames {
			raw, diag, code := invoke(append([]string{"schema"}, strings.Fields(name)...)...)
			if code != 0 || diag != "" {
				t.Fatalf("sshc schema %s failed: code=%d diag=%q", name, code, diag)
			}
			uri := fmt.Sprintf("https://sshc.test/live/v1/%s.json", strings.ReplaceAll(name, " ", "_"))
			compiled[name] = compileDraft202012(t, uri, []byte(raw))
		}
	}

	coveredSuccess := make(map[string]bool, len(allNames))
	coveredError := make(map[string]bool, len(allNames))

	// Step 2: Build an isolated synthetic workspace with deterministic fixtures and hooks.
	home := isolateCleanEnv(t)
	stateDir := filepath.Join(home, "state")
	cfgDir := filepath.Join(home, "cfg")
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}

	rootCfg := filepath.Join(sshDir, "config")
	childCfg := filepath.Join(confD, "work")
	if err := os.WriteFile(rootCfg, []byte(
		"Include config.d/*\n"+
			"# sshc: tags=prod,web group=core knock=tcp:7000,udp:8000 knock-delay=5ms\n"+
			"Host web-1\n"+
			"    HostName 127.0.0.1\n"+
			"    User deploy\n"+
			"    Port 2222\n"+
			"    ProxyCommand sshc proxy %n %h %p\n"+
			"# sshc: tags=db group=core knock=keyring\n"+
			"Host db-1\n"+
			"    HostName 10.0.0.2\n"+
			"    User postgres\n"+
			"Host match-host\n"+
			"    HostName 10.0.0.9\n"+
			"Match host match-host\n"+
			"    User matched\n"+
			"Host *\n"+
			"    ServerAliveInterval 30\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(childCfg, []byte(
		"# sshc: tags=ops\n"+
			"Host bastion\n"+
			"    HostName 10.0.1.1\n"+
			"    User ops\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	knownFile := filepath.Join(sshDir, "known_hosts")
	if err := os.WriteFile(knownFile, []byte("10.0.0.2 ssh-ed25519 "+synthKey(11)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	two := 2
	zero := 0
	mockAgent := sshagent.ListOptions{
		TargetOS: "darwin",
		Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return "/tmp/synth-agent.sock"
			}
			return ""
		},
		ProbeEndpoint: func(path string, _ time.Duration) sshagent.ProbeOutcome {
			if strings.Contains(path, "1password") {
				return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &two}
			}
			return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &zero}
		},
	}
	mockDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	mockKnock := &knock.Options{
		Delay:        time.Millisecond,
		StepTimeout:  100 * time.Millisecond,
		WaitInterval: 5 * time.Millisecond,
		WaitTimeout:  200 * time.Millisecond,
		ResolveIP:    func(_ context.Context, _ string) (net.IP, error) { return net.ParseIP("127.0.0.1"), nil },
		DialContext:  mockDial,
		SendUDP:      func(_ context.Context, _ string) error { return nil },
	}
	fakeGen := func(_ context.Context, args []string, _ bool, _ io.Reader, _ io.Writer) ([]byte, error) {
		var outPath string
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-f" {
				outPath = args[i+1]
				break
			}
		}
		if err := os.WriteFile(outPath, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(outPath+".pub", []byte("ssh-ed25519 "+synthKey(42)+" dev@synth\n"), 0o644); err != nil {
			return nil, err
		}
		return nil, nil
	}
	copyStep := 0
	fakeSSH := func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
		copyStep++
		if copyStep%2 == 1 {
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		}
		return nil, nil, nil
	}
	fakeKeyscan := func(_ context.Context, _ []string) ([]byte, []byte, error) {
		return []byte("10.0.0.2 ssh-ed25519 " + synthKey(77) + "\n"), nil, nil
	}

	runJSON := func(cmdName string, expectOK bool, extraEnv map[string]string, customRC func(*runConfig), args ...string) {
		t.Helper()
		sch, ok := compiled[cmdName]
		if !ok {
			t.Fatalf("no compiled schema for %q", cmdName)
		}
		envMap := map[string]string{
			"HOME":            home,
			"USERPROFILE":     home,
			"PATH":            home, // ensure no accidental external ssh invocation
			"XDG_CONFIG_HOME": cfgDir,
			"XDG_STATE_HOME":  stateDir,
			"SSHC_LANG":       "en",
		}
		for k, v := range extraEnv {
			envMap[k] = v
		}
		rc := runConfig{
			stdin:         strings.NewReader(""),
			getenv:        mapEnv(envMap),
			userHomeDir:   func() (string, error) { return home, nil },
			streamOpts:    ui.StreamOptions{Prober: nonTTY, GOOS: "linux"},
			checkDial:     mockDial,
			knockOpts:     mockKnock,
			runKeyscan:    fakeKeyscan,
			keyHooks:      keyHooks{runKeygen: fakeGen, runSSH: fakeSSH},
			agentListOpts: mockAgent,
			lookPath:      func(string) (string, error) { return "", errors.New("not found") },
		}
		if customRC != nil {
			customRC(&rc)
		}
		var stdout, stderr bytes.Buffer
		code := runWithConfig(args, &stdout, &stderr, rc)
		if expectOK && code != 0 {
			t.Fatalf("%s (%v): expected exit 0, got %d; out=%q err=%q", cmdName, args, code, stdout.String(), stderr.String())
		}
		if !expectOK && code == 0 {
			t.Fatalf("%s (%v): expected non-zero exit, got 0; out=%q err=%q", cmdName, args, stdout.String(), stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s (%v): expected empty stderr in JSON mode, got %q", cmdName, args, stderr.String())
		}
		validateAgainstSchema(t, fmt.Sprintf("%s (%v)", cmdName, args), sch, stdout.Bytes())
		if expectOK {
			coveredSuccess[cmdName] = true
		} else {
			coveredError[cmdName] = true
		}
	}

	// Set process XDG_STATE_HOME/XDG_CONFIG_HOME so hosts.UndoPlan / backups stay inside stateDir.
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)

	// --- Read-only & informational commands ---
	runJSON("undo", false, nil, nil, "undo", "--json") // nothing_to_undo before any writes
	runJSON("version", true, nil, nil, "version", "--json")
	runJSON("version", true, nil, nil, "--version", "--json")
	runJSON("version", false, nil, nil, "version", "extra", "--json")

	verSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0","draft":false,"prerelease":false}`)
	}))
	defer verSrv.Close()
	runJSON("version", true, nil, func(rc *runConfig) {
		rc.version = mustTestVer(t, "1.0.0")
		rc.versionCheckOpts = &version.CheckOptions{EndpointURL: verSrv.URL}
	}, "version", "--check", "--json")
	runJSON("version", true, nil, func(rc *runConfig) {
		rc.version = mustTestVer(t, "1.2.0")
		rc.versionCheckOpts = &version.CheckOptions{EndpointURL: verSrv.URL}
	}, "version", "--check", "--json")
	runJSON("version", true, nil, func(rc *runConfig) {
		rc.version = mustTestVer(t, "0.0.0-dev")
		rc.versionCheckOpts = &version.CheckOptions{EndpointURL: verSrv.URL}
	}, "version", "--check", "--json")
	runJSON("version", false, nil, func(rc *runConfig) {
		rc.version = mustTestVer(t, "1.0.0")
		rc.versionCheckOpts = &version.CheckOptions{EndpointURL: verSrv.URL + "/bad"}
	}, "version", "--check", "--json")
	runJSON("version", false, nil, func(rc *runConfig) {
		rc.version = mustTestVer(t, "1.0.0")
		rc.versionCheckOpts = &version.CheckOptions{
			EndpointURL: verSrv.URL,
			HTTPClient: &http.Client{
				Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
					return nil, errors.New("network unreachable")
				}),
			},
		}
	}, "version", "--check", "--json")

	runJSON("help", true, nil, nil, "help", "--json")
	runJSON("help", true, nil, nil, "--json")
	runJSON("help", true, nil, nil, "help", "ls", "--json")
	runJSON("help", true, nil, nil, "ls", "--help", "--json")
	runJSON("help", true, nil, nil, "help", "meta", "--json")
	runJSON("help", false, nil, nil, "help", "nonexistent-topic", "--json")

	runJSON("completion", true, nil, nil, "completion", "bash", "--json")
	runJSON("completion", true, nil, nil, "completion", "fish", "--json")
	runJSON("completion", false, nil, nil, "completion", "foo", "--json")

	manDir := filepath.Join(home, "man-out")
	runJSON("man", true, nil, nil, "man", "--dir", manDir, "--dry-run", "--json")
	runJSON("man", true, nil, nil, "man", "--dir", manDir, "--json")
	runJSON("man", false, nil, nil, "man", "--json")

	runJSON("settings", true, nil, nil, "settings", "--json")
	runJSON("settings", false, nil, nil, "settings", "extra", "--json")

	runJSON("settings set", true, nil, nil, "settings", "set", "color", "never", "--dry-run", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "color", "never", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "verify_write", "false", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "allow_exec", "true", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "lang", "zh-CN", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "output", "json", "--dry-run", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "output", "json", "--json")
	runJSON("settings set", true, nil, nil, "settings", "set", "update_check", "false", "--json")
	// With output = "json" active in config.toml, commands omit --json and still validate against their JSON schemas.
	runJSON("settings", true, nil, nil, "settings")
	runJSON("ls", true, nil, nil, "ls")
	runJSON("settings set", false, nil, nil, "settings", "set", "color", "purple", "--json")
	runJSON("settings set", false, nil, nil, "settings", "set", "verify_write", "yes", "--json")
	runJSON("settings set", false, nil, nil, "settings", "set", "lang", "fr", "--json")
	runJSON("settings set", false, nil, nil, "settings", "set", "output", "xml", "--json")
	runJSON("settings set", false, nil, nil, "settings", "set", "update_check", "yes", "--json")

	runJSON("settings unset", true, nil, nil, "settings", "unset", "output")
	runJSON("settings unset", true, nil, nil, "settings", "unset", "color", "--dry-run", "--json")
	runJSON("settings unset", true, nil, nil, "settings", "unset", "color", "--json")
	runJSON("settings unset", true, nil, nil, "settings", "unset", "verify_write", "--json")
	runJSON("settings unset", true, nil, nil, "settings", "unset", "allow_exec", "--json")
	runJSON("settings unset", true, nil, nil, "settings", "unset", "lang", "--json")
	runJSON("settings unset", true, nil, nil, "settings", "unset", "update_check", "--json")
	runJSON("settings unset", false, nil, nil, "settings", "unset", "unknown_key", "--json")

	// Doctor: clean (exit 0), with findings (exit 1, ok: true), and error (exit 2, ok: false).
	runJSON("doctor", true, nil, func(rc *runConfig) {
		rc.auditPermissions = func(string, []string, string) []safewrite.PermissionIssue { return nil }
		rc.detectSSHVersion = func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 9, Minor: 8}, true
		}
		rc.lookPath = func(string) (string, error) { return "/usr/local/bin/sshc", nil }
	}, "doctor", "--json")
	runJSON("doctor", false, nil, func(rc *runConfig) {
		rc.auditPermissions = func(string, []string, string) []safewrite.PermissionIssue { return nil }
		rc.detectSSHVersion = func(context.Context) (hosts.OpenSSHVersion, bool) {
			return hosts.OpenSSHVersion{Major: 9, Minor: 8}, true
		}
	}, "doctor", "--json") // exit 1 with findings (ok: true) still matches doctor schema
	runJSON("doctor", false, nil, nil, "doctor", "extra", "--json")

	runJSON("ls", true, nil, nil, "ls", "--json")
	runJSON("ls", true, nil, nil, "ls", "--all", "--json")
	runJSON("ls", false, nil, nil, "ls", "--tag", "", "--json")

	runJSON("export", true, nil, nil, "export", "--json")
	runJSON("export", true, nil, nil, "export", "--tag", "prod", "--output", "json")
	runJSON("export", false, nil, nil, "export", "--tag", "", "--json")

	runJSON("show", true, nil, nil, "show", "web-1", "--json")
	runJSON("show", true, nil, nil, "show", "db-1", "--json")
	runJSON("show", true, nil, nil, "show", "web-1", "--no-effective", "--json")
	runJSON("show", true, nil, nil, "show", "db-1", "--no-effective", "--json")
	runJSON("show", false, nil, nil, "show", "web-1", "--no-effective", "--allow-exec", "--json")
	runJSON("show", false, nil, nil, "show", "missing-host", "--json")

	runJSON("tags", true, nil, nil, "tags", "--json")
	runJSON("tags", false, nil, nil, "tags", "extra", "--json")

	runJSON("files", true, nil, nil, "files", "--json")
	runJSON("files", false, nil, nil, "files", "extra", "--json")

	runJSON("cmd", true, nil, nil, "cmd", "web-1", "--json")
	runJSON("cmd", true, nil, nil, "cmd", "match-host", "--expand", "--json")
	runJSON("cmd", false, nil, nil, "cmd", "missing-host", "--json")

	withFakeCodeOK := func(rc *runConfig) {
		rc.lookPath = func(bin string) (string, error) {
			if bin == "code" || bin == "code.cmd" || bin == "code.exe" {
				return "/usr/bin/code", nil
			}
			return "", exec.ErrNotFound
		}
		rc.launchCode = func(connect.CodePlan) error { return nil }
	}
	runJSON("code", true, nil, withFakeCodeOK, "code", "web-1", "--json")
	runJSON("code", true, nil, withFakeCodeOK, "code", "web-1", "/srv/app", "--output", "json")
	runJSON("code", true, nil, withFakeCodeOK, "--config", rootCfg, "code", "web-1", "--json")
	runJSON("code", false, nil, func(rc *runConfig) {
		rc.lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	}, "code", "web-1", "--json") // code_not_found (127)
	runJSON("code", false, nil, withFakeCodeOK, "code", "missing-host", "--json") // host_not_found (1)
	runJSON("code", false, nil, func(rc *runConfig) {
		withFakeCodeOK(rc)
		rc.launchCode = func(connect.CodePlan) error {
			return &connect.Failure{Code: "launch_failed", Detail: "mock failure"}
		}
	}, "code", "web-1", "--json") // launch_failed (1)

	runJSON("check", true, nil, nil, "check", "web-1", "--json")
	runJSON("check", false, nil, nil, "check", "missing-host", "--json")

	// Exec: success (exit 0), partial failure with full data (exit 1), all unreachable with full data (exit 10),
	// and pre-execution errors with data=null (confirmation_required / no_hosts_matched / invalid_usage).
	execHelperExe, exeErr := os.Executable()
	if exeErr != nil {
		t.Fatalf("os.Executable: %v", exeErr)
	}
	withExecHelper := func(mode string) func(*runConfig) {
		return func(rc *runConfig) {
			rc.lookPath = func(bin string) (string, error) {
				if bin == "ssh" {
					return execHelperExe, nil
				}
				return "", exec.ErrNotFound
			}
			rc.execBaseEnv = append(os.Environ(), "SSHC_CLI_EXEC_HELPER=1", "EXEC_HELPER_MODE="+mode)
			rc.execBuildCommand = func(ctx context.Context, path string, args, env []string) *exec.Cmd {
				full := append([]string{"-test.run=^TestExecHelperSSH$", "--"}, args...)
				cmd := exec.CommandContext(ctx, path, full...)
				cmd.Env = env
				return cmd
			}
		}
	}
	runJSON("exec", true, nil, withExecHelper("all_ok"), "exec", "web-1", "--json", "--", "hostname")
	runJSON("exec", false, nil, withExecHelper("three_one_unreachable"), "exec", "web-1", "db-1", "bastion", "--yes", "--json", "--", "uname", "-a")
	runJSON("exec", false, nil, withExecHelper("all_unreachable"), "exec", "web-1", "db-1", "--yes", "--json", "--", "hostname")
	runJSON("exec", false, nil, nil, "exec", "web-1", "db-1", "--json", "--", "hostname")        // confirmation_required (data=null)
	runJSON("exec", false, nil, nil, "exec", "--tag", "no-such-tag", "--json", "--", "hostname") // no_hosts_matched (data=null)

	// --- Edit & metadata commands ---
	runJSON("add", true, nil, nil, "add", "app-1", "--hostname", "10.0.2.1", "--user", "ubuntu", "--port", "22", "--tag", "staging", "--group", "app", "--dry-run", "--json")
	runJSON("add", true, nil, nil, "add", "app-1", "--hostname", "10.0.2.1", "--user", "ubuntu", "--port", "22", "--tag", "staging", "--group", "app", "--json")
	runJSON("add", false, nil, nil, "add", "app-1", "--json")

	runJSON("set", true, nil, nil, "set", "app-1", "Port", "2202", "--dry-run", "--json")
	runJSON("set", true, nil, nil, "set", "app-1", "Port", "2202", "--json")
	runJSON("set", false, nil, nil, "set", "app-1", "Port", "not-a-port", "--json")
	runJSON("set", false, nil, func(rc *runConfig) {
		rc.verifyLookPath = func(string) (string, error) { return "/usr/bin/ssh", nil }
		rc.verifyRunSSH = func(_ context.Context, _ string, _ []string) ([]byte, error) {
			return []byte(rootCfg + " line 12: Bad port 'abc'.\n"), errors.New("exit status 255")
		}
	}, "set", "app-1", "Port", "abc", "--force", "--json")

	runJSON("unset", true, nil, nil, "unset", "app-1", "Port", "--dry-run", "--json")
	runJSON("unset", true, nil, nil, "unset", "app-1", "Port", "--json")
	runJSON("unset", false, nil, nil, "unset", "missing-host", "Port", "--json")

	runJSON("tag", true, nil, nil, "tag", "app-1", "--json")
	runJSON("tag", true, nil, nil, "tag", "app-1", "--add", "canary", "--dry-run", "--json")
	runJSON("tag", true, nil, nil, "tag", "app-1", "--add", "canary", "--json")
	runJSON("tag", false, nil, nil, "tag", "missing-host", "--json")

	runJSON("group", true, nil, nil, "group", "app-1", "backend", "--dry-run", "--json")
	runJSON("group", true, nil, nil, "group", "app-1", "backend", "--json")
	runJSON("group", true, nil, nil, "group", "app-1", "--unset", "--json")
	runJSON("group", false, nil, nil, "group", "missing-host", "backend", "--json")

	runJSON("cp", true, nil, nil, "cp", "app-1", "app-2", "--hostname", "10.0.2.2", "--dry-run", "--json")
	runJSON("cp", true, nil, nil, "cp", "app-1", "app-2", "--hostname", "10.0.2.2", "--json")
	runJSON("cp", false, nil, nil, "cp", "missing-host", "app-3", "--json")

	runJSON("rename", true, nil, nil, "rename", "app-2", "app-renamed", "--dry-run", "--json")
	runJSON("rename", true, nil, nil, "rename", "app-2", "app-renamed", "--json")
	runJSON("rename", false, nil, nil, "rename", "missing-host", "app-3", "--json")

	runJSON("mv", true, nil, nil, "mv", "app-renamed", "--file", childCfg, "--dry-run", "--json")
	runJSON("mv", true, nil, nil, "mv", "app-renamed", "--file", childCfg, "--json")
	runJSON("mv", false, nil, nil, "mv", "missing-host", "--file", childCfg, "--json")

	// Undo: 2-file mv undo (dry-run + commit), then single-file rename undo.
	runJSON("undo", true, nil, nil, "undo", "--dry-run", "--json")
	runJSON("undo", true, nil, nil, "undo", "--json")
	runJSON("undo", true, nil, nil, "undo", "--json")

	runJSON("rm", true, nil, nil, "rm", "app-2", "--dry-run", "--json")
	runJSON("rm", false, nil, nil, "rm", "app-2", "--json") // confirmation_required
	runJSON("rm", true, nil, nil, "rm", "app-2", "--yes", "--json")

	// Include add + undo (exercises nullable `alias: null` on undo!).
	runJSON("include add", true, nil, nil, "include", "add", "extra.d/*.conf", "--dry-run", "--json")
	runJSON("include add", true, nil, nil, "include", "add", "extra.d/*.conf", "--json")
	runJSON("include add", false, nil, nil, "include", "add", "--json")
	runJSON("undo", true, nil, nil, "undo", "--json")

	// Import json: dry-run, add, skip-all, overwrite, and invalid JSON error.
	importFile := filepath.Join(home, "import-hosts.json")
	if err := os.WriteFile(importFile, []byte(`[{"alias":"imp-1","hostname":"10.9.1.1","user":"ops","port":2222,"meta":{"tags":["imported"],"group":"team"}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	runJSON("import json", true, nil, nil, "import", "json", importFile, "--dry-run", "--json")
	runJSON("import json", true, nil, nil, "import", "json", importFile, "--json")
	runJSON("import json", true, nil, nil, "import", "json", importFile, "--json") // all skipped, changed: false
	if err := os.WriteFile(importFile, []byte(`[{"alias":"imp-1","hostname":"10.9.1.9","user":"ops","port":2222}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	runJSON("import json", true, nil, nil, "import", "json", importFile, "--overwrite", "--json")
	runJSON("import json", false, nil, nil, "import", "json", filepath.Join(home, "no-such-import.json"), "--json")
	runJSON("undo", true, nil, nil, "undo", "--json")
	runJSON("undo", true, nil, nil, "undo", "--json")

	// --- Knock commands ---
	runJSON("knock", true, nil, nil, "knock", "web-1", "--json")
	runJSON("knock", false, nil, nil, "knock", "app-1", "--json") // knock_not_set

	runJSON("knock set", true, nil, nil, "knock", "set", "app-1", "tcp:7001", "udp:8001", "--dry-run", "--json")
	runJSON("knock set", true, nil, nil, "knock", "set", "app-1", "tcp:7001", "udp:8001", "--json")
	runJSON("knock set", false, nil, nil, "knock", "set", "missing-host", "tcp:7001", "--json")

	runJSON("knock unset", true, nil, nil, "knock", "unset", "app-1", "--dry-run", "--json")
	runJSON("knock unset", true, nil, nil, "knock", "unset", "app-1", "--json")
	runJSON("knock unset", false, nil, nil, "knock", "unset", "app-1", "--json")

	// --- Known hosts commands ---
	runJSON("known ls", true, nil, nil, "known", "ls", "--json")
	runJSON("known ls", false, nil, nil, "known", "ls", "a", "b", "--json")

	runJSON("known scan", true, nil, nil, "known", "scan", "db-1", "--dry-run", "--json")
	runJSON("known scan", false, nil, nil, "known", "scan", "db-1", "--json") // confirmation_required
	runJSON("known scan", true, nil, nil, "known", "scan", "db-1", "--yes", "--json")
	runJSON("known scan", false, nil, nil, "known", "scan", "missing-host", "--yes", "--json")

	runJSON("known rm", true, nil, nil, "known", "rm", "db-1", "--dry-run", "--json")
	runJSON("known rm", false, nil, nil, "known", "rm", "db-1", "--json") // confirmation_required
	runJSON("known rm", true, nil, nil, "known", "rm", "db-1", "--yes", "--json")
	runJSON("known rm", false, nil, nil, "known", "rm", "missing-host", "--yes", "--json")

	// --- SSH key commands ---
	runJSON("key ls", true, nil, nil, "key", "ls", "--json")
	runJSON("key ls", false, nil, nil, "key", "ls", "extra", "--json")

	runJSON("key gen", true, nil, nil, "key", "gen", "app-1", "--no-passphrase", "--dry-run", "--json")
	runJSON("key gen", true, nil, nil, "key", "gen", "app-1", "--no-passphrase", "--json")
	runJSON("key gen", false, nil, nil, "key", "gen", "app-1", "--json") // tty_required

	runJSON("key copy", true, nil, nil, "key", "copy", "app-1", "--dry-run", "--json")
	runJSON("key copy", true, nil, nil, "key", "copy", "app-1", "--json")
	runJSON("key copy", true, nil, nil, "key", "copy", "app-1", "--bind", "--dry-run", "--json")
	runJSON("key copy", true, nil, nil, "key", "copy", "app-1", "--bind", "--json")
	runJSON("key copy", true, nil, nil, "key", "copy", "alice@10.0.9.9", "-p", "2222", "--key", filepath.Join(sshDir, "id_app-1.pub"), "--json")
	runJSON("key copy", true, nil, nil, "key", "copy", "--tag", "prod", "--key", filepath.Join(sshDir, "id_app-1.pub"), "--dry-run", "--json")
	runJSON("key copy", true, nil, nil, "key", "copy", "--tag", "prod", "--key", filepath.Join(sshDir, "id_app-1.pub"), "--json")
	runJSON("key copy", false, nil, func(rc *runConfig) {
		rc.keyHooks.runSSH = func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			if slices.Contains(args, "web-1") {
				return nil, []byte("ssh: connect to host 10.0.0.1 port 22: Connection refused"), errors.New("exit status 255")
			}
			if slices.Contains(args, "true") {
				return nil, nil, nil
			}
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		}
	}, "key", "copy", "--tag", "prod", "--key", filepath.Join(sshDir, "id_app-1.pub"), "--json") // partial failure: exit 1, ok: true
	runJSON("key copy", false, nil, func(rc *runConfig) {
		rc.keyHooks.runSSH = func(_ context.Context, _ []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			return nil, []byte("ssh: connect to host 10.0.0.1 port 22: Connection timed out"), errors.New("exit status 255")
		}
	}, "key", "copy", "app-1", "--json") // unreachable: exit 10, ok: false
	runJSON("key copy", false, nil, nil, "key", "copy", "missing-host", "--json")

	runJSON("key revoke", true, nil, nil, "key", "revoke", "app-1", "--dry-run", "--json")
	runJSON("key revoke", true, nil, func(rc *runConfig) {
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
		}
	}, "key", "revoke", "app-1", "--yes", "--json")
	runJSON("key revoke", true, nil, func(rc *runConfig) {
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		}
	}, "key", "revoke", "app-1", "--yes", "--json")
	runJSON("key revoke", true, nil, nil, "key", "revoke", "--tag", "nonexistent", "--json")
	runJSON("key revoke", false, nil, func(rc *runConfig) {
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: false, Stderr: "Connection refused\n", Err: errors.New("exit 255")}
		}
	}, "key", "revoke", "app-1", "--yes", "--json")
	runJSON("key revoke", false, nil, func(rc *runConfig) {
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Aborted: true}
		}
	}, "key", "revoke", "app-1", "--yes", "--json")
	runJSON("key revoke", false, nil, nil, "key", "revoke", "app-1", "--json") // confirmation_required
	runJSON("key revoke", false, nil, nil, "key", "revoke", "missing-host", "--yes", "--json")

	rotNow := func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) }
	rotOKHooks := func(rc *runConfig) {
		rc.keyHooks.rotateNow = rotNow
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, Removed: 1}
		}
	}
	runJSON("key rotate", true, nil, rotOKHooks, "key", "rotate", "app-1", "--dry-run", "--json")
	runJSON("key rotate", true, nil, rotOKHooks, "key", "rotate", "app-1", "--no-passphrase", "--yes", "--json")
	runJSON("key rotate", true, nil, func(rc *runConfig) {
		rc.keyHooks.rotateNow = rotNow
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
		}
	}, "key", "rotate", "app-1", "--out", filepath.Join(sshDir, "id_app1_rot_abs"), "--no-passphrase", "--yes", "--json")
	runJSON("key rotate", false, nil, func(rc *runConfig) {
		rc.keyHooks.rotateNow = rotNow
		rc.keyHooks.runSSH = func(_ context.Context, args []string, _ io.Reader, _ io.Writer) ([]byte, []byte, error) {
			if slices.Contains(args, "true") {
				return nil, []byte("Permission denied (publickey).\n"), errors.New("exit status 255")
			}
			return []byte("SSHC_KEY_ADDED\n"), nil, nil
		}
	}, "key", "rotate", "app-1", "--out", filepath.Join(sshDir, "id_app1_rot_fail_login"), "--no-passphrase", "--yes", "--json")
	runJSON("key rotate", false, nil, func(rc *runConfig) {
		rc.keyHooks.rotateNow = rotNow
		rc.keyHooks.runRevokeSession = func(context.Context, []string, sshkey.RevokeTarget, bool) sshkey.RevokeSessionResult {
			return sshkey.RevokeSessionResult{ReadyReached: false, Stderr: "Connection refused\n", Err: errors.New("exit 255")}
		}
	}, "key", "rotate", "app-1", "--out", filepath.Join(sshDir, "id_app1_rot_fail_revoke"), "--no-passphrase", "--yes", "--json")
	runJSON("key rotate", false, nil, rotOKHooks, "key", "rotate", "app-1", "--no-passphrase", "--json") // confirmation_required (data=null)
	runJSON("key rotate", false, nil, rotOKHooks, "key", "rotate", "app-1", "--yes", "--json")           // tty_required (data=null)
	runJSON("key rotate", false, nil, rotOKHooks, "key", "rotate", "missing-host", "--no-passphrase", "--yes", "--json")

	// --- SSH agent commands ---
	runJSON("agent ls", true, nil, nil, "agent", "ls", "--json")
	runJSON("agent ls", false, nil, nil, "agent", "ls", "extra", "--json")

	runJSON("agent use", true, nil, nil, "agent", "use", "1password", "--host", "app-1", "--dry-run", "--json")
	runJSON("agent use", true, nil, nil, "agent", "use", "1password", "--host", "app-1", "--json")
	runJSON("agent use", false, nil, nil, "agent", "use", "1password", "--host", "missing-host", "--json")

	// --- Template commands ---
	runJSON("template save", true, nil, nil, "template", "save", "web-tpl", "--from", "web-1", "--dry-run", "--json")
	runJSON("template save", true, nil, nil, "template", "save", "web-tpl", "--from", "web-1", "--json")
	runJSON("template save", false, nil, nil, "template", "save", "multiplex", "--from", "web-1", "--json")
	runJSON("template save", false, nil, nil, "template", "save", "bad-tpl", "--from", "missing-host", "--json")

	runJSON("template ls", true, nil, nil, "template", "ls", "--json")
	runJSON("template ls", false, nil, nil, "template", "ls", "extra", "--json")

	runJSON("template show", true, nil, nil, "template", "show", "web-tpl", "--json")
	runJSON("template show", true, nil, nil, "template", "show", "multiplex", "--json")
	runJSON("template show", false, nil, nil, "template", "show", "missing-tpl", "--json")

	runJSON("template rm", true, nil, nil, "template", "rm", "web-tpl", "--dry-run", "--json")
	runJSON("template rm", true, nil, nil, "template", "rm", "web-tpl", "--json")
	runJSON("template rm", false, nil, nil, "template", "rm", "multiplex", "--json")
	runJSON("template rm", false, nil, nil, "template", "rm", "missing-tpl", "--json")

	// Built-in multiplex via add/set (Linux success + preserved warning + Windows unsupported_platform error).
	runJSON("add", true, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "linux" }, "add", "mux-schema", "--template", "multiplex", "--hostname", "10.0.9.9", "--dry-run", "--json")
	runJSON("add", false, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "windows" }, "add", "mux-schema-win", "--template", "multiplex", "--hostname", "10.0.9.9", "--json")
	runJSON("set", true, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "linux" }, "set", "app-1", "--template", "multiplex", "--dry-run", "--json")
	runJSON("set", true, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "linux" }, "set", "app-1", "ControlPath", "~/.ssh/custom-%C", "--json")
	runJSON("set", true, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "linux" }, "set", "app-1", "--template", "multiplex", "--json")
	runJSON("set", true, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "linux" }, "set", "app-1", "--template", "multiplex", "--force", "--json")
	runJSON("set", false, nil, func(rc *runConfig) { rc.streamOpts.GOOS = "windows" }, "set", "app-1", "--template", "multiplex", "--json")

	// --- Tunnel commands ---
	runJSON("tunnel add", true, nil, nil, "tunnel", "add", "app-1", "db", "-L", "5432:localhost:5432", "--dry-run", "--json")
	runJSON("tunnel add", true, nil, nil, "tunnel", "add", "app-1", "db", "-L", "5432:localhost:5432", "--json")
	runJSON("tunnel add", true, nil, nil, "tunnel", "add", "app-1", "db", "-L", "15432:localhost:5432", "--force", "--json")
	runJSON("tunnel add", false, nil, nil, "tunnel", "add", "app-1", "db", "-L", "5432:localhost:5432", "--json") // tunnel_exists

	runJSON("tunnel ls", true, nil, nil, "tunnel", "ls", "--json")
	runJSON("tunnel ls", true, nil, nil, "tunnel", "ls", "app-1", "--json")
	runJSON("tunnel ls", false, nil, nil, "tunnel", "ls", "missing-host", "--json")

	runJSON("tunnel rm", true, nil, nil, "tunnel", "rm", "app-1", "db", "--dry-run", "--json")
	runJSON("tunnel rm", true, nil, nil, "tunnel", "rm", "app-1", "db", "--json")
	runJSON("tunnel rm", false, nil, nil, "tunnel", "rm", "app-1", "db", "--json") // tunnel_not_found

	// --- Backup commands ---
	runJSON("backup ls", true, nil, nil, "backup", "ls", "--json")
	runJSON("backup ls", true, nil, nil, "backup", "ls", "~/.ssh/config", "--json")
	runJSON("backup ls", false, nil, nil, "backup", "ls", "a", "b", "--json")

	lsOut, lsDiag, lsCode := invoke("backup", "ls", "--json")
	if lsCode != 0 || lsDiag != "" {
		t.Fatalf("backup ls lookup failed: code=%d diag=%q out=%q", lsCode, lsDiag, lsOut)
	}
	var backupLsEnv schema.Envelope[schema.BackupListData]
	if err := json.Unmarshal([]byte(lsOut), &backupLsEnv); err != nil || backupLsEnv.Data == nil || len(backupLsEnv.Data.Backups) == 0 {
		t.Fatalf("expected surviving backup IDs, got %q err=%v", lsOut, err)
	}
	latestBackupID := backupLsEnv.Data.Backups[0].ID

	runJSON("backup show", true, nil, nil, "backup", "show", latestBackupID, "--json")
	runJSON("backup show", false, nil, nil, "backup", "show", "999", "--json") // backup_not_found

	runJSON("backup restore", true, nil, nil, "backup", "restore", latestBackupID, "--dry-run", "--json")
	runJSON("backup restore", true, nil, nil, "backup", "restore", latestBackupID, "--yes", "--json")
	runJSON("backup restore", false, nil, nil, "backup", "restore", "999", "--yes", "--json") // backup_not_found

	// --- Askpass commands ---
	runJSON("askpass init", true, nil, nil, "askpass", "init", "--shell", "bash", "--json")
	runJSON("askpass init", true, nil, nil, "askpass", "init", "--shell", "powershell", "--json")
	runJSON("askpass init", false, nil, nil, "askpass", "init", "--shell", "cmd", "--json") // invalid_value

	// --- Pass commands ---
	schemaKeyring := newMemKeyringDriver()
	withPassTTY := func(rc *runConfig) {
		rc.passHooks.keyring = schemaKeyring
		rc.stdin = fakeTTYFile(10)
		rc.streamOpts.GOOS = "darwin"
		rc.streamOpts.Prober = terminal.NewProber(
			func(int) bool { return true },
			func(uintptr) bool { return false },
			func(int) (int, int, error) { return 80, 24, nil },
			func(int) ([]byte, error) { return []byte("synthetic-schema-pw"), nil },
		)
	}
	runJSON("pass set", true, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "set", "app-1", "--dry-run", "--json")
	// Interactive pass set writes its password prompt to stderr while emitting pure JSON to stdout.
	{
		var pOut, pErr bytes.Buffer
		pRC := runConfig{
			stdin:       fakeTTYFile(10),
			getenv:      mapEnv(map[string]string{"PATH": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "SSHC_LANG": "en", "SSHC_SECRET_STORE": "keyring"}),
			userHomeDir: func() (string, error) { return home, nil },
		}
		withPassTTY(&pRC)
		if pCode := runWithConfig([]string{"pass", "set", "app-1", "--json"}, &pOut, &pErr, pRC); pCode != 0 {
			t.Fatalf("interactive pass set --json failed: code=%d out=%q err=%q", pCode, pOut.String(), pErr.String())
		}
		validateAgainstSchema(t, "pass set (interactive)", compiled["pass set"], pOut.Bytes())
	}
	runJSON("pass set", false, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "set", "missing-host", "--json")

	runJSON("pass ls", true, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "ls", "--json")
	runJSON("pass ls", false, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "ls", "extra", "--json")

	runJSON("pass rm", true, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "rm", "app-1", "--dry-run", "--json")
	runJSON("pass rm", true, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "rm", "app-1", "--json")
	runJSON("pass rm", true, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "rm", "app-1", "--json") // idempotent changed: false
	runJSON("pass rm", false, map[string]string{"SSHC_SECRET_STORE": "keyring"}, withPassTTY, "pass", "rm", "missing-host", "--json")
	var _ secrets.KeyringDriver = schemaKeyring

	// Step 3: Assert 100% coverage of all registered commands for BOTH success and error paths!
	for _, name := range allNames {
		if !coveredSuccess[name] {
			t.Errorf("command %q was not exercised on a real --json success path", name)
		}
		if !coveredError[name] {
			t.Errorf("command %q was not exercised on a real --json error path", name)
		}
	}
}

func TestSchemaValidatesRealJumpChainShowDoctorAndCheckOutputs(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	body := strings.Join([]string{
		"Host edge",
		"    HostName 203.0.113.10",
		"    Port 2222",
		"Host bastion",
		"    HostName 10.0.0.2",
		"    ProxyJump edge",
		"Host web-1",
		"    HostName 10.10.0.5",
		"    ProxyJump bastion",
		"Host A",
		"    ProxyJump B",
		"Host B",
		"    ProxyJump A",
		"Host typo",
		"    ProxyJump missing-hop",
		"Host conflict",
		"    ProxyJump edge",
		"    ProxyCommand ssh -W %h:%p other",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	compiled := make(map[string]*jsonschema.Schema)
	for _, name := range []string{"show", "check", "doctor"} {
		raw, ok, err := schema.Get(schema.VersionV1, name)
		if err != nil || !ok {
			t.Fatalf("schema.Get(%q): ok=%v err=%v", name, ok, err)
		}
		compiled[name] = compileDraft202012(t, "https://sshc.test/"+name+".json", raw)
	}

	okDial := func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	run := func(args ...string) ([]byte, string, int) {
		var out, diag bytes.Buffer
		code := runWithConfig(args, &out, &diag, runConfig{
			getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "SSHC_LANG": "en", "NO_COLOR": "1"}),
			userHomeDir: func() (string, error) { return home, nil },
			checkDial:   okDial,
			auditPermissions: func(string, []string, string) []safewrite.PermissionIssue {
				return nil
			},
			detectSSHVersion: func(context.Context) (hosts.OpenSSHVersion, bool) {
				return hosts.OpenSSHVersion{Major: 9, Minor: 6}, true
			},
		})
		return out.Bytes(), diag.String(), code
	}

	// Real show --json (jumped, plain, cyclic).
	for _, alias := range []string{"web-1", "edge", "A"} {
		out, diag, code := run("show", alias, "--no-effective", "--json")
		if code != 0 || diag != "" {
			t.Fatalf("show %s: code=%d diag=%q out=%s", alias, code, diag, out)
		}
		validateAgainstSchema(t, "show "+alias, compiled["show"], out)
	}

	// Real check --json (direct, jumped, cyclic).
	out, diag, code := run("check", "edge", "web-1", "A", "--json")
	if code != 0 || diag != "" {
		t.Fatalf("check: code=%d diag=%q out=%s", code, diag, out)
	}
	validateAgainstSchema(t, "check jumped+cycle", compiled["check"], out)

	// Real doctor --json (jump_host_missing, jump_cycle, proxy_conflict).
	out, diag, code = run("doctor", "--json")
	if code != 1 || diag != "" {
		t.Fatalf("doctor: code=%d diag=%q out=%s", code, diag, out)
	}
	validateAgainstSchema(t, "doctor jump findings", compiled["doctor"], out)
}
