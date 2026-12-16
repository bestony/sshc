package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/deprecation"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

func deprecationTestSpec(flag string) deprecation.Spec {
	return deprecation.Spec{
		Flag:           flag,
		Replacement:    "--new-flag",
		DeprecatedIn:   version.SemVer{Major: 0, Minor: 0, Patch: 0},
		RemovedInMajor: 2,
	}
}

func newSyntheticFileCommandRoot() *cobra.Command {
	root := &cobra.Command{Use: "sshc"}
	root.CompletionOptions.DisableDefaultCmd = true
	root.CompletionOptions.SetDefaultShellCompDirective(cobra.ShellCompDirectiveNoFileComp)
	opts := options{}
	root.PersistentFlags().StringVar(&opts.configFlag, "config", "", "")
	root.PersistentFlags().StringVar(&opts.output, "output", "text", "")
	root.PersistentFlags().StringVar(&opts.lang, "lang", "", "")
	root.PersistentFlags().StringVar(&opts.color, "color", "auto", "")
	sample := &cobra.Command{Use: "import-sample", RunE: func(*cobra.Command, []string) error { return nil }}
	var filePath string
	sample.Flags().StringVar(&filePath, "file", "", "Target file")
	root.AddCommand(sample)
	registerCompletions(root, &opts, os.UserHomeDir)
	return root
}

func TestCompletionScripts(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")

	cases := []struct {
		shell string
		wants []string
	}{
		{
			shell: "bash",
			wants: []string{
				"bash completion V2 for sshc",
				"__start_sshc",
				"__complete",
				"compopt",
			},
		},
		{
			shell: "zsh",
			wants: []string{
				"#compdef sshc",
				"compdef _sshc sshc",
				"_sshc()",
				"__complete",
			},
		},
		{
			shell: "fish",
			wants: []string{
				"# fish completion for sshc",
				"function __sshc_perform_completion",
				"__complete",
				"complete -c sshc",
			},
		},
		{
			shell: "powershell",
			wants: []string{
				"Register-ArgumentCompleter -CommandName 'sshc'",
				"__complete",
				"PSVersionTable",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.shell, func(t *testing.T) {
			t.Setenv("CLICOLOR_FORCE", "1")
			out, diag, code := invoke("completion", tc.shell, "--color=always")
			if code != 0 || diag != "" {
				t.Fatalf("completion %s failed: code=%d diag=%q", tc.shell, code, diag)
			}
			if strings.Contains(out, "\x1b") {
				t.Fatalf("completion %s contains ANSI escape sequences", tc.shell)
			}
			for _, want := range tc.wants {
				if !strings.Contains(out, want) {
					t.Errorf("completion %s output missing %q", tc.shell, want)
				}
			}

			if tc.shell == "powershell" {
				for _, bin := range []string{"pwsh", "powershell"} {
					if pwshPath, err := exec.LookPath(bin); err == nil {
						scriptFile := filepath.Join(t.TempDir(), "sshc.ps1")
						if err := os.WriteFile(scriptFile, []byte(out), 0600); err != nil {
							t.Fatal(err)
						}
						cmd := exec.Command(pwshPath, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
							"$errors = $null; [System.Management.Automation.Language.Parser]::ParseFile('"+strings.ReplaceAll(scriptFile, "'", "''")+"', [ref]$null, [ref]$errors) | Out-Null; if ($errors.Count -gt 0) { $errors | ForEach-Object { $_.Message }; exit 1 }")
						if res, err := cmd.CombinedOutput(); err != nil {
							t.Fatalf("%s syntax validation failed: %v\n%s", bin, err, string(res))
						}
						break
					}
				}
			}
		})
	}
}

func TestCompletionJSONAndHelp(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("CLICOLOR_FORCE", "1")

	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		plain, diag, code := invoke("completion", shell)
		if code != 0 || diag != "" {
			t.Fatalf("plain %s: code=%d diag=%q", shell, code, diag)
		}
		for _, args := range [][]string{
			{"completion", shell, "--json"},
			{"completion", shell, "--output", "json"},
			{"completion", shell, "--json", "--color=always"},
		} {
			out, diag, code := invoke(args...)
			if code != 0 || diag != "" || strings.Contains(out, "\x1b") {
				t.Fatalf("%v: code=%d diag=%q out=%q", args, code, diag, out)
			}
			var payload schema.Envelope[schema.CompletionData]
			if err := json.Unmarshal([]byte(out), &payload); err != nil {
				t.Fatalf("%v invalid json: %v\n%s", args, err, out)
			}
			if payload.Schema != "sshc/v1" || payload.Command != "completion" || !payload.OK || payload.Data == nil || payload.Error != nil || payload.Warnings == nil ||
				payload.Data.Shell != shell || payload.Data.Script != plain {
				t.Fatalf("%v mismatch: env=%+v plainLen=%d", args, payload, len(plain))
			}
		}
	}

	// Bilingual help (text and JSON)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("LC_ALL", "en_US.UTF-8")
	t.Setenv("SSHC_LANG", "zh-CN")

	zhHelp, diag, code := invoke("completion", "--help")
	if code != 0 || diag != "" || !strings.Contains(zhHelp, "生成 shell 补全脚本") || !strings.Contains(zhHelp, "bash") || !strings.Contains(zhHelp, "zsh") || !strings.Contains(zhHelp, "fish") || !strings.Contains(zhHelp, "powershell") || !strings.Contains(zhHelp, "~/.config/fish/completions/sshc.fish") || !strings.Contains(zhHelp, "sshc completion fish | source") || strings.Contains(zhHelp, "\x1b") {
		t.Fatalf("zh help: code=%d diag=%q out=%q", code, diag, zhHelp)
	}
	enHelp, diag, code := invoke("completion", "--help", "--lang", "en")
	if code != 0 || diag != "" || !strings.Contains(enHelp, "Generate shell completion script (bash, zsh, fish, powershell)") || !strings.Contains(enHelp, "Usage: sshc completion SHELL") || !strings.Contains(enHelp, "~/.config/fish/completions/sshc.fish") || !strings.Contains(enHelp, "sshc completion fish | source") || strings.Contains(enHelp, "\x1b") {
		t.Fatalf("en help: code=%d diag=%q out=%q", code, diag, enHelp)
	}
	shortHelp, diag, code := invoke("completion", "-h", "--lang", "en")
	if code != 0 || diag != "" || shortHelp != enHelp {
		t.Fatalf("-h help mismatch: code=%d diag=%q", code, diag)
	}

	jsonHelp, diag, code := invoke("completion", "--help", "--json", "--color=always")
	if code != 0 || diag != "" || strings.Contains(jsonHelp, "\x1b") {
		t.Fatalf("json help: code=%d diag=%q out=%q", code, diag, jsonHelp)
	}
	var hp schema.Envelope[schema.CommandHelpData]
	if err := json.Unmarshal([]byte(jsonHelp), &hp); err != nil || hp.Schema != "sshc/v1" || hp.Command != "help" || !hp.OK || hp.Data == nil ||
		hp.Data.Name != "completion" || !strings.Contains(hp.Data.Usage, "completion SHELL") || !slices.Contains(hp.Data.Flags, "--json") || !slices.Contains(hp.Data.Flags, "--help") || !slices.Contains(hp.Data.Flags, "--schema") {
		t.Fatalf("unexpected help JSON: %v %s", err, jsonHelp)
	}
}

func TestCompletionInvalidUsage(t *testing.T) {
	isolateCleanEnv(t)

	invalidCases := []struct {
		args     []string
		wantCode string
		isShell  bool
	}{
		{[]string{"completion"}, "invalid_usage", false},
		{[]string{"completion", "foo"}, "invalid_value", true},
		{[]string{"completion", "tcsh"}, "invalid_value", true},
		{[]string{"completion", "bash", "extra"}, "invalid_usage", false},
		{[]string{"completion", "--unknown-flag"}, "invalid_usage", false},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		for _, tc := range invalidCases {
			baseArgs := tc.args
			// Text mode (with forced color to check non-color-dependent symbol)
			t.Setenv("CLICOLOR_FORCE", "1")
			out, diag, code := invoke(baseArgs...)
			plainDiag := ui.StripANSI(diag)
			if code != 2 || out != "" || plainDiag == "" || !strings.Contains(plainDiag, ui.SymbolError) {
				t.Fatalf("text lang=%s %v: code=%d out=%q diag=%q", lang, baseArgs, code, out, diag)
			}
			if tc.isShell {
				if lang == "zh-CN" && (!strings.Contains(plainDiag, "不支持的 shell") || !strings.Contains(plainDiag, "bash、zsh、fish、powershell")) {
					t.Fatalf("zh error missing localized four-shell text: %q", plainDiag)
				}
				if lang == "en" && (!strings.Contains(plainDiag, "Unsupported shell") || !strings.Contains(plainDiag, "bash, zsh, fish, powershell")) {
					t.Fatalf("en error missing localized four-shell text: %q", plainDiag)
				}
			} else if len(baseArgs) == 1 || (len(baseArgs) == 3 && baseArgs[1] == "bash") {
				if !strings.Contains(plainDiag, "bash|zsh|fish|powershell") {
					t.Fatalf("usage error missing four shells: %q", plainDiag)
				}
			}

			// JSON mode (--json and --output json)
			for _, extra := range [][]string{{"--json"}, {"--output", "json", "--color=always"}} {
				args := append(append([]string{}, baseArgs...), extra...)
				out, diag, code := invoke(args...)
				if code != 2 || diag != "" || strings.Contains(out, "\x1b") {
					t.Fatalf("json lang=%s %v: code=%d out=%q diag=%q", lang, args, code, out, diag)
				}
				var payload struct {
					Schema  string `json:"schema"`
					Command string `json:"command"`
					OK      bool   `json:"ok"`
					Data    any    `json:"data"`
					Error   struct {
						Code    string `json:"code"`
						Message string `json:"message"`
					} `json:"error"`
					Warnings []any `json:"warnings"`
				}
				if err := json.Unmarshal([]byte(out), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "completion" || payload.OK || payload.Data != nil || payload.Error.Code != tc.wantCode || payload.Error.Message == "" || payload.Warnings == nil {
					t.Fatalf("json lang=%s %v bad payload: err=%v out=%q", lang, args, err, out)
				}
				if tc.isShell {
					for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
						if !strings.Contains(payload.Error.Message, sh) {
							t.Fatalf("json lang=%s %v missing shell %q in message: %q", lang, args, sh, payload.Error.Message)
						}
					}
				}
			}
		}
	}
}

func TestCompletionWithoutSSHOrConfigSideEffects(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home) // no ssh in PATH
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg-config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "xdg-state"))

	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		out, diag, code := invoke("completion", shell)
		if code != 0 || diag != "" || out == "" {
			t.Fatalf("no-ssh %s: code=%d diag=%q", shell, code, diag)
		}
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("home directory modified: %v %v", entries, err)
	}

	// Read-only symlinked config with UTF-8 BOM and mixed CRLF/LF must remain untouched.
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(sshDir, "config.target")
	data := []byte("\xef\xbb\xbfHost example\r\n  HostName 10.0.0.1\n")
	if err := os.WriteFile(target, data, 0400); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(sshDir, "config")
	useSymlink := os.Symlink(target, configPath) == nil
	if !useSymlink {
		if err := os.WriteFile(configPath, data, 0400); err != nil {
			t.Fatal(err)
		}
	}
	beforeInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}

	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		if out, diag, code := invoke("completion", shell); code != 0 || diag != "" || out == "" {
			t.Fatalf("readonly %s: code=%d diag=%q", shell, code, diag)
		}
	}

	afterInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(got, data) || beforeInfo.Mode() != afterInfo.Mode() || !os.SameFile(beforeInfo, afterInfo) {
		t.Fatalf("SSH config altered: err=%v modeBefore=%v modeAfter=%v", err, beforeInfo.Mode(), afterInfo.Mode())
	}
	if useSymlink {
		linkDest, err := os.Readlink(configPath)
		if err != nil || linkDest != target {
			t.Fatalf("symlink altered: %q %v", linkDest, err)
		}
	}
	for _, absent := range []string{filepath.Join(home, "xdg-config"), filepath.Join(home, "xdg-state")} {
		if _, err := os.Stat(absent); !os.IsNotExist(err) {
			t.Fatalf("unexpected directory created: %s", absent)
		}
	}
}

func parseCompletionOutput(t *testing.T, out string) (items []string, directive int) {
	t.Helper()
	rawLines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(rawLines) == 0 || !strings.HasPrefix(rawLines[len(rawLines)-1], ":") {
		t.Fatalf("invalid completion protocol output (missing :directive): %q", out)
	}
	dirLine := rawLines[len(rawLines)-1]
	var d int
	for _, ch := range dirLine[1:] {
		if ch < '0' || ch > '9' {
			t.Fatalf("invalid directive line %q in output %q", dirLine, out)
		}
		d = d*10 + int(ch-'0')
	}
	for _, line := range rawLines[:len(rawLines)-1] {
		if line == "" {
			continue
		}
		items = append(items, line)
	}
	return items, d
}

func completionNames(items []string) []string {
	names := make([]string, 0, len(items))
	for _, item := range items {
		name, _, _ := strings.Cut(item, "\t")
		names = append(names, name)
	}
	return names
}

func TestCompletionSubcommandsFlagsAndGlobalEnums(t *testing.T) {
	home := isolateCleanEnv(t)

	// Root subcommands via __complete and __completeNoDesc
	out, _, code := invoke("__complete", "")
	if code != 0 {
		t.Fatalf("__complete root failed: code=%d out=%q", code, out)
	}
	for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if strings.TrimRight(line, "\r") == "" {
			t.Fatalf("__complete root emitted empty candidate line at index %d: %q", i, out)
		}
	}
	items, dir := parseCompletionOutput(t, out)
	names := completionNames(items)
	if dir != 4 { // ShellCompDirectiveNoFileComp
		t.Fatalf("root directive = %d, want 4", dir)
	}
	for _, want := range []string{"add", "check", "cmd", "code", "completion", "connect", "cp", "export", "files", "help", "include", "ls", "man", "mv", "rename", "rm", "set", "settings", "show", "undo", "unset", "version"} {
		if !slices.Contains(names, want) {
			t.Errorf("root completion missing %q: %v", want, names)
		}
	}
	for _, forbid := range []string{"__complete", "__completeNoDesc", "__askpass", "__update-check", "proxy"} {
		if slices.Contains(names, forbid) {
			t.Errorf("root completion unexpectedly exposed %q: %v", forbid, names)
		}
	}
	// __complete includes descriptions, __completeNoDesc omits descriptions
	hasDesc := false
	for _, item := range items {
		if strings.Contains(item, "\t") {
			hasDesc = true
			break
		}
	}
	if !hasDesc {
		t.Fatalf("__complete expected descriptions with tab delimiter: %v", items)
	}
	noDescOut, _, code := invoke("__completeNoDesc", "")
	if code != 0 {
		t.Fatalf("__completeNoDesc failed: code=%d", code)
	}
	noDescItems, noDescDir := parseCompletionOutput(t, noDescOut)
	if noDescDir != 4 {
		t.Fatalf("__completeNoDesc directive = %d, want 4", noDescDir)
	}
	for _, item := range noDescItems {
		if strings.Contains(item, "\t") {
			t.Fatalf("__completeNoDesc unexpectedly included description: %q", item)
		}
	}

	// completion shell argument (bash, zsh, fish, powershell)
	out, _, code = invoke("__complete", "completion", "")
	if code != 0 {
		t.Fatalf("__complete completion failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), []string{"bash", "zsh", "fish", "powershell"}) {
		t.Fatalf("completion args = %v dir=%d", items, dir)
	}

	// Subcommand flags (set --)
	out, _, code = invoke("__complete", "set", "--")
	if code != 0 {
		t.Fatalf("__complete set -- failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	flagNames := completionNames(items)
	if dir != 4 {
		t.Fatalf("set flags directive = %d, want 4", dir)
	}
	for _, want := range []string{"--dry-run", "--force", "--option", "--split", "--all-aliases", "--json", "--output", "--lang", "--color", "--config", "--schema"} {
		if !slices.Contains(flagNames, want) {
			t.Errorf("set flags missing %q: %v", want, flagNames)
		}
	}

	// Global enum flags: --output, --lang, --color
	enumCases := []struct {
		args []string
		want []string
	}{
		{[]string{"__complete", "--output", ""}, []string{"text", "json"}},
		{[]string{"__complete", "--output", "j"}, []string{"json"}},
		{[]string{"__complete", "--output=t"}, []string{"text"}},
		{[]string{"__complete", "--lang", ""}, []string{"en", "zh-CN"}},
		{[]string{"__complete", "--lang", "z"}, []string{"zh-CN"}},
		{[]string{"__complete", "--color", ""}, []string{"auto", "always", "never"}},
		{[]string{"__complete", "--color=a"}, []string{"auto", "always"}},
		{[]string{"__complete", "--schema", ""}, []string{"v1"}},
		{[]string{"__complete", "--schema=v"}, []string{"v1"}},
		{[]string{"__complete", "schema", "knock", ""}, []string{"set", "unset"}},
		{[]string{"__complete", "schema", "include", ""}, []string{"add"}},
		{[]string{"__complete", "schema", "agent", ""}, []string{"ls", "use"}},
		{[]string{"__complete", "schema", "settings", ""}, []string{"set", "unset"}},
		{[]string{"__complete", "schema", "ls", ""}, []string{}},
	}
	for _, tc := range enumCases {
		out, _, code := invoke(tc.args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d", tc.args, code)
		}
		items, dir := parseCompletionOutput(t, out)
		if dir != 4 || !slices.Equal(completionNames(items), tc.want) {
			t.Fatalf("%v = %v (dir=%d), want %v (dir=4)", tc.args, items, dir, tc.want)
		}
	}

	// `schema` first-argument completion includes JSON-capable commands & groups, excluding connect/schema/hidden commands.
	out, _, code = invoke("__complete", "schema", "")
	if code != 0 {
		t.Fatalf("__complete schema failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	schemaFirst := completionNames(items)
	if dir != 4 {
		t.Fatalf("__complete schema directive = %d, want 4", dir)
	}
	for _, mustInclude := range []string{"add", "agent", "export", "include", "knock", "ls", "template", "version"} {
		if !slices.Contains(schemaFirst, mustInclude) {
			t.Errorf("__complete schema missing %q: %v", mustInclude, schemaFirst)
		}
	}
	for _, mustExclude := range []string{"connect", "schema", "proxy", "__askpass", "__update-check", "__complete", "__completeNoDesc"} {
		if slices.Contains(schemaFirst, mustExclude) {
			t.Errorf("__complete schema leaked %q: %v", mustExclude, schemaFirst)
		}
	}

	// Hidden deprecated flags must not be leaked in completions.
	var outBuf, errBuf bytes.Buffer
	code = runWithConfig([]string{"__complete", "--"}, &outBuf, &errBuf, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "en"}),
		userHomeDir: func() (string, error) { return home, nil },
		deprecations: []deprecatedBinding{
			{
				spec:   deprecationTestSpec("--legacy-flag"),
				isBool: true,
			},
		},
	})
	if code != 0 {
		t.Fatalf("deprecated completion failed: code=%d err=%q", code, errBuf.String())
	}
	items, _ = parseCompletionOutput(t, outBuf.String())
	if slices.Contains(completionNames(items), "--legacy-flag") {
		t.Fatalf("hidden deprecated flag leaked: %v", items)
	}
}

func TestCompletionFilePathFlags(t *testing.T) {
	isolateCleanEnv(t)

	// Global --config in both space and '=' forms returns ShellCompDirectiveDefault (:0)
	for _, args := range [][]string{
		{"__complete", "--config", ""},
		{"__complete", "--config="},
		{"__complete", "show", "--config", ""},
		{"__complete", "show", "--config=/tmp/"},
	} {
		out, _, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q", args, code, out)
		}
		items, dir := parseCompletionOutput(t, out)
		if len(items) != 0 || dir != 0 {
			t.Fatalf("%v: items=%v dir=%d, want empty + dir=0 (ShellCompDirectiveDefault)", args, items, dir)
		}
	}

	// Real commands declaring --file / --from (mv, include add) plus include add first positional arg receive :0 file completion.
	for _, args := range [][]string{
		{"__complete", "mv", "--file", ""},
		{"__complete", "mv", "--file="},
		{"__complete", "mv", "--from", ""},
		{"__complete", "mv", "--from="},
		{"__complete", "include", "add", "--file", ""},
		{"__complete", "include", "add", "--file="},
		{"__complete", "include", "add", ""},
	} {
		out, _, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q", args, code, out)
		}
		items, dir := parseCompletionOutput(t, out)
		if len(items) != 0 || dir != 0 {
			t.Fatalf("%v: items=%v dir=%d, want empty + dir=0", args, items, dir)
		}
	}
	if out, _, code := invoke("__complete", "include", "add", "config.d/*", ""); code != 0 {
		t.Fatalf("extra arg completion failed: code=%d out=%q", code, out)
	} else if items, dir := parseCompletionOutput(t, out); len(items) != 0 || dir != 4 {
		t.Fatalf("include add extra arg: items=%v dir=%d, want empty + dir=4", items, dir)
	}

	// Any command in the command tree declaring --file automatically receives :0 file completion.
	for _, args := range [][]string{
		{"__complete", "import-sample", "--file", ""},
		{"__complete", "import-sample", "--file="},
	} {
		root := newSyntheticFileCommandRoot()
		var outBuf, errBuf bytes.Buffer
		root.SetOut(&outBuf)
		root.SetErr(&errBuf)
		root.SetArgs(args)
		if err := root.Execute(); err != nil {
			t.Fatalf("synthetic --file %v failed: %v", args, err)
		}
		items, dir := parseCompletionOutput(t, outBuf.String())
		if len(items) != 0 || dir != 0 {
			t.Fatalf("synthetic --file %v: items=%v dir=%d, want empty + dir=0", args, items, dir)
		}
	}
}

func TestCompletionHelpVersionAndCorruptConfigFallback(t *testing.T) {
	home := isolateCleanEnv(t)

	// Commands with --help / -h / --version emit no completions and NoFileComp (:4).
	for _, args := range [][]string{
		{"__complete", "--help", ""},
		{"__complete", "-h", ""},
		{"__complete", "--version", ""},
		{"__complete", "show", "--help", ""},
		{"__complete", "version", "--help", ""},
		{"__complete", "completion", "--help", ""},
	} {
		out, _, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q", args, code, out)
		}
		items, dir := parseCompletionOutput(t, out)
		if len(items) != 0 || dir != 4 {
			t.Fatalf("%v: items=%v dir=%d, want empty + dir=4", args, items, dir)
		}
	}

	// Unknown subcommand or flag prefix degrades gracefully without JSON errors or crashes.
	for _, args := range [][]string{
		{"__complete", "nonexistent-subcmd", ""},
		{"__complete", "show", "--nonexistent-flag", ""},
	} {
		out, _, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q", args, code, out)
		}
		if strings.Contains(out, `"error"`) || strings.Contains(out, "panic") {
			t.Fatalf("%v leaked error output to stdout: %q", args, out)
		}
		_, _ = parseCompletionOutput(t, out)
	}

	// Corrupt config.toml must not leak JSON error objects to stdout during __complete (even with --json on line).
	cfgPath := filepath.Join(home, ".config", "sshc", "config.toml")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0700); err != nil {
		t.Fatal(err)
	}
	for _, badCfg := range []string{"color = \"invalid\"\n", "[broken toml\n"} {
		if err := os.WriteFile(cfgPath, []byte(badCfg), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{
			{"__complete", "--json", ""},
			{"__complete", "completion", "--json", ""},
			{"__complete", "--output", "json", "completion", ""},
		} {
			out, diag, code := invoke(args...)
			if code != 0 {
				t.Fatalf("corrupt config %v failed: code=%d out=%q diag=%q", args, code, out, diag)
			}
			if strings.Contains(diag, "color") || strings.Contains(diag, "TOML") || strings.Contains(diag, "!") {
				t.Fatalf("corrupt config %v leaked config warning to stderr: %q", args, diag)
			}
			if strings.Contains(out, `"schema"`) || strings.Contains(out, `"error"`) {
				t.Fatalf("corrupt config %v leaked JSON error to stdout: %q", args, out)
			}
			items, dir := parseCompletionOutput(t, out)
			if dir != 4 || len(items) == 0 {
				t.Fatalf("corrupt config %v unexpected completion: items=%v dir=%d", args, items, dir)
			}
		}
	}
}

func TestCompletionHostAliasesIncludeAndPatterns(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home) // ensure system ssh is not available or invoked
	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	markerFile := filepath.Join(home, "match-exec-ran")
	mainCfg := strings.Join([]string{
		"Include conf.d/*",
		"Match exec \"touch " + markerFile + "\"",
		"  User danger",
		"# sshc: tags=prod,web group=work",
		"Host web-1 web-2",
		"  HostName 10.0.0.1",
		"Host nas *.home",
		"  User storage",
		"Host *",
		"  ServerAliveInterval 30",
		"Host !old db-*",
		"  User skip",
	}, "\n") + "\n"
	incCfg := strings.Join([]string{
		"# sshc: tags=db,prod group=data",
		"Host db-main",
		"  HostName 10.0.0.2",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "db.conf"), []byte(incCfg), 0600); err != nil {
		t.Fatal(err)
	}

	wantAll := []string{"db-main", "web-1", "web-2", "nas"}
	for _, sub := range []string{"show", "set", "unset", "rm", "rename", "cp", "mv", "check", "connect", "cmd"} {
		out, _, code := invoke("__complete", sub, "")
		if code != 0 {
			t.Fatalf("%s alias completion failed: code=%d out=%q", sub, code, out)
		}
		items, dir := parseCompletionOutput(t, out)
		if dir != 4 || !slices.Equal(completionNames(items), wantAll) {
			t.Fatalf("%s aliases = %v (dir=%d), want %v (dir=4)", sub, items, dir, wantAll)
		}
	}

	// Prefix filtering
	out, _, code := invoke("__complete", "show", "web-")
	if code != 0 {
		t.Fatalf("prefix filter failed: code=%d", code)
	}
	items, dir := parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), []string{"web-1", "web-2"}) {
		t.Fatalf("show web- = %v dir=%d", items, dir)
	}

	// show --no-effective flag & alias completion
	out, _, code = invoke("__complete", "show", "--")
	if code != 0 {
		t.Fatalf("show flag completion failed: code=%d", code)
	}
	items, _ = parseCompletionOutput(t, out)
	if !slices.Contains(completionNames(items), "--no-effective") {
		t.Fatalf("show -- completion missing --no-effective: %v", items)
	}
	out, _, code = invoke("__complete", "show", "--no-effective", "")
	if code != 0 {
		t.Fatalf("show --no-effective alias completion failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), wantAll) {
		t.Fatalf("show --no-effective aliases = %v (dir=%d), want %v (dir=4)", items, dir, wantAll)
	}

	// Match exec must never execute during completion.
	if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
		t.Fatalf("Match exec was executed during completion!")
	}

	// check supports multiple deduplicated aliases, and suppresses aliases when --tag or --group is set.
	out, _, code = invoke("__complete", "check", "web-1", "")
	if code != 0 {
		t.Fatalf("check 2nd alias failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), []string{"db-main", "web-2", "nas"}) {
		t.Fatalf("check 2nd alias = %v dir=%d", items, dir)
	}
	for _, args := range [][]string{
		{"__complete", "check", "--tag", "prod", ""},
		{"__complete", "check", "--group", "work", ""},
		{"__complete", "exec", "--tag", "prod", ""},
		{"__complete", "exec", "--group", "work", ""},
		{"__complete", "exec", "web-1", "--", ""},
	} {
		out, _, code = invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d", args, code)
		}
		items, dir = parseCompletionOutput(t, out)
		if dir != 4 || len(items) != 0 {
			t.Fatalf("%v = %v dir=%d, want empty + dir=4", args, items, dir)
		}
	}

	// exec supports multiple deduplicated aliases before `--` and completes --tag / --group values.
	out, _, code = invoke("__complete", "exec", "web-1", "")
	if code != 0 {
		t.Fatalf("exec 2nd alias failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), []string{"db-main", "web-2", "nas"}) {
		t.Fatalf("exec 2nd alias = %v dir=%d", items, dir)
	}

	// add arg 0 and rename/cp arg 1 must NOT suggest existing aliases.
	for _, args := range [][]string{
		{"__complete", "add", ""},
		{"__complete", "rename", "web-1", ""},
		{"__complete", "cp", "web-1", ""},
	} {
		out, _, code = invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d", args, code)
		}
		items, dir = parseCompletionOutput(t, out)
		if dir != 4 || len(items) != 0 {
			t.Fatalf("%v = %v dir=%d, want empty + dir=4", args, items, dir)
		}
	}

	// --config (both before and after subcommand) and SSHC_CONFIG override the active config tree.
	altCfg := filepath.Join(home, "alt_config")
	if err := os.WriteFile(altCfg, []byte("Host alt-host\n  HostName 10.9.9.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"__complete", "--config", altCfg, "show", ""},
		{"__complete", "show", "--config", altCfg, ""},
	} {
		out, _, code = invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d", args, code)
		}
		items, dir = parseCompletionOutput(t, out)
		if dir != 4 || !slices.Equal(completionNames(items), []string{"alt-host"}) {
			t.Fatalf("%v = %v dir=%d, want [alt-host]", args, items, dir)
		}
	}
	t.Setenv("SSHC_CONFIG", altCfg)
	out, _, code = invoke("__complete", "show", "")
	if code != 0 {
		t.Fatalf("SSHC_CONFIG failed: code=%d", code)
	}
	items, dir = parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), []string{"alt-host"}) {
		t.Fatalf("SSHC_CONFIG = %v dir=%d, want [alt-host]", items, dir)
	}
}

func TestCompletionAliasesLiveReloadWithoutCache(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host alpha\n  HostName 10.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	out, _, code := invoke("__complete", "show", "")
	items, dir := parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"alpha"}) {
		t.Fatalf("initial = %v dir=%d code=%d", items, dir, code)
	}

	// Add a host directly -> must appear immediately on next __complete.
	if err := os.WriteFile(cfgPath, []byte("Host alpha\n  HostName 10.0.0.1\n\nHost fresh-box\n  HostName 10.0.0.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code = invoke("__complete", "show", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"alpha", "fresh-box"}) {
		t.Fatalf("after add = %v dir=%d code=%d", items, dir, code)
	}

	// Remove host -> disappears immediately.
	if err := os.WriteFile(cfgPath, []byte("Host fresh-box\n  HostName 10.0.0.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code = invoke("__complete", "show", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"fresh-box"}) {
		t.Fatalf("after delete = %v dir=%d code=%d", items, dir, code)
	}

	// Remove entire config file -> empty list, NoFileComp, file not recreated.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	out, _, code = invoke("__complete", "show", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || len(items) != 0 {
		t.Fatalf("after remove = %v dir=%d code=%d", items, dir, code)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("config file unexpectedly recreated: %v", err)
	}
}

func TestCompletionAliasesCrossPlatformFormatsAndReadOnlyTolerance(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home) // no ssh
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	// UTF-8 BOM + mixed CRLF/LF + symlink + missing Include + unreadable Include.
	targetCfg := filepath.Join(sshDir, "real-config")
	rawMain := []byte("\xef\xbb\xbfInclude missing.conf\r\nInclude good.conf\r\nInclude blocked.conf\nHost bom-crlf\r\n  HostName 10.1.1.1\n")
	if err := os.WriteFile(targetCfg, rawMain, 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	useSymlink := os.Symlink(targetCfg, cfgPath) == nil
	if !useSymlink {
		if err := os.WriteFile(cfgPath, rawMain, 0600); err != nil {
			t.Fatal(err)
		}
	}
	goodBytes := []byte("\xef\xbb\xbfHost inc-ok\r\n  User alice\r\n")
	goodPath := filepath.Join(sshDir, "good.conf")
	if err := os.WriteFile(goodPath, goodBytes, 0600); err != nil {
		t.Fatal(err)
	}
	blockedPath := filepath.Join(sshDir, "blocked.conf")
	if err := os.WriteFile(blockedPath, []byte("Host secret\n"), 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blockedPath, 0600) })

	beforeMain, err := os.Stat(targetCfg)
	if err != nil {
		t.Fatal(err)
	}

	out, _, code := invoke("__complete", "show", "")
	if code != 0 {
		t.Fatalf("tolerant completion failed: code=%d out=%q", code, out)
	}
	items, dir := parseCompletionOutput(t, out)
	names := completionNames(items)
	if dir != 4 {
		t.Fatalf("directive = %d, want 4", dir)
	}
	for _, want := range []string{"inc-ok", "bom-crlf"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing readable alias %q in %v", want, names)
		}
	}
	if strings.Contains(out, "permission") || strings.Contains(out, "error") {
		t.Fatalf("diagnostic leaked to stdout: %q", out)
	}

	// Verify byte-for-byte & symlink/mode preservation.
	gotMain, err := os.ReadFile(targetCfg)
	if err != nil || !bytes.Equal(gotMain, rawMain) {
		t.Fatalf("main config modified: err=%v", err)
	}
	afterMain, err := os.Stat(targetCfg)
	if err != nil || beforeMain.Mode() != afterMain.Mode() {
		t.Fatalf("main config mode changed: %v -> %v", beforeMain.Mode(), afterMain.Mode())
	}
	if useSymlink {
		dest, err := os.Readlink(cfgPath)
		if err != nil || dest != targetCfg {
			t.Fatalf("symlink changed: %q %v", dest, err)
		}
	}
}

func TestCompletionTagsAndGroupsLiveAndDegraded(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	// Missing config -> empty, NoFileComp, exit 0
	for _, args := range [][]string{
		{"__complete", "add", "--tag", ""},
		{"__complete", "check", "--group", ""},
	} {
		out, _, code := invoke(args...)
		items, dir := parseCompletionOutput(t, out)
		if code != 0 || dir != 4 || len(items) != 0 {
			t.Fatalf("missing config %v: items=%v dir=%d code=%d", args, items, dir, code)
		}
	}

	cfgPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(sshDir, "extra.conf")
	if err := os.WriteFile(cfgPath, []byte(strings.Join([]string{
		"Include extra.conf",
		"# sshc: tags=old-dup",
		"# sshc: tags=prod,web group=work",
		"Host web-1",
		"  HostName 10.0.0.1",
		"# sshc: tags=bad,,meta",
		"Host broken",
		"  HostName 10.0.0.2",
	}, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incPath, []byte("# sshc: tags=db,prod group=lab\nHost db-1\n  HostName 10.0.0.3\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// add, check, and export complete sorted deduplicated tags and groups (space and '=' forms), without leaking meta warnings.
	for _, sub := range []string{"add", "check", "export"} {
		for _, args := range [][]string{
			{"__complete", sub, "--tag", ""},
			{"__complete", sub, "--tag="},
		} {
			out, _, code := invoke(args...)
			items, dir := parseCompletionOutput(t, out)
			if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"db", "prod", "web"}) {
				t.Fatalf("%v = %v (dir=%d code=%d)", args, items, dir, code)
			}
			if strings.Contains(out, "invalid_meta") || strings.Contains(out, "duplicate_meta") {
				t.Fatalf("metadata warning leaked to stdout: %q", out)
			}
		}

		// Already selected --tag is excluded from subsequent --tag suggestions.
		out, _, code := invoke("__complete", sub, "--tag", "prod", "--tag", "")
		items, dir := parseCompletionOutput(t, out)
		if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"db", "web"}) {
			t.Fatalf("%s repeated --tag = %v (dir=%d code=%d)", sub, items, dir, code)
		}

		for _, args := range [][]string{
			{"__complete", sub, "--group", ""},
			{"__complete", sub, "--group="},
		} {
			out, _, code := invoke(args...)
			items, dir := parseCompletionOutput(t, out)
			if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"lab", "work"}) {
				t.Fatalf("%v = %v (dir=%d code=%d)", args, items, dir, code)
			}
		}
	}

	// Live metadata update takes effect immediately without reload.
	if err := os.WriteFile(incPath, []byte("# sshc: tags=edge group=ops\nHost db-1\n  HostName 10.0.0.3\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code := invoke("__complete", "check", "--tag", "")
	items, dir := parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"edge", "prod", "web"}) {
		t.Fatalf("after meta update tags = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "check", "--group", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"ops", "work"}) {
		t.Fatalf("after meta update groups = %v dir=%d code=%d", items, dir, code)
	}

	// Custom --config also drives --tag / --group completion.
	altCfg := filepath.Join(home, "tags_alt")
	if err := os.WriteFile(altCfg, []byte("# sshc: tags=canary group=stage\nHost c1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code = invoke("__complete", "check", "--config", altCfg, "--tag", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"canary"}) {
		t.Fatalf("custom --config tags = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "check", "--config", altCfg, "--group", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"stage"}) {
		t.Fatalf("custom --config groups = %v dir=%d code=%d", items, dir, code)
	}
}

func TestCompletionGenericTagGroupAndEnvConfig(t *testing.T) {
	home := isolateCleanEnv(t)
	altCfg := filepath.Join(home, "env_tags_cfg")
	if err := os.WriteFile(altCfg, []byte("# sshc: tags=alpha,beta group=core\nHost h1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHC_CONFIG", altCfg)

	// Verify SSHC_CONFIG drives --tag and --group completion on check.
	out, _, code := invoke("__complete", "check", "--tag", "")
	items, dir := parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"alpha", "beta"}) {
		t.Fatalf("SSHC_CONFIG tags = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "check", "--group", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"core"}) {
		t.Fatalf("SSHC_CONFIG groups = %v dir=%d code=%d", items, dir, code)
	}

	// Verify generic subcommand declaring --tag / --group automatically receives live completion via registerCompletions.
	root := &cobra.Command{Use: "sshc"}
	root.CompletionOptions.DisableDefaultCmd = true
	root.CompletionOptions.SetDefaultShellCompDirective(cobra.ShellCompDirectiveNoFileComp)
	opts := options{configFlag: altCfg, configFlagSet: true}
	root.PersistentFlags().StringVar(&opts.configFlag, "config", altCfg, "")
	root.PersistentFlags().StringVar(&opts.output, "output", "text", "")
	root.PersistentFlags().StringVar(&opts.lang, "lang", "", "")
	root.PersistentFlags().StringVar(&opts.color, "color", "auto", "")
	futureList := &cobra.Command{Use: "future-ls", RunE: func(*cobra.Command, []string) error { return nil }}
	var tags []string
	var group string
	futureList.Flags().StringArrayVar(&tags, "tag", nil, "")
	futureList.Flags().StringVar(&group, "group", "", "")
	root.AddCommand(futureList)
	registerCompletions(root, &opts, func() (string, error) { return home, nil })

	var outBuf, errBuf bytes.Buffer
	root.SetOut(&outBuf)
	root.SetErr(&errBuf)
	root.SetArgs([]string{"__complete", "future-ls", "--tag", "alpha", "--tag", ""})
	if err := root.Execute(); err != nil {
		t.Fatalf("generic --tag failed: %v", err)
	}
	items, dir = parseCompletionOutput(t, outBuf.String())
	if dir != 4 || !slices.Equal(completionNames(items), []string{"beta"}) {
		t.Fatalf("generic --tag = %v dir=%d, want [beta]", items, dir)
	}
}

func TestCompletionSetUnsetAndOptionFlag(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := strings.Join([]string{
		"Host web-1",
		"  HostName 10.0.0.1",
		"  port 2222",
		"  ServerAliveInterval 30",
		"  CustomUnknownOpt foo",
		"Host bastion",
		"  HostName 10.0.0.2",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	// set arg 1: option names (case-insensitive prefix, canonical output, excludes control/deprecated)
	for _, prefix := range []string{"StrictHost", "stricthost"} {
		out, _, code := invoke("__complete", "set", "web-1", prefix)
		items, dir := parseCompletionOutput(t, out)
		if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"StrictHostKeyChecking"}) {
			t.Fatalf("set key %q = %v dir=%d code=%d", prefix, items, dir, code)
		}
	}
	out, _, code := invoke("__complete", "set", "web-1", "")
	items, dir := parseCompletionOutput(t, out)
	allKeys := completionNames(items)
	if code != 0 || dir != 4 || !slices.Contains(allKeys, "StrictHostKeyChecking") || !slices.Contains(allKeys, "HostName") {
		t.Fatalf("set all keys = %v dir=%d code=%d", allKeys, dir, code)
	}
	for _, forbid := range []string{"Host", "Match", "Include", "IgnoreUnknown", "ChallengeResponseAuthentication", "UseRsh"} {
		if slices.Contains(allKeys, forbid) {
			t.Fatalf("set keys leaked control/deprecated directive %q", forbid)
		}
	}

	// set arg 2: enum values (case-insensitive key lookup)
	enumCases := []struct {
		key, prefix string
		want        []string
	}{
		{"StrictHostKeyChecking", "", []string{"accept-new", "ask", "no", "off", "yes"}},
		{"stricthostkeychecking", "a", []string{"accept-new", "ask"}},
		{"forwardagent", "", []string{"no", "yes"}},
		{"IdentitiesOnly", "", []string{"no", "yes"}},
		{"AddressFamily", "", []string{"any", "inet", "inet6"}},
		{"ControlMaster", "", []string{"ask", "auto", "autoask", "no", "yes"}},
		{"LogLevel", "DEBUG", []string{"DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"}},
		{"RequestTTY", "", []string{"auto", "force", "no", "yes"}},
		{"AddKeysToAgent", "", []string{"ask", "confirm", "no", "yes"}},
		{"CanonicalizeHostname", "", []string{"always", "no", "yes"}},
		{"FingerprintHash", "", []string{"md5", "sha256"}},
		{"GatewayPorts", "", []string{"clientspecified", "no", "yes"}},
		{"SessionType", "", []string{"default", "none", "subsystem"}},
		{"Tunnel", "", []string{"ethernet", "no", "point-to-point", "yes"}},
		{"UpdateHostKeys", "", []string{"ask", "no", "yes"}},
		{"VerifyHostKeyDNS", "", []string{"ask", "no", "yes"}},
		{"ChallengeResponseAuthentication", "", []string{"no", "yes"}},
	}
	for _, tc := range enumCases {
		out, _, code := invoke("__complete", "set", "web-1", tc.key, tc.prefix)
		items, dir := parseCompletionOutput(t, out)
		if code != 0 || dir != 4 || !slices.Equal(completionNames(items), tc.want) {
			t.Fatalf("set %s %q = %v (dir=%d code=%d), want %v", tc.key, tc.prefix, items, dir, code, tc.want)
		}
	}

	// File-path option returns ShellCompDirectiveDefault (:0)
	out, _, code = invoke("__complete", "set", "web-1", "IdentityFile", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 0 || len(items) != 0 {
		t.Fatalf("set IdentityFile = %v dir=%d code=%d, want empty + dir=0", items, dir, code)
	}

	// ProxyJump returns none + host aliases
	out, _, code = invoke("__complete", "set", "web-1", "ProxyJump", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"none", "web-1", "bastion"}) {
		t.Fatalf("set ProxyJump = %v dir=%d code=%d", items, dir, code)
	}

	// Free-form & unknown options return empty + NoFileComp
	for _, key := range []string{"HostName", "Port", "User", "UnknownCustomOpt"} {
		out, _, code = invoke("__complete", "set", "web-1", key, "")
		items, dir = parseCompletionOutput(t, out)
		if code != 0 || dir != 4 || len(items) != 0 {
			t.Fatalf("set %s = %v dir=%d code=%d, want empty + dir=4", key, items, dir, code)
		}
	}

	// -o / --option Key=Value completion on both set and add
	for _, sub := range []string{"set", "add"} {
		// Key part without '=' -> emits <Key>= with NoSpace | NoFileComp (2 | 4 = 6)
		out, _, code = invoke("__complete", sub, "web-1", "-o", "StrictHost")
		items, dir = parseCompletionOutput(t, out)
		if code != 0 || dir != 6 || !slices.Equal(completionNames(items), []string{"StrictHostKeyChecking="}) {
			t.Fatalf("%s -o StrictHost = %v dir=%d code=%d, want [StrictHostKeyChecking=] dir=6", sub, items, dir, code)
		}

		// Value part after '=' -> emits <Key>=<enum> with NoFileComp (4)
		out, _, code = invoke("__complete", sub, "web-1", "-o", "StrictHostKeyChecking=")
		items, dir = parseCompletionOutput(t, out)
		wantPairs := []string{
			"StrictHostKeyChecking=accept-new",
			"StrictHostKeyChecking=ask",
			"StrictHostKeyChecking=no",
			"StrictHostKeyChecking=off",
			"StrictHostKeyChecking=yes",
		}
		if code != 0 || dir != 4 || !slices.Equal(completionNames(items), wantPairs) {
			t.Fatalf("%s -o StrictHostKeyChecking= = %v dir=%d code=%d", sub, items, dir, code)
		}

		// --option=IdentityFile= -> file completion (:0)
		out, _, code = invoke("__complete", sub, "web-1", "--option=IdentityFile=")
		items, dir = parseCompletionOutput(t, out)
		if code != 0 || dir != 0 || len(items) != 0 {
			t.Fatalf("%s --option=IdentityFile= = %v dir=%d code=%d, want empty + dir=0", sub, items, dir, code)
		}
	}

	// unset arg 1: configured known options in host block (excludes Host and CustomUnknownOpt)
	out, _, code = invoke("__complete", "unset", "web-1", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"HostName", "Port", "ServerAliveInterval"}) {
		t.Fatalf("unset web-1 = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "unset", "web-1", "server")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"ServerAliveInterval"}) {
		t.Fatalf("unset web-1 server = %v dir=%d code=%d", items, dir, code)
	}
	// Missing host or extra arg -> empty + NoFileComp
	for _, args := range [][]string{
		{"__complete", "unset", "missing", ""},
		{"__complete", "unset", "web-1", "Port", ""},
	} {
		out, _, code = invoke(args...)
		items, dir = parseCompletionOutput(t, out)
		if code != 0 || dir != 4 || len(items) != 0 {
			t.Fatalf("%v = %v dir=%d code=%d, want empty + dir=4", args, items, dir, code)
		}
	}
}

func TestCompletionSettingsSubcommandsKeysAndValues(t *testing.T) {
	home := isolateCleanEnv(t)

	allKeys := []string{"color", "deprecated", "compat", "secret_store", "backup", "ssh", "confirm_rm", "verify_write", "allow_exec", "lang", "output", "update_check", "config"}
	cases := []struct {
		args    []string
		want    []string
		wantDir int
	}{
		{[]string{"__complete", "settings", ""}, []string{"set", "unset"}, 4},
		{[]string{"__completeNoDesc", "settings", ""}, []string{"set", "unset"}, 4},
		{[]string{"__complete", "settings", "set", ""}, allKeys, 4},
		{[]string{"__complete", "settings", "set", "col"}, []string{"color"}, 4},
		{[]string{"__complete", "settings", "set", "c"}, []string{"color", "compat", "confirm_rm", "config"}, 4},
		{[]string{"__complete", "settings", "set", "ver"}, []string{"verify_write"}, 4},
		{[]string{"__complete", "settings", "set", "all"}, []string{"allow_exec"}, 4},
		{[]string{"__complete", "settings", "set", "la"}, []string{"lang"}, 4},
		{[]string{"__complete", "settings", "set", "out"}, []string{"output"}, 4},
		{[]string{"__complete", "settings", "set", "con"}, []string{"confirm_rm", "config"}, 4},
		{[]string{"__complete", "settings", "set", "color", ""}, []string{"auto", "always", "never"}, 4},
		{[]string{"__complete", "settings", "set", "color", "a"}, []string{"auto", "always"}, 4},
		{[]string{"__complete", "settings", "set", "deprecated", ""}, []string{"warn", "silent", "error"}, 4},
		{[]string{"__complete", "settings", "set", "compat", ""}, []string{"0", "1"}, 4},
		{[]string{"__complete", "settings", "set", "secret_store", ""}, []string{"auto", "keyring", "file", "pass"}, 4},
		{[]string{"__complete", "settings", "set", "backup", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "ssh", ""}, nil, 0},
		{[]string{"__complete", "settings", "set", "config", ""}, nil, 0},
		{[]string{"__complete", "settings", "set", "confirm_rm", ""}, []string{"true", "false"}, 4},
		{[]string{"__complete", "settings", "set", "confirm_rm", "f"}, []string{"false"}, 4},
		{[]string{"__complete", "settings", "set", "verify_write", ""}, []string{"true", "false"}, 4},
		{[]string{"__complete", "settings", "set", "verify_write", "f"}, []string{"false"}, 4},
		{[]string{"__complete", "settings", "set", "allow_exec", ""}, []string{"true", "false"}, 4},
		{[]string{"__complete", "settings", "set", "allow_exec", "t"}, []string{"true"}, 4},
		{[]string{"__complete", "settings", "set", "lang", ""}, []string{"auto", "en", "zh-CN"}, 4},
		{[]string{"__complete", "settings", "set", "lang", "z"}, []string{"zh-CN"}, 4},
		{[]string{"__complete", "settings", "set", "output", ""}, []string{"text", "json"}, 4},
		{[]string{"__complete", "settings", "set", "output", "j"}, []string{"json"}, 4},
		{[]string{"__complete", "settings", "set", "upd"}, []string{"update_check"}, 4},
		{[]string{"__complete", "settings", "set", "update_check", ""}, []string{"true", "false"}, 4},
		{[]string{"__complete", "settings", "set", "update_check", "f"}, []string{"false"}, 4},
		{[]string{"__complete", "settings", "unset", ""}, allKeys, 4},
		{[]string{"__complete", "settings", "unset", "dep"}, []string{"deprecated"}, 4},
		{[]string{"__complete", "settings", "unset", "ba"}, []string{"backup"}, 4},
		{[]string{"__complete", "settings", "unset", "ver"}, []string{"verify_write"}, 4},
		{[]string{"__complete", "settings", "unset", "la"}, []string{"lang"}, 4},
		{[]string{"__complete", "settings", "unset", "upd"}, []string{"update_check"}, 4},
		{[]string{"__complete", "settings", "unset", "conf"}, []string{"confirm_rm", "config"}, 4},
		// Unknown key or extra positional args return empty candidates + NoFileComp.
		{[]string{"__complete", "settings", "set", "unknown", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "color", "never", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "lang", "zh-CN", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "ssh", "/usr/bin/ssh", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "config", "~/work/ssh_config", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "verify_write", "false", ""}, nil, 4},
		{[]string{"__complete", "settings", "set", "output", "json", ""}, nil, 4},
		{[]string{"__complete", "settings", "unset", "color", ""}, nil, 4},
		{[]string{"__complete", "settings", "unset", "output", ""}, nil, 4},
	}

	for _, tc := range cases {
		out, diag, code := invoke(tc.args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", tc.args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != tc.wantDir {
			t.Fatalf("%v directive = %d, want %d, out=%q", tc.args, dir, tc.wantDir, out)
		}
		if len(tc.want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", tc.args, got)
			}
		} else if !slices.Equal(got, tc.want) {
			t.Fatalf("%v got %v, want %v", tc.args, got, tc.want)
		}
	}

	// Strictly read-only: no config/state directories created during completion.
	for _, p := range []string{
		filepath.Join(home, ".config"),
		filepath.Join(home, ".local"),
	} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("settings completion unexpectedly created %s", p)
		}
	}

	// Corrupted config.toml must silently degrade and still complete active keys cleanly.
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("color = [broken\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, _, code := invoke("__complete", "settings", "set", "")
	if code != 0 || strings.Contains(out, "invalid_config") || strings.Contains(out, "{") {
		t.Fatalf("broken config completion failed: code=%d out=%q", code, out)
	}
	items, dir := parseCompletionOutput(t, out)
	if dir != 4 || !slices.Equal(completionNames(items), allKeys) {
		t.Fatalf("broken config completion = %v dir=%d, want %v dir=4", items, dir, allKeys)
	}

	// Valid output = "json" and invalid output = "xml" in config.toml must not pollute __complete output.
	for _, cfgBody := range []string{"output = \"json\"\n", "output = \"xml\"\n"} {
		if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte(cfgBody), 0600); err != nil {
			t.Fatal(err)
		}
		out, diag, code := invoke("__complete", "settings", "set", "output", "")
		if code != 0 || strings.Contains(out, "{") || strings.Contains(out, "invalid") || strings.Contains(diag, "output") {
			t.Fatalf("completion with %q failed: code=%d out=%q diag=%q", cfgBody, code, out, diag)
		}
		gotItems, gotDir := parseCompletionOutput(t, out)
		if gotDir != 4 || !slices.Equal(completionNames(gotItems), []string{"text", "json"}) {
			t.Fatalf("completion with %q = %v dir=%d, want [text json] dir=4", cfgBody, gotItems, gotDir)
		}
	}
}

func TestCompletionNoVerifyFlagOnlyOnSSHConfigWriteCommands(t *testing.T) {
	isolateCleanEnv(t)

	writeCommands := [][]string{
		{"add"},
		{"set"},
		{"unset"},
		{"rm"},
		{"rename"},
		{"cp"},
		{"tag"},
		{"group"},
		{"undo"},
		{"mv"},
		{"include", "add"},
		{"import", "json"},
		{"backup", "restore"},
		{"knock", "set"},
		{"knock", "unset"},
		{"tunnel", "add"},
		{"tunnel", "rm"},
		{"key", "gen"},
		{"key", "copy"},
		{"key", "rotate"},
		{"agent", "use"},
		{"pass", "set"},
		{"pass", "rm"},
	}
	for _, cmdPath := range writeCommands {
		args := append(append([]string{"__complete"}, cmdPath...), "--")
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		names := completionNames(items)
		if dir != 4 || !slices.Contains(names, "--no-verify") {
			t.Fatalf("write command %v missing --no-verify in flag completion: dir=%d flags=%v", cmdPath, dir, names)
		}
	}

	nonSSHConfigWriteCommands := [][]string{
		{"ls"},
		{"show"},
		{"check"},
		{"doctor"},
		{"export"},
		{"files"},
		{"tags"},
		{"cmd"},
		{"connect"},
		{"exec"},
		{"knock"},
		{"tunnel"},
		{"tunnel", "ls"},
		{"backup", "ls"},
		{"backup", "show"},
		{"key", "ls"},
		{"key", "revoke"},
		{"known", "ls"},
		{"known", "scan"},
		{"known", "rm"},
		{"agent", "ls"},
		{"askpass", "init"},
		{"pass", "ls"},
		{"template", "ls"},
		{"template", "show"},
		{"template", "save"},
		{"template", "rm"},
		{"settings"},
		{"settings", "set"},
		{"settings", "unset"},
		{"schema"},
		{"completion"},
		{"man"},
		{"help"},
		{"version"},
	}
	for _, cmdPath := range nonSSHConfigWriteCommands {
		args := append(append([]string{"__complete"}, cmdPath...), "--")
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, _ := parseCompletionOutput(t, out)
		names := completionNames(items)
		if slices.Contains(names, "--no-verify") {
			t.Fatalf("read-only / non-ssh_config command %v unexpectedly exposes --no-verify: flags=%v", cmdPath, names)
		}
	}
}

func TestCompletionPassSubcommandsAliasesFlagsAndSchema(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "pass-complete-exec")
	cfg := "Include extra\nHost nas\n  HostName 192.168.1.20\nHost *\n  User ops\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\n  User bad\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "extra"), []byte("Host db-1\n  HostName 10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Set secret_store=file so any accidental credential store access would attempt to read/create files.
	t.Setenv("SSHC_SECRET_STORE", "file")

	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"__complete", "pass", ""}, []string{"ls", "rm", "set"}},
		{[]string{"__completeNoDesc", "pass", ""}, []string{"ls", "rm", "set"}},
		{[]string{"__complete", "pass", "set", ""}, []string{"db-1", "nas"}},
		{[]string{"__complete", "pass", "rm", ""}, []string{"db-1", "nas"}},
		{[]string{"__complete", "pass", "set", "nas", ""}, nil},
		{[]string{"__complete", "pass", "rm", "nas", ""}, nil},
		{[]string{"__complete", "pass", "ls", ""}, nil},
		{[]string{"__complete", "schema", "pass", ""}, []string{"ls", "rm", "set"}},
	}
	for _, tc := range cases {
		out, diag, code := invoke(tc.args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", tc.args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != 4 {
			t.Fatalf("%v dir = %d, want 4", tc.args, dir)
		}
		if len(tc.want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", tc.args, got)
			}
		} else if !slices.Equal(got, tc.want) {
			t.Fatalf("%v got %v, want %v", tc.args, got, tc.want)
		}
	}

	// Flag completions for pass set and pass rm include --dry-run, --split, --all-aliases.
	for _, sub := range []string{"set", "rm"} {
		out, _, code := invoke("__complete", "pass", sub, "--")
		if code != 0 {
			t.Fatalf("pass %s -- failed: code=%d", sub, code)
		}
		items, dir := parseCompletionOutput(t, out)
		names := completionNames(items)
		if dir != 4 {
			t.Fatalf("pass %s -- dir = %d, want 4", sub, dir)
		}
		for _, wantFlag := range []string{"--dry-run", "--split", "--all-aliases"} {
			if !slices.Contains(names, wantFlag) {
				t.Fatalf("pass %s -- missing %s in %v", sub, wantFlag, names)
			}
		}
	}

	// Strictly read-only: no Match exec triggered and no ~/.config or ~/.local created.
	for _, p := range []string{sentinel, filepath.Join(home, ".config"), filepath.Join(home, ".local")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("pass completion created unexpected path %s", p)
		}
	}

	// Missing config degrades silently to empty candidates.
	emptyHome := isolateCleanEnv(t)
	_ = emptyHome
	out, _, code := invoke("__complete", "pass", "set", "")
	items, dir := parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || len(items) != 0 || strings.Contains(out, "{") {
		t.Fatalf("missing config pass completion = (%v, dir=%d, code=%d, out=%q)", items, dir, code, out)
	}
}

func TestCompletionConnectAliasesAndFilters(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "complete-match-exec")
	mainCfg := filepath.Join(sshDir, "config")
	incCfg := filepath.Join(sshDir, "extra")
	origMain := "\ufeffInclude extra\r\n# sshc: tags=prod,web group=work\r\nHost web-1 web-2\r\n  HostName 10.0.0.1\r\nHost * !excluded db-*\r\n  User ops\r\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\r\n  User bad\r\n"
	origInc := "# sshc: tags=db group=data\nHost db-main\n  HostName 10.0.0.2\n"
	if err := os.WriteFile(mainCfg, []byte(origMain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incCfg, []byte(origInc), 0o600); err != nil {
		t.Fatal(err)
	}

	assertComp := func(args []string, want []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != 4 {
			t.Fatalf("%v directive=%d, want 4 (NoFileComp)", args, dir)
		}
		if len(want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", args, got)
			}
			return
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%v got %v, want %v", args, got, want)
		}
	}

	// 1. Bare connect completes concrete aliases (main + Include) and excludes patterns.
	assertComp([]string{"__complete", "connect", ""}, []string{"db-main", "web-1", "web-2"})
	assertComp([]string{"__complete", "connect", "web"}, []string{"web-1", "web-2"})
	// 2. Second positional arg returns empty candidates.
	assertComp([]string{"__complete", "connect", "web-1", ""}, nil)
	// 3. --tag and --group complete real-time metadata, excluding already-selected tags.
	assertComp([]string{"__complete", "connect", "--tag", ""}, []string{"db", "prod", "web"})
	assertComp([]string{"__complete", "connect", "--tag", "prod", "--tag", ""}, []string{"db", "web"})
	assertComp([]string{"__complete", "connect", "--group", ""}, []string{"data", "work"})
	// 4. When --tag or --group is present, positional alias completion is suppressed.
	assertComp([]string{"__complete", "connect", "--tag", "prod", ""}, nil)
	assertComp([]string{"__complete", "connect", "--group", "work", ""}, nil)

	// 5. Updating config takes effect immediately without reloading completion.
	if err := os.WriteFile(incCfg, []byte("# sshc: tags=cache group=infra\nHost redis-1\n  HostName 10.0.0.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertComp([]string{"__complete", "connect", ""}, []string{"redis-1", "web-1", "web-2"})
	assertComp([]string{"__complete", "connect", "--tag", ""}, []string{"cache", "prod", "web"})
	assertComp([]string{"__complete", "connect", "--group", ""}, []string{"infra", "work"})

	// 6. Strictly read-only and never executes Match exec.
	if got, err := os.ReadFile(mainCfg); err != nil || string(got) != origMain {
		t.Fatalf("main config modified during completion: err=%v", err)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec ran during connect completion")
	}

	// 7. Missing config degrades silently to empty candidates + NoFileComp without creating files.
	missingCfg := filepath.Join(home, "no-such-config")
	assertComp([]string{"__complete", "--config", missingCfg, "connect", ""}, nil)
	assertComp([]string{"__complete", "--config", missingCfg, "connect", "--tag", ""}, nil)
	if _, err := os.Stat(missingCfg); !os.IsNotExist(err) {
		t.Fatalf("completion unexpectedly created missing config %s", missingCfg)
	}
}

func TestCompletionTunnelSubcommandsAliasesAndNames(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "tunnel-comp-match-exec")
	mainCfg := filepath.Join(sshDir, "config")
	incCfg := filepath.Join(sshDir, "extra")
	origMain := "\ufeffInclude extra\r\n# sshc: tags=prod tunnel.db=L:5432:localhost:5432 tunnel.socks=D:1080\r\nHost prod-db\r\n  HostName 10.0.0.1\r\n# sshc: tunnel.bad=X:123\r\nHost broken-meta\r\n  HostName 10.0.0.2\r\nHost dup-host\r\n  HostName 10.0.0.3\r\nHost dup-host\r\n  HostName 10.0.0.4\r\nHost * !excluded db-*\r\n  User ops\r\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\r\n  User bad\r\n"
	origInc := "# sshc: tunnel.web=R:8080:localhost:3000\nHost inc-app\n  HostName 10.0.0.5\n"
	if err := os.WriteFile(mainCfg, []byte(origMain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incCfg, []byte(origInc), 0o600); err != nil {
		t.Fatal(err)
	}

	assertComp := func(args []string, want []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != 4 {
			t.Fatalf("%v directive=%d, want 4 (NoFileComp)", args, dir)
		}
		if len(want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", args, got)
			}
			return
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%v got %v, want %v", args, got, want)
		}
	}

	// 1. `sshc tunnel <Tab>` returns subcommands + concrete aliases (no wildcards/negated).
	out, diag, code := invoke("__complete", "tunnel", "")
	if code != 0 {
		t.Fatalf("tunnel comp failed: code=%d out=%q diag=%q", code, out, diag)
	}
	items, dir := parseCompletionOutput(t, out)
	got := completionNames(items)
	if dir != 4 {
		t.Fatalf("tunnel comp dir=%d, want 4", dir)
	}
	for _, want := range []string{"add", "ls", "rm", "inc-app", "prod-db", "broken-meta", "dup-host"} {
		if !slices.Contains(got, want) {
			t.Fatalf("tunnel comp missing %q in %v", want, got)
		}
	}
	for _, forbidden := range []string{"*", "!excluded", "db-*"} {
		if slices.Contains(got, forbidden) {
			t.Fatalf("tunnel comp should exclude %q from %v", forbidden, got)
		}
	}

	// 2. `sshc tunnel <alias> <Tab>` and `sshc tunnel rm <alias> <Tab>` complete configured tunnel names.
	assertComp([]string{"__complete", "tunnel", "prod-db", ""}, []string{"db", "socks"})
	assertComp([]string{"__complete", "tunnel", "inc-app", ""}, []string{"web"})
	assertComp([]string{"__complete", "tunnel", "prod-db", "db", ""}, nil)
	assertComp([]string{"__complete", "tunnel", "rm", "prod-db", ""}, []string{"db", "socks"})
	assertComp([]string{"__complete", "tunnel", "rm", "prod-db", "s"}, []string{"socks"})
	assertComp([]string{"__complete", "tunnel", "rm", "prod-db", "db", ""}, nil)

	// 3. `tunnel add` & `tunnel ls` complete aliases at pos 0, empty at pos 1+.
	assertComp([]string{"__complete", "tunnel", "add", ""}, []string{"inc-app", "prod-db", "broken-meta", "dup-host"})
	assertComp([]string{"__complete", "tunnel", "add", "prod-db", ""}, nil)
	assertComp([]string{"__complete", "tunnel", "ls", ""}, []string{"inc-app", "prod-db", "broken-meta", "dup-host"})
	assertComp([]string{"__complete", "tunnel", "ls", "prod-db", ""}, nil)

	// 4. `tunnel add --` exposes local and global flags.
	flagOut, _, flagCode := invoke("__complete", "tunnel", "add", "--")
	if flagCode != 0 {
		t.Fatalf("tunnel add -- failed: %d %q", flagCode, flagOut)
	}
	flagItems, _ := parseCompletionOutput(t, flagOut)
	flagNames := completionNames(flagItems)
	for _, f := range []string{"--local", "--remote", "--dynamic", "--force", "--dry-run", "--split", "--all-aliases"} {
		if !slices.Contains(flagNames, f) {
			t.Fatalf("tunnel add flags missing %q in %v", f, flagNames)
		}
	}

	// 5. `schema tunnel ` completes add/ls/rm.
	assertComp([]string{"__complete", "schema", "tunnel", ""}, []string{"add", "ls", "rm"})

	// 6. Real-time reflection after adding/removing tunnels without reloading scripts.
	if err := os.WriteFile(incCfg, []byte("# sshc: tunnel.metrics=L:9090:localhost:9090\nHost inc-app\n  HostName 10.0.0.5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertComp([]string{"__complete", "tunnel", "inc-app", ""}, []string{"metrics"})
	assertComp([]string{"__complete", "tunnel", "rm", "inc-app", ""}, []string{"metrics"})

	// 7. Graceful degradation on broken metadata, ambiguous host, unknown host, missing config.
	assertComp([]string{"__complete", "tunnel", "broken-meta", ""}, nil)
	assertComp([]string{"__complete", "tunnel", "dup-host", ""}, nil)
	assertComp([]string{"__complete", "tunnel", "unknown-host", ""}, nil)
	assertComp([]string{"__complete", "tunnel", "rm", "broken-meta", ""}, nil)
	missingCfg := filepath.Join(home, "missing-cfg")
	assertComp([]string{"__complete", "--config", missingCfg, "tunnel", "prod-db", ""}, nil)
	if _, err := os.Stat(missingCfg); !os.IsNotExist(err) {
		t.Fatalf("completion created missing config")
	}

	// 8. Strictly read-only, original bytes preserved, Match exec never executed.
	if gotBytes, err := os.ReadFile(mainCfg); err != nil || string(gotBytes) != origMain {
		t.Fatalf("main config modified during tunnel completion")
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec ran during tunnel completion")
	}
}

func TestCompletionKeyRevokeAliasesTagsAndKeyPath(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("# sshc: tags=prod,web\nHost web-1\n  HostName 10.0.0.1\n\n# sshc: tags=prod,db\nHost db-1\n  HostName 10.0.0.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, code := invoke("__complete", "key", "")
	items, dir := parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Contains(completionNames(items), "revoke") {
		t.Fatalf("__complete key = %v dir=%d code=%d", items, dir, code)
	}

	out, _, code = invoke("__complete", "key", "revoke", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"web-1", "db-1"}) {
		t.Fatalf("__complete key revoke = %v dir=%d code=%d", items, dir, code)
	}

	// Suppresses positional aliases when --tag is already present.
	out, _, code = invoke("__complete", "key", "revoke", "--tag", "prod", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || len(items) != 0 {
		t.Fatalf("__complete key revoke --tag prod '' = %v dir=%d code=%d", items, dir, code)
	}

	// Completes tags for --tag and enables native file completion (:0) for --key.
	out, _, code = invoke("__complete", "key", "revoke", "--tag", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"db", "prod", "web"}) {
		t.Fatalf("__complete key revoke --tag = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "key", "revoke", "--key", "")
	_, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 0 {
		t.Fatalf("__complete key revoke --key directive = %d code=%d, want dir=0", dir, code)
	}

	// key rotate subcommand, alias, --type enum, --out file path, and schema key completion.
	out, _, code = invoke("__complete", "key", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Contains(completionNames(items), "rotate") {
		t.Fatalf("__complete key missing rotate = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "key", "rotate", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"web-1", "db-1"}) {
		t.Fatalf("__complete key rotate = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "key", "rotate", "web-1", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || len(items) != 0 {
		t.Fatalf("__complete key rotate second arg = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "key", "rotate", "--type", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Equal(completionNames(items), []string{"ed25519", "rsa", "ecdsa"}) {
		t.Fatalf("__complete key rotate --type = %v dir=%d code=%d", items, dir, code)
	}
	out, _, code = invoke("__complete", "key", "rotate", "--out", "")
	_, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 0 {
		t.Fatalf("__complete key rotate --out directive = %d code=%d, want dir=0", dir, code)
	}
	out, _, code = invoke("__complete", "schema", "key", "")
	items, dir = parseCompletionOutput(t, out)
	if code != 0 || dir != 4 || !slices.Contains(completionNames(items), "rotate") {
		t.Fatalf("__complete schema key missing rotate = %v dir=%d code=%d", items, dir, code)
	}
}

func TestCompletionKeyCopyAliasesFlagsAndKeyPath(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "keycopy-complete-match-exec")
	mainCfg := filepath.Join(sshDir, "config")
	incCfg := filepath.Join(sshDir, "extra")
	origMain := "\ufeffInclude extra\r\n# sshc: tags=prod,web group=work\r\nHost web-1 web-2\r\n  HostName 10.0.0.1\r\nHost * !excluded db-*\r\n  User ops\r\nMatch exec \"touch " + filepath.ToSlash(sentinel) + "\"\r\n  User bad\r\n"
	origInc := "# sshc: tags=db group=data\nHost db-main\n  HostName 10.0.0.2\n"
	if err := os.WriteFile(mainCfg, []byte(origMain), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incCfg, []byte(origInc), 0o600); err != nil {
		t.Fatal(err)
	}

	assertComp := func(args []string, wantDir int, want []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != wantDir {
			t.Fatalf("%v directive=%d, want %d (out=%q)", args, dir, wantDir, out)
		}
		if len(want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", args, got)
			}
			return
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%v got %v, want %v", args, got, want)
		}
	}

	// 1. Bare key copy completes concrete aliases (main + Include) and excludes patterns.
	assertComp([]string{"__complete", "key", "copy", ""}, 4, []string{"db-main", "web-1", "web-2"})
	assertComp([]string{"__complete", "key", "copy", "web"}, 4, []string{"web-1", "web-2"})
	assertComp([]string{"__complete", "key", "copy", "web-1", ""}, 4, nil)

	// 2. --tag and --group complete real-time metadata and suppress positional alias completion.
	assertComp([]string{"__complete", "key", "copy", "--tag", ""}, 4, []string{"db", "prod", "web"})
	assertComp([]string{"__complete", "key", "copy", "--tag", "prod", "--tag", ""}, 4, []string{"db", "web"})
	assertComp([]string{"__complete", "key", "copy", "--group", ""}, 4, []string{"data", "work"})
	assertComp([]string{"__complete", "key", "copy", "--tag", "prod", ""}, 4, nil)
	assertComp([]string{"__complete", "key", "copy", "--group", "work", ""}, 4, nil)

	// 3. --key enables native file path completion (:0).
	assertComp([]string{"__complete", "key", "copy", "--key", ""}, 0, nil)

	// 4. Flag completion includes all new key copy flags.
	flagOut, _, flagCode := invoke("__complete", "key", "copy", "--")
	if flagCode != 0 {
		t.Fatalf("__complete key copy -- failed: code=%d out=%q", flagCode, flagOut)
	}
	flagItems, flagDir := parseCompletionOutput(t, flagOut)
	flagNames := completionNames(flagItems)
	if flagDir != 4 {
		t.Fatalf("flag completion directive=%d want 4", flagDir)
	}
	for _, wantFlag := range []string{"--bind", "--split", "--all-aliases", "--force", "--tag", "--group", "--port", "--key", "--dry-run", "--timeout"} {
		if !slices.Contains(flagNames, wantFlag) {
			t.Fatalf("key copy flag completion missing %s: %v", wantFlag, flagNames)
		}
	}

	// 5. Updating config takes effect immediately; zero writes; Match exec never runs.
	if err := os.WriteFile(incCfg, []byte("# sshc: tags=cache group=infra\nHost redis-1\n  HostName 10.0.0.9\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertComp([]string{"__complete", "key", "copy", ""}, 4, []string{"redis-1", "web-1", "web-2"})
	if got, err := os.ReadFile(mainCfg); err != nil || string(got) != origMain {
		t.Fatalf("main config modified during key copy completion: err=%v", err)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec ran during key copy completion")
	}
}

func TestCompletionBackupLiveAndDegraded(t *testing.T) {
	home := isolateCleanEnv(t)
	state := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", state)
	t.Setenv("PATH", home) // no ssh

	assertComp := func(args []string, wantDir int, want []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != wantDir {
			t.Fatalf("%v directive=%d, want %d (out=%q)", args, dir, wantDir, out)
		}
		if len(want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", args, got)
			}
			return
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%v got %v, want %v", args, got, want)
		}
	}

	// 1. Missing backup directory -> empty candidates, NoFileComp, zero writes.
	assertComp([]string{"__complete", "backup", ""}, 4, []string{"ls", "restore", "show"})
	assertComp([]string{"__complete", "schema", "backup", ""}, 4, []string{"ls", "restore", "show"})
	assertComp([]string{"__complete", "backup", "ls", ""}, 0, nil)
	assertComp([]string{"__complete", "backup", "ls", "~/.ssh/config", ""}, 4, nil)
	assertComp([]string{"__complete", "backup", "show", ""}, 4, nil)
	assertComp([]string{"__complete", "backup", "restore", ""}, 4, nil)
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("completion unexpectedly created state dir: %v", err)
	}

	// 2. Create real backups via CLI edits and verify live ID completion (newest-first).
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web\n  Port 22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, code := invoke("set", "web", "Port", "2201"); code != 0 {
		t.Fatalf("first set failed: %d", code)
	}
	if _, _, code := invoke("set", "web", "Port", "2202"); code != 0 {
		t.Fatalf("second set failed: %d", code)
	}
	assertComp([]string{"__complete", "backup", "show", ""}, 4, []string{"2", "1"})
	assertComp([]string{"__complete", "backup", "restore", ""}, 4, []string{"2", "1"})
	assertComp([]string{"__complete", "backup", "show", "2", ""}, 4, nil)
	assertComp([]string{"__complete", "backup", "restore", "2", ""}, 4, nil)

	// Flag completion for backup restore includes --yes and --dry-run.
	flagOut, _, flagCode := invoke("__complete", "backup", "restore", "--")
	if flagCode != 0 {
		t.Fatalf("__complete backup restore -- failed: %d %q", flagCode, flagOut)
	}
	flagItems, flagDir := parseCompletionOutput(t, flagOut)
	flagNames := completionNames(flagItems)
	if flagDir != 4 || !slices.Contains(flagNames, "--yes") || !slices.Contains(flagNames, "--dry-run") {
		t.Fatalf("backup restore flags mismatch: dir=%d flags=%v", flagDir, flagNames)
	}

	// 3. Corrupted backup record -> silent degradation (empty candidates, exit 0, no error text on stdout).
	backupDir := filepath.Join(state, "sshc", "backups")
	if err := os.WriteFile(filepath.Join(backupDir, "0000000000000099.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertComp([]string{"__complete", "backup", "show", ""}, 4, nil)
	assertComp([]string{"__complete", "backup", "restore", ""}, 4, nil)
}

func TestCompletionImportAndSchemaImport(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("PATH", home) // no ssh
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	assertComp := func(args []string, wantDir int, want []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		got := completionNames(items)
		if dir != wantDir {
			t.Fatalf("%v directive=%d, want %d (out=%q)", args, dir, wantDir, out)
		}
		if len(want) == 0 {
			if len(got) != 0 {
				t.Fatalf("%v got %v, want empty", args, got)
			}
			return
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%v got %v, want %v", args, got, want)
		}
	}

	assertComp([]string{"__complete", "import", ""}, 4, []string{"json"})
	assertComp([]string{"__complete", "schema", "import", ""}, 4, []string{"json"})
	assertComp([]string{"__complete", "import", "json", ""}, 0, nil)
	assertComp([]string{"__complete", "import", "json", "hosts.json", ""}, 4, nil)
	assertComp([]string{"__complete", "import", "json", "--file", ""}, 0, nil)

	flagOut, _, flagCode := invoke("__complete", "import", "json", "--")
	if flagCode != 0 {
		t.Fatalf("__complete import json -- failed: %d %q", flagCode, flagOut)
	}
	flagItems, flagDir := parseCompletionOutput(t, flagOut)
	flagNames := completionNames(flagItems)
	if flagDir != 4 || !slices.Contains(flagNames, "--file") || !slices.Contains(flagNames, "--overwrite") || !slices.Contains(flagNames, "--dry-run") {
		t.Fatalf("import json flags mismatch: dir=%d flags=%v", flagDir, flagNames)
	}

	// Zero directories created when config is missing.
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatalf("import completion modified empty home: entries=%v err=%v", entries, err)
	}

	// Broken config.toml degrades silently without leaking JSON errors on stdout.
	t.Setenv("XDG_CONFIG_HOME", "")
	writeConfigTOML(t, home, "color = [broken\n")
	assertComp([]string{"__complete", "import", ""}, 4, []string{"json"})
	assertComp([]string{"__complete", "import", "json", ""}, 0, nil)
	assertComp([]string{"__complete", "schema", "import", ""}, 4, []string{"json"})
}

func TestCompletionAskpassAndShellFlag(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("PATH", t.TempDir()) // missing ssh

	assertComp := func(args []string, wantDir int, wantNames []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 {
			t.Fatalf("%v: exit=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		names := completionNames(items)
		if dir != wantDir {
			t.Fatalf("%v: dir=%d want %d (items=%v)", args, dir, wantDir, names)
		}
		if !slices.Equal(names, wantNames) {
			t.Fatalf("%v: names=%v want %v", args, names, wantNames)
		}
	}

	// Root completion includes askpass and excludes hidden __askpass.
	rootOut, _, rootCode := invoke("__complete", "")
	if rootCode != 0 {
		t.Fatalf("__complete root failed: %d %q", rootCode, rootOut)
	}
	rootItems, _ := parseCompletionOutput(t, rootOut)
	rootNames := completionNames(rootItems)
	if !slices.Contains(rootNames, "askpass") || slices.Contains(rootNames, "__askpass") {
		t.Fatalf("root completions unexpected: %v", rootNames)
	}

	// Subcommand, --shell enum values, prefix match, positional empty, and schema askpass.
	assertComp([]string{"__complete", "askpass", ""}, 4, []string{"init"})
	assertComp([]string{"__complete", "askpass", "init", "--shell", ""}, 4, []string{"bash", "zsh", "fish", "powershell"})
	assertComp([]string{"__complete", "askpass", "init", "--shell", "p"}, 4, []string{"powershell"})
	assertComp([]string{"__complete", "askpass", "init", ""}, 4, nil)
	assertComp([]string{"__complete", "schema", "askpass", ""}, 4, []string{"init"})

	// Corrupted config.toml degrades silently without error on stdout.
	cfgDir := filepath.Join(home, "bad-cfg", "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.toml"), []byte("invalid = [toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "bad-cfg"))
	assertComp([]string{"__complete", "askpass", ""}, 4, []string{"init"})
	assertComp([]string{"__complete", "askpass", "init", "--shell", ""}, 4, []string{"bash", "zsh", "fish", "powershell"})
}

func TestCompletionTemplatesAndSetTemplateFlag(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := "Host web-1\n  HostName 10.0.0.1\nHost db-1\n  HostName 10.0.0.2\nHost *\n  User ops\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	assertComp := func(args []string, wantDir int, wantNames []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 || strings.Contains(out, "{") {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		names := completionNames(items)
		if dir != wantDir {
			t.Fatalf("%v: dir=%d want %d (items=%v)", args, dir, wantDir, names)
		}
		if !slices.Equal(names, wantNames) {
			t.Fatalf("%v: names=%v want %v", args, names, wantNames)
		}
	}

	// Missing templates.toml: read-only, creates no ~/.config, still completes built-in multiplex for show & --template, empty for rm.
	assertComp([]string{"__complete", "template", ""}, 4, []string{"ls", "rm", "save", "show"})
	assertComp([]string{"__complete", "template", "show", ""}, 4, []string{"multiplex"})
	assertComp([]string{"__complete", "template", "rm", ""}, 4, nil)
	assertComp([]string{"__complete", "template", "save", "foo", "--from", ""}, 4, []string{"web-1", "db-1"})
	assertComp([]string{"__complete", "add", "demo", "--template", ""}, 4, []string{"multiplex"})
	assertComp([]string{"__complete", "set", "web-1", "--template", ""}, 4, []string{"multiplex"})
	assertComp([]string{"__complete", "set", "web-1", "--template", "m"}, 4, []string{"multiplex"})
	if _, err := os.Stat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatalf("template completion unexpectedly created ~/.config: %v", err)
	}

	// `set --` includes --template.
	setFlagOut, _, setFlagCode := invoke("__complete", "set", "--")
	if setFlagCode != 0 {
		t.Fatalf("set -- completion failed: %d %q", setFlagCode, setFlagOut)
	}
	setFlagItems, setFlagDir := parseCompletionOutput(t, setFlagOut)
	if setFlagDir != 4 || !slices.Contains(completionNames(setFlagItems), "--template") {
		t.Fatalf("set -- missing --template: dir=%d items=%v", setFlagDir, setFlagItems)
	}

	// With user templates saved in templates.toml: show/--template list built-in + user sorted; rm lists user only.
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tplTOML := "version = 1\n\n[templates.bastion]\noptions = [{ key = \"User\", value = \"jump\" }]\n\n[templates.prod-web]\noptions = [{ key = \"User\", value = \"deploy\" }]\n"
	tplPath := filepath.Join(cfgDir, "templates.toml")
	if err := os.WriteFile(tplPath, []byte(tplTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	assertComp([]string{"__complete", "template", "show", ""}, 4, []string{"bastion", "multiplex", "prod-web"})
	assertComp([]string{"__complete", "template", "show", "multiplex", ""}, 4, nil)
	assertComp([]string{"__complete", "template", "rm", ""}, 4, []string{"bastion", "prod-web"})
	assertComp([]string{"__complete", "template", "rm", "bastion", ""}, 4, nil)
	assertComp([]string{"__complete", "add", "demo", "--template", ""}, 4, []string{"bastion", "multiplex", "prod-web"})
	assertComp([]string{"__complete", "set", "web-1", "--template", ""}, 4, []string{"bastion", "multiplex", "prod-web"})

	// Corrupted templates.toml degrades silently: show/--template still complete built-in multiplex, rm returns empty, zero stdout errors.
	if err := os.WriteFile(tplPath, []byte("version = 1\nbroken = [toml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	assertComp([]string{"__complete", "template", "show", ""}, 4, []string{"multiplex"})
	assertComp([]string{"__complete", "template", "rm", ""}, 4, nil)
	assertComp([]string{"__complete", "add", "demo", "--template", ""}, 4, []string{"multiplex"})
	assertComp([]string{"__complete", "set", "web-1", "--template", ""}, 4, []string{"multiplex"})
}

func TestCompletionCodeAndConnectTerminal(t *testing.T) {
	home := isolateCleanEnv(t)
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "match_exec_ran")
	mainCfg := "Include conf.d/*.conf\n\n" +
		"Match exec \"touch " + marker + "\"\n" +
		"  User evil\n\n" +
		"Host web-1 web-2\n" +
		"  HostName 10.0.0.1\n\n" +
		"Host nas *.home\n" +
		"  HostName 10.0.0.2\n\n" +
		"Host !old db-*\n" +
		"  User dba\n\n" +
		"Host *\n" +
		"  ServerAliveInterval 30\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confD, "extra.conf"), []byte("Host api-1\n  HostName 10.0.0.3\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	assertComp := func(args []string, wantDir int, wantNames []string) {
		t.Helper()
		out, diag, code := invoke(args...)
		if code != 0 || strings.Contains(out, "{") {
			t.Fatalf("%v failed: code=%d out=%q diag=%q", args, code, out, diag)
		}
		items, dir := parseCompletionOutput(t, out)
		names := completionNames(items)
		if dir != wantDir {
			t.Fatalf("%v: dir=%d want %d (items=%v)", args, dir, wantDir, names)
		}
		if !slices.Equal(names, wantNames) {
			t.Fatalf("%v: names=%v want %v", args, names, wantNames)
		}
	}

	// 1. connect -- flags include --new-window, --terminal, --tag, --group
	out, _, code := invoke("__complete", "connect", "--")
	if code != 0 {
		t.Fatalf("__complete connect -- failed: code=%d out=%q", code, out)
	}
	items, dir := parseCompletionOutput(t, out)
	connFlags := completionNames(items)
	if dir != 4 {
		t.Fatalf("connect -- dir=%d want 4", dir)
	}
	for _, want := range []string{"--new-window", "--terminal", "--tag", "--group"} {
		if !slices.Contains(connFlags, want) {
			t.Errorf("connect -- missing %q: %v", want, connFlags)
		}
	}

	// 2. connect --terminal enum values (full list, prefix w, =k, and __completeNoDesc)
	allTerms := []string{"gnome-terminal", "iterm2", "kitty", "terminal", "wezterm", "windows-terminal"}
	assertComp([]string{"__complete", "connect", "--terminal", ""}, 4, allTerms)
	assertComp([]string{"__completeNoDesc", "connect", "--terminal", ""}, 4, allTerms)
	assertComp([]string{"__complete", "connect", "web-1", "--terminal", "w"}, 4, []string{"wezterm", "windows-terminal"})
	assertComp([]string{"__complete", "connect", "--terminal=k"}, 4, []string{"kitty"})

	// 3. code first positional arg completes concrete aliases (including Include, excluding patterns/negations)
	assertComp([]string{"__complete", "code", ""}, 4, []string{"api-1", "web-1", "web-2", "nas"})
	assertComp([]string{"__complete", "code", "web"}, 4, []string{"web-1", "web-2"})
	assertComp([]string{"__completeNoDesc", "code", "a"}, 4, []string{"api-1"})

	// 4. code second positional arg (remote path) returns empty candidates with NoFileComp (no local file leakage)
	assertComp([]string{"__complete", "code", "web-1", ""}, 4, nil)
	assertComp([]string{"__complete", "code", "web-1", "/"}, 4, nil)

	// 5. schema c includes code
	assertComp([]string{"__complete", "schema", "c"}, 4, []string{"check", "cmd", "code", "completion", "cp"})

	// Match exec was never triggered.
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("Match exec ran during completion")
	}

	// 6. Silent degradation when ~/.ssh/config is missing, PATH has no ssh/code, and config.toml is corrupted.
	emptyHome := t.TempDir()
	t.Setenv("HOME", emptyHome)
	t.Setenv("USERPROFILE", emptyHome)
	t.Setenv("PATH", emptyHome)
	badXDG := filepath.Join(t.TempDir(), "xdg-cfg")
	if err := os.MkdirAll(filepath.Join(badXDG, "sshc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badXDG, "sshc", "config.toml"), []byte("broken = [toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", badXDG)
	t.Setenv("XDG_STATE_HOME", filepath.Join(emptyHome, "state"))

	assertComp([]string{"__complete", "connect", "--terminal", ""}, 4, allTerms)
	assertComp([]string{"__complete", "code", ""}, 4, nil)
	assertComp([]string{"__complete", "code", "web-1", ""}, 4, nil)

	// No ~/.ssh or state dir created during completion.
	if entries, err := os.ReadDir(emptyHome); err != nil || len(entries) != 0 {
		t.Fatalf("completion created unexpected files in empty HOME: %v %v", entries, err)
	}
}

func TestCompletionDescriptionsLocalizedByLangPrecedence(t *testing.T) {
	t.Parallel()

	runComp := func(home string, env map[string]string, args ...string) (string, string, int) {
		var out, diag bytes.Buffer
		code := runWithConfig(args, &out, &diag, runConfig{
			getenv:      mapEnv(env),
			userHomeDir: func() (string, error) { return home, nil },
		})
		return out.String(), diag.String(), code
	}

	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "sshc")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(cfgDir, "config.toml")
	rawZH := []byte("\xef\xbb\xbflang = \"zh-CN\"\r\n")
	if err := os.WriteFile(cfgPath, rawZH, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. LANG=en_US.UTF-8 + config.toml lang = "zh-CN" -> Chinese descriptions across commands, nested commands, and flags (including --help).
	envEN := map[string]string{"LANG": "en_US.UTF-8"}
	outRoot, _, code := runComp(home, envEN, "__complete", "")
	if code != 0 {
		t.Fatalf("__complete root zh failed: %d %q", code, outRoot)
	}
	items, dir := parseCompletionOutput(t, outRoot)
	if dir != 4 || !slices.Contains(items, "ls\t列出主机") || !slices.Contains(items, "settings\t查看当前生效的 sshc 设置与来源") {
		t.Fatalf("root completion missing Chinese descriptions: dir=%d items=%v", dir, items)
	}

	outFlags, _, code := runComp(home, envEN, "__complete", "--")
	if code != 0 {
		t.Fatalf("__complete root flags zh failed: %d %q", code, outFlags)
	}
	flagItems, dir := parseCompletionOutput(t, outFlags)
	if dir != 4 || !slices.Contains(flagItems, "--color\t颜色输出 (auto, always, never)") || !slices.Contains(flagItems, "--help\t显示帮助") {
		t.Fatalf("root flag completion missing Chinese descriptions: dir=%d items=%v", dir, flagItems)
	}

	outLSFlags, _, code := runComp(home, envEN, "__complete", "ls", "--")
	if code != 0 {
		t.Fatalf("__complete ls flags zh failed: %d %q", code, outLSFlags)
	}
	lsFlagItems, dir := parseCompletionOutput(t, outLSFlags)
	if dir != 4 || !slices.Contains(lsFlagItems, "--all\t显示模式块") || !slices.Contains(lsFlagItems, "--help\t显示帮助") || !slices.Contains(lsFlagItems, "--tag\t按标签筛选主机（可重复，取交集）") {
		t.Fatalf("ls flag completion missing Chinese descriptions: dir=%d items=%v", dir, lsFlagItems)
	}

	outSettings, _, code := runComp(home, envEN, "__complete", "settings", "")
	if code != 0 {
		t.Fatalf("__complete settings subcommands zh failed: %d %q", code, outSettings)
	}
	settingsItems, dir := parseCompletionOutput(t, outSettings)
	if dir != 4 || !slices.Contains(settingsItems, "set\t修改 config.toml 中的 sshc 设置") || !slices.Contains(settingsItems, "unset\t从 config.toml 移除 sshc 设置以恢复默认值") {
		t.Fatalf("settings subcommand completion missing Chinese descriptions: dir=%d items=%v", dir, settingsItems)
	}

	// __completeNoDesc keeps descriptions omitted even when Chinese is active.
	outNoDesc, _, code := runComp(home, envEN, "__completeNoDesc", "")
	if code != 0 {
		t.Fatalf("__completeNoDesc failed: %d %q", code, outNoDesc)
	}
	noDescItems, dir := parseCompletionOutput(t, outNoDesc)
	if dir != 4 || !slices.Contains(noDescItems, "ls") {
		t.Fatalf("__completeNoDesc unexpected: dir=%d items=%v", dir, noDescItems)
	}
	for _, it := range noDescItems {
		if strings.Contains(it, "\t") {
			t.Fatalf("__completeNoDesc unexpectedly included description: %q", it)
		}
	}

	// 2. SSHC_LANG=en or inline --lang en switches completion descriptions back to English.
	outEnvEN, _, code := runComp(home, map[string]string{"LANG": "en_US.UTF-8", "SSHC_LANG": "en"}, "__complete", "")
	if code != 0 {
		t.Fatalf("__complete SSHC_LANG=en failed: %d %q", code, outEnvEN)
	}
	envENItems, _ := parseCompletionOutput(t, outEnvEN)
	if !slices.Contains(envENItems, "ls\tList hosts") {
		t.Fatalf("SSHC_LANG=en did not switch descriptions to English: %v", envENItems)
	}

	outFlagEN, _, code := runComp(home, envEN, "__complete", "--lang", "en", "")
	if code != 0 {
		t.Fatalf("__complete --lang en failed: %d %q", code, outFlagEN)
	}
	flagENItems, _ := parseCompletionOutput(t, outFlagEN)
	if !slices.Contains(flagENItems, "ls\tList hosts") {
		t.Fatalf("--lang en did not switch descriptions to English: %v", flagENItems)
	}

	// Completing the --lang flag value itself must not misinterpret partial value as committed flag.
	outLangVal, _, code := runComp(home, envEN, "__complete", "--lang", "")
	if code != 0 {
		t.Fatalf("__complete --lang value failed: %d %q", code, outLangVal)
	}
	langValItems, dir := parseCompletionOutput(t, outLangVal)
	if dir != 4 || !slices.Equal(completionNames(langValItems), []string{"en", "zh-CN"}) {
		t.Fatalf("__complete --lang value = %v dir=%d", langValItems, dir)
	}

	// 3. Invalid lang = "fr" silently falls back to system locale without polluting stdout with warnings/errors.
	if err := os.WriteFile(cfgPath, []byte("lang = \"fr\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outFrZH, _, code := runComp(home, map[string]string{"LANG": "zh_CN.UTF-8"}, "__complete", "")
	if code != 0 || strings.Contains(outFrZH, "invalid_value") || strings.Contains(outFrZH, "取值无效") {
		t.Fatalf("lang=fr zh locale polluted stdout: code=%d out=%q", code, outFrZH)
	}
	if frZHItems, _ := parseCompletionOutput(t, outFrZH); !slices.Contains(frZHItems, "ls\t列出主机") {
		t.Fatalf("lang=fr zh locale missing Chinese desc: %v", frZHItems)
	}
	outFrEN, _, code := runComp(home, map[string]string{"LANG": "en_US.UTF-8"}, "__complete", "")
	if code != 0 || strings.Contains(outFrEN, "invalid_value") || strings.Contains(outFrEN, "Invalid value") {
		t.Fatalf("lang=fr en locale polluted stdout: code=%d out=%q", code, outFrEN)
	}
	if frENItems, _ := parseCompletionOutput(t, outFrEN); !slices.Contains(frENItems, "ls\tList hosts") {
		t.Fatalf("lang=fr en locale missing English desc: %v", frENItems)
	}

	// 4. `sshc completion --help` also honors config.toml lang without creating files.
	if err := os.WriteFile(cfgPath, rawZH, 0o600); err != nil {
		t.Fatal(err)
	}
	helpOut, helpDiag, helpCode := runComp(home, envEN, "completion", "--help")
	if helpCode != 0 || helpDiag != "" || !strings.Contains(helpOut, "生成 shell 补全脚本") {
		t.Fatalf("completion --help with config.toml lang=zh-CN: code=%d out=%q diag=%q", helpCode, helpOut, helpDiag)
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(after, rawZH) {
		t.Fatalf("completion altered config.toml: err=%v", err)
	}
}

func TestCompletionCommandTreeAllVisibleCommandsAndFlagsHaveChineseDescriptions(t *testing.T) {
	t.Parallel()

	var captured *cobra.Command
	var out, diag bytes.Buffer
	code := runWithConfig([]string{"__complete", ""}, &out, &diag, runConfig{
		getenv:      mapEnv(map[string]string{"SSHC_LANG": "zh-CN"}),
		userHomeDir: func() (string, error) { return t.TempDir(), nil },
		onCommandTree: func(root *cobra.Command) {
			captured = root
		},
	})
	if code != 0 || captured == nil {
		t.Fatalf("capture tree failed: code=%d diag=%q", code, diag.String())
	}

	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Hidden {
			return
		}
		if c.Parent() != nil && commandSummaryZH(c) == "" {
			t.Errorf("visible command %q missing Chinese summary annotation", c.CommandPath())
		}
		for _, f := range collectVisibleFlags(c) {
			if flagDescriptionZH(c, f) == "" {
				t.Errorf("visible flag --%s on %q missing Chinese description", f.Name, c.CommandPath())
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(captured)
}
