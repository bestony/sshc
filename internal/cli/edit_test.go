package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
)

// Capture every file under the isolated home, including state and private backups.
func homeFiles(t *testing.T, home string) map[string]string {
	t.Helper()
	out := map[string]string{}
	e := filepath.WalkDir(home, func(p string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			out[p] = "/"
			return nil
		}
		data, e := os.ReadFile(p)
		out[p] = string(data)
		return e
	})
	if e != nil {
		t.Fatal(e)
	}
	return out
}
func cliOKEnvelope(t *testing.T, args ...string) (map[string]any, map[string]any) {
	t.Helper()
	out, diag, code := invoke(append(args, "--json")...)
	var env map[string]any
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &env) != nil || env["schema"] != "sshc/v1" || env["ok"] != true {
		t.Fatalf("%v: %v %s %s", args, code, out, diag)
	}
	if cmd, _ := env["command"].(string); cmd == "" {
		t.Fatalf("%v: missing envelope command: %s", args, out)
	}
	if _, hasErr := env["error"]; hasErr && env["error"] != nil {
		t.Fatalf("%v: unexpected envelope error: %s", args, out)
	}
	if _, ok := env["warnings"].([]any); !ok {
		t.Fatalf("%v: missing envelope warnings array: %s", args, out)
	}
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("%v: missing envelope data object: %s", args, out)
	}
	return env, data
}
func cliOK(t *testing.T, args ...string) map[string]any {
	t.Helper()
	_, data := cliOKEnvelope(t, args...)
	return data
}
func cliError(t *testing.T, status int, key string, args ...string) {
	t.Helper()
	out, diag, code := invoke(append(args, "--output", "json")...)
	var v schema.Envelope[struct{}]
	if code != status || diag != "" || json.Unmarshal([]byte(out), &v) != nil || v.Error == nil || v.Error.Code != key || v.Schema != "sshc/v1" || v.OK || v.Data != nil || v.Warnings == nil {
		t.Fatalf("%v: %d %s %s", args, code, out, diag)
	}
}
func TestAllEditsAndPreviews(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	dir := filepath.Join(home, ".ssh")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	root := filepath.Join(dir, "config")
	child := filepath.Join(dir, "work")
	orig := "\xef\xbb\xbfHost db-main\r\n\tPort = 2222  # note\r\n    IdentityFile a\n    IdentityFile b\n\n# next\nHost other\n    User root"
	rootBytes := "Include work\nHost *\n ServerAliveInterval 30\n"
	for path, s := range map[string]string{root: rootBytes, child: orig} {
		if e := os.WriteFile(path, []byte(s), 0600); e != nil {
			t.Fatal(e)
		}
	}
	run := func(args ...string) map[string]any {
		t.Helper()
		// Fixture deliberately uses a UTF-8 BOM in `work`, which real OpenSSH rejects;
		// pass --no-verify to test lossless BOM round-trip editing.
		withFlag := append(append([]string{}, args...), "--no-verify")
		before := homeFiles(t, home)
		d := cliOK(t, append(append([]string{}, withFlag...), "--dry-run")...)
		if d["changed"] != false || d["backup"] != nil || !strings.Contains(d["diff"].(string), "@@") || !reflect.DeepEqual(before, homeFiles(t, home)) {
			t.Fatal(args, d)
		}
		env, d := cliOKEnvelope(t, withFlag...)
		if env["command"] != args[0] || d["changed"] != true || d["backup"] == nil {
			t.Fatal(env)
		}
		return d
	}
	run("add", "staging", "--hostname", "10.0.2.5", "--user", "ubuntu", "--port", "22", "--tag", "staging", "--group", "work")
	data, _ := os.ReadFile(root)
	if !strings.Contains(string(data), "Include work\n# sshc: tags=staging group=work\nHost staging\n") || !strings.Contains(string(data), "    Port 22\nHost *") {
		t.Fatal(string(data))
	}
	run("set", "db-main", "Port", "2223")
	data, _ = os.ReadFile(child)
	if string(data) != strings.Replace(orig, "2222", "2223", 1) {
		t.Fatal(string(data))
	}
	run("set", "db-main", "-o", "serveraliveinterval=60")
	run("unset", "db-main", "ServerAliveInterval")
	run("rename", "db-main", "renamed")
	run("cp", "renamed", "copy", "--hostname", "example.local")
	run("undo")
	run("undo")
	b, _ := os.ReadFile(child)
	if string(b) != strings.Replace(orig, "2222", "2223", 1) {
		t.Fatal(string(b))
	}
	run("rm", "staging", "--yes")
	run("undo")
	for range 4 {
		run("undo")
	}
	if got, _ := os.ReadFile(root); string(got) != rootBytes {
		t.Fatal(string(got))
	}
	if got, _ := os.ReadFile(child); string(got) != orig {
		t.Fatal(string(got))
	}
	cliError(t, 1, "nothing_to_undo", "undo")
}
func TestSharedBlocksAndInvalidEdits(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	os.Mkdir(dir, 0700)
	file := filepath.Join(dir, "config")
	if e := os.WriteFile(file, []byte("Host a b\n Port 22\nHost c *.corp !d\nHost *\n User fallback\n"), 0600); e != nil {
		t.Fatal(e)
	}
	before := homeFiles(t, home)
	for _, v := range []struct {
		key  string
		args []string
	}{
		{"multi_alias_block", []string{"set", "a", "Port", "23"}}, {"multi_alias_block", []string{"unset", "a", "Port"}}, {"multi_alias_block", []string{"rm", "a", "--yes"}}, {"multi_alias_block", []string{"rename", "a", "new"}}, {"multi_alias_block", []string{"cp", "a", "new"}}, {"host_exists", []string{"add", "b"}}, {"host_exists", []string{"cp", "a", "b"}}, {"host_exists", []string{"rename", "a", "c"}}} {
		cliError(t, 1, v.key, v.args...)
	}
	cliError(t, 2, "invalid_usage", "set", "c", "Port", "23", "--split")
	cliError(t, 2, "invalid_value", "set", "a", "Port", "abc", "--all-aliases")
	cliError(t, 2, "invalid_value", "add", "new", "--group", "x\nHost other")
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("rejected edits changed files")
	}
	cliOK(t, "set", "a", "Port", "23", "--all-aliases")
	cliOK(t, "set", "a", "Port", "24", "--split")
	if _, err := exec.LookPath("ssh"); err == nil {
		// Default post-write ssh -G verification rejects invalid Port abc and restores byte-for-byte.
		beforeReject, _ := os.ReadFile(file)
		cliError(t, 1, "config_rejected", "set", "a", "Port", "abc", "--force")
		if afterReject, _ := os.ReadFile(file); !bytes.Equal(afterReject, beforeReject) {
			t.Fatalf("config_rejected did not restore file byte-for-byte:\ngot:  %q\nwant: %q", string(afterReject), string(beforeReject))
		}
	}
	cliOK(t, "set", "a", "Port", "abc", "--force", "--no-verify")
	b, _ := os.ReadFile(file)
	if !strings.Contains(string(b), "Host b\n Port 23\nHost a\n Port abc\n") {
		t.Fatal(string(b))
	}
	cliError(t, 1, "confirmation_required", "rm", "a")
}
func TestNewFileAndUndoConflict(t *testing.T) {
	home := isolateCleanEnv(t)
	before := homeFiles(t, home)
	cliOK(t, "add", "new", "--dry-run")
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("preview created files")
	}
	cliOK(t, "add", "new")
	file := filepath.Join(home, ".ssh", "config")
	b, e := os.ReadFile(file)
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(file, []byte("Host external\n"), 0600)
	before = homeFiles(t, home)
	cliError(t, 1, "concurrent_modification", "undo")
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("conflict modified files")
	}
	os.WriteFile(file, b, 0600)
	cliOK(t, "undo")
	if _, e := os.Stat(file); !os.IsNotExist(e) {
		t.Fatal(e)
	}
}

// Keep the pipe writer open throughout the command. Release a blocked read on
// timeout so that a confirmation regression fails the test without hanging CI.
func openConfirmationPipe(t *testing.T, input string) *os.File {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close(); w.Close() })
	if _, err := w.WriteString(input); err != nil {
		t.Fatal(err)
	}
	timer := time.AfterFunc(5*time.Second, func() { w.Close() })
	t.Cleanup(func() {
		if !timer.Stop() {
			t.Error("rm waited for stdin")
		}
	})
	return r
}

func confirmationFile(t *testing.T, reply string) *os.File {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, []byte(reply), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func invokeRm(t *testing.T, input *os.File, prober terminal.Prober, flags ...string) (string, string, int) {
	t.Helper()
	stdin := os.Stdin
	os.Stdin = input
	defer func() { os.Stdin = stdin }()
	var out, diag bytes.Buffer
	code := runWithConfig(append([]string{"rm", "test"}, flags...), &out, &diag, runConfig{streamOpts: ui.StreamOptions{Prober: prober}})
	return out.String(), diag.String(), code
}

func TestConfirmation(t *testing.T) {
	for _, reply := range []string{"", "\n", "y\n", "yes\n"} {
		t.Run("reply="+strings.TrimSuffix(reply, "\n"), func(t *testing.T) {
			home := isolateCleanEnv(t)
			t.Setenv("SSHC_LANG", "en")
			cliOK(t, "add", "test")
			before := homeFiles(t, home)
			input := confirmationFile(t, reply)
			prober := terminal.NewProber(func(fd int) bool { return uintptr(fd) == input.Fd() }, nil, nil, nil)
			out, diag, code := invokeRm(t, input, prober)
			if code != 0 || !strings.Contains(diag, "Remove Host test from") || !strings.Contains(diag, "(1 lines)? [y/N]") {
				t.Fatal(out, diag, code)
			}
			if strings.TrimSpace(reply) == "" {
				if !strings.Contains(out, "Cancelled") || !reflect.DeepEqual(before, homeFiles(t, home)) {
					t.Fatal("cancelled removal", out)
				}
			} else if !strings.Contains(out, "Backup saved") {
				t.Fatal(out)
			}
		})
	}
}

func TestRmNoninteractive(t *testing.T) {
	home := isolateCleanEnv(t)
	cliOK(t, "add", "test")
	before := homeFiles(t, home)
	for _, tc := range []struct {
		name, reply, lang, message string
		file, tty                  bool
		flags                      []string
	}{
		{name: "open pipe", lang: "en", message: "Confirmation required"},
		{name: "piped yes", reply: "y\n", lang: "zh-CN", message: "需要确认"},
		{name: "redirected file", reply: "y\n", file: true, lang: "en", message: "Confirmation required"},
		{name: "json pipe", lang: "en", message: "Confirmation required", flags: []string{"--json"}},
		{name: "json terminal", tty: true, lang: "zh-CN", message: "需要确认", flags: []string{"--output", "json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input *os.File
			if tc.file {
				input = confirmationFile(t, tc.reply)
			} else {
				input = openConfirmationPipe(t, tc.reply)
			}
			var prober terminal.Prober
			if tc.tty {
				prober = terminal.NewProber(func(fd int) bool { return uintptr(fd) == input.Fd() }, nil, nil, nil)
			}
			out, diag, code := invokeRm(t, input, prober, append(tc.flags, "--lang", tc.lang)...)
			if code != 1 {
				t.Fatal(code, out, diag)
			}
			message := diag
			if len(tc.flags) > 0 {
				var v schema.Envelope[struct{}]
				if diag != "" || json.Unmarshal([]byte(out), &v) != nil || v.Schema != "sshc/v1" || v.Command != "rm" || v.OK || v.Error == nil || v.Error.Code != "confirmation_required" {
					t.Fatal(out, diag)
				}
				message = v.Error.Message
			} else if out != "" || strings.Contains(diag, "[y/N]") {
				t.Fatal(out, diag)
			}
			if !strings.Contains(message, tc.message+" --yes") || !reflect.DeepEqual(before, homeFiles(t, home)) {
				t.Fatal(message)
			}
		})
	}
}

func TestRmNoninteractivePreviewAndCommit(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	cliOK(t, "add", "test")
	before := homeFiles(t, home)
	input := openConfirmationPipe(t, "")
	var prober terminal.Prober
	out, diag, code := invokeRm(t, input, prober, "--dry-run")
	if code != 0 || diag != "" || !strings.Contains(out, "-Host test") || !strings.Contains(out, "Dry run, nothing written") {
		t.Fatal(code, out, diag)
	}
	out, diag, code = invokeRm(t, input, prober, "--dry-run", "--json")
	var preview schema.Envelope[schema.EditData]
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &preview) != nil || !preview.OK || preview.Command != "rm" || preview.Data == nil ||
		preview.Data.Changed || preview.Data.Backup != nil || preview.Data.Diff == nil || !strings.Contains(*preview.Data.Diff, "-Host test") || !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal(code, out, diag)
	}
	out, diag, code = invokeRm(t, input, prober, "--yes", "--json")
	var result schema.Envelope[schema.EditData]
	config := filepath.Join(home, ".ssh", "config")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &result) != nil || !result.OK || result.Command != "rm" || result.Data == nil ||
		result.Data.Alias != "test" || !result.Data.Changed || result.Data.Backup == nil || result.Data.File == "" {
		t.Fatal(code, out, diag)
	}
	cliOK(t, "undo")
	if restored, err := os.ReadFile(config); err != nil || string(restored) != before[config] {
		t.Fatal("backup did not restore original configuration", err)
	}
}

func TestCommandLanguagesAndStreams(t *testing.T) {
	isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "zh-CN")
	t.Setenv("CLICOLOR_FORCE", "1")
	t.Setenv("NO_COLOR", "1")
	for _, name := range []string{"ls", "export", "show", "add", "set", "unset", "rm", "cp", "rename", "tag", "group", "tags", "undo"} {
		for _, cases := range []struct{ lang, label string }{{"zh-CN", "用法"}, {"en", "Usage"}} {
			out, diag, code := invoke(name, "--help", "--lang", cases.lang)
			if code != 0 || diag != "" || !strings.Contains(out, cases.label) || strings.Contains(out, "\x1b") {
				t.Fatal(name, out, diag)
			}
		}
		v := cliOK(t, name, "--help")
		if v["name"] != name {
			t.Fatal(v)
		}
	}
	cliError(t, 1, "host_not_found", "show", "missing")
	out, diag, code := invoke("set", "missing", "Port", "abc", "--lang", "en")
	if code != 2 || out != "" || !strings.Contains(diag, "65535") {
		t.Fatal(out, diag, code)
	}
}

func TestMetadataEditRoundTrips(t *testing.T) {
	const meta = "# sshc: tags=prod group=\"work team\" desc=\"db node\" auth=password x-id=42\r\n"
	const notes = "# keep\n"
	const neighbor = "  # sshc: group=next\r\n  # note\nHost next"
	const single = "Host db\r\n Port 22\n"
	const shared = "Host db other\r\n Port 22\n"
	cases := []struct {
		name, before, after string
		args                []string
	}{
		{"insert", "\ufeff# sshc: group=defaults\r\n# kept\r\nHost *", "\ufeff# sshc: tags=prod,db group=work\r\nHost new\r\n# sshc: group=defaults\r\n# kept\r\nHost *", []string{"add", "new", "--tag", "prod", "--tag", "db", "--group", "work", "--no-verify"}},
		{"tag only", "", "# sshc: tags=prod.1,web_2-a\nHost new\n", []string{"add", "new", "--tag", "Prod.1", "--tag", "prod.1", "--tag", "web_2-a"}},
		{"group only", "", "# sshc: group=Work_Team-1\nHost new\n", []string{"add", "new", "--group", "Work_Team-1"}},
		{"append orphan", "# sshc: tags=lost", "# sshc: tags=lost\n\nHost new\n", []string{"add", "new"}},
		{"rename", meta + notes + single + neighbor, meta + notes + "Host renamed\r\n Port 22\n" + neighbor, []string{"rename", "db", "renamed"}},
		{"copy", meta + notes + single + neighbor, meta + notes + single + meta + "Host copy\r\n Port 22\n" + neighbor, []string{"cp", "db", "copy"}},
		{"set", meta + notes + single + neighbor, meta + notes + "Host db\r\n Port 23\n" + neighbor, []string{"set", "db", "Port", "23"}},
		{"unset", meta + notes + single + neighbor, meta + notes + "Host db\r\n" + neighbor, []string{"unset", "db", "Port"}},
		{"unset exposes orphan", "Host db\n # sshc: tags=old\n Port 22\nHost next", "Host db\n # sshc: tags=old\n\nHost next", []string{"unset", "db", "Port"}},
		{"split", meta + notes + shared + neighbor, meta + notes + "Host other\r\n Port 22\n# sshc: tags=prod group=\"work team\" desc=\"db node\"\r\nHost db\r\n Port 23\n" + neighbor, []string{"set", "db", "Port", "23", "--split"}},
		{"remove", "\ufeff" + meta + notes + single + neighbor, "\ufeff" + notes + neighbor, []string{"rm", "db", "--yes", "--no-verify"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := isolateCleanEnv(t)
			path := filepath.Join(home, ".ssh", "config")
			if tc.before != "" {
				if e := os.Mkdir(filepath.Dir(path), 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(path, []byte(tc.before), 0600); e != nil {
					t.Fatal(e)
				}
			}
			snapshot := homeFiles(t, home)
			preview := cliOK(t, append(append([]string{}, tc.args...), "--dry-run")...)
			if preview["changed"] != false || preview["backup"] != nil || preview["diff"] == "" || !reflect.DeepEqual(snapshot, homeFiles(t, home)) {
				t.Fatal(preview)
			}
			result := cliOK(t, tc.args...)
			got, e := os.ReadFile(path)
			if e != nil || string(got) != tc.after {
				t.Fatalf("got %q, want %q (%v)", got, tc.after, e)
			}
			if result["changed"] != true || result["backup"] == nil {
				t.Fatal(result)
			}
			if tc.args[0] == "add" {
				row := cliOK(t, "show", "new")
				switch tc.name {
				case "insert":
					if row["group"] != "work" || !reflect.DeepEqual(row["tags"], []any{"prod", "db"}) {
						t.Fatal(row)
					}
				case "group only":
					if row["group"] != "Work_Team-1" {
						t.Fatal(row)
					}
				case "tag only":
					if !reflect.DeepEqual(row["tags"], []any{"prod.1", "web_2-a"}) {
						t.Fatal(row)
					}
				case "append orphan":
					if len(row["tags"].([]any)) != 0 {
						t.Fatal(row)
					}
				}
			}
			if strings.HasPrefix(tc.before, "\ufeff") {
				cliOK(t, "undo", "--no-verify")
			} else {
				cliOK(t, "undo")
			}
			got, e = os.ReadFile(path)
			if tc.before == "" {
				if !os.IsNotExist(e) {
					t.Fatal(e)
				}
			} else if e != nil || string(got) != tc.before {
				t.Fatalf("undo: %q %v", got, e)
			}
		})
	}
}

func TestMetadataAddConflict(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string]string{"config": "Include child\nHost root\n", "child": "# sshc: group=work\nHost included\n"} {
		if e := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	before := homeFiles(t, home)
	for _, alias := range []string{"included", "root"} {
		cliError(t, 1, "host_exists", "add", alias, "--tag", "new")
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("changed files on conflict")
	}
}

func TestAddTagGroupValidationAndNormalization(t *testing.T) {
	home := isolateCleanEnv(t)
	dir := filepath.Join(home, ".ssh")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	cfgPath := filepath.Join(dir, "config")
	orig := "# sshc: tags=\"Legacy,Old Tag\" group=\"Work Team\"\r\nHost legacy\r\n    HostName 10.0.0.1\r\n"
	if e := os.WriteFile(cfgPath, []byte(orig), 0600); e != nil {
		t.Fatal(e)
	}
	before := homeFiles(t, home)

	// Invalid tags and groups on add must fail with invalid_value (exit 2) without writing files.
	invalidCases := [][]string{
		{"add", "bad1", "--tag", "two words"},
		{"add", "bad2", "--tag", `a"b`},
		{"add", "bad3", "--tag", "a,b"},
		{"add", "bad4", "--tag", "生产"},
		{"add", "bad5", "--tag", ""},
		{"add", "bad6", "--tag", "a\nb"},
		{"add", "bad7", "--group", "work team"},
		{"add", "bad8", "--group", `a\b"c`},
		{"add", "bad9", "--group", "工作组"},
		{"add", "bad10", "--group", ""},
		{"add", "bad11", "--group", "x\ny"},
	}
	for _, args := range invalidCases {
		for _, lang := range []string{"en", "zh-CN"} {
			t.Setenv("SSHC_LANG", lang)
			out, diag, code := invoke(args...)
			if code != 2 || out != "" || diag == "" {
				t.Fatalf("text %v (%s): code=%d out=%q diag=%q", args, lang, code, out, diag)
			}
			cliError(t, 2, "invalid_value", args...)
		}
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("invalid add modified files")
	}

	// Valid add lowercases/deduplicates tags, preserves group case, and keeps legacy block verbatim.
	cliOK(t, "add", "fresh", "--tag", "Prod.1", "--tag", "prod.1", "--tag", "web_2-a", "--group", "Work_Team-1")
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(after), orig) || !strings.Contains(string(after), "# sshc: tags=prod.1,web_2-a group=Work_Team-1\r\nHost fresh\r\n") {
		t.Fatalf("unexpected config after add: %q", string(after))
	}
	cliOK(t, "undo")
	restored, err := os.ReadFile(cfgPath)
	if err != nil || string(restored) != orig {
		t.Fatalf("undo failed: %q %v", string(restored), err)
	}
}

func TestTagReadAndWriteLifecycle(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "config")
	child := filepath.Join(dir, "work")
	rootOrig := "\ufeffInclude work\r\n# user note\r\nHost web-1\r\n    HostName 10.0.1.11\r\n# sshc: tags=\"Legacy,Old Tag\" group=\"Work Team\" x-id=7\r\nHost shared-a shared-b\r\n    HostName 10.0.1.20\r\nHost pat-a pat-*\r\n    HostName 10.0.1.30\r\nHost dup\r\n"
	childOrig := "# keep comment\r\n# sshc: tags=prod,web\r\nHost db-main\r\n    HostName db.internal\r\nHost dup\r\nHost plain\r\n"
	for p, s := range map[string]string{root: rootOrig, child: childOrig} {
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := homeFiles(t, home)

	// 1. Read-only `tag <alias>` (with tags, without tags, multi-alias, legacy tags, --config, EN/ZH, JSON).
	for _, lang := range []string{"en", "zh-CN"} {
		t.Setenv("SSHC_LANG", lang)
		out, diag, code := invoke("tag", "shared-a")
		if code != 0 || diag != "" || !strings.Contains(out, "Legacy,Old Tag") {
			t.Fatalf("tag read shared-a (%s): %d %q %q", lang, code, out, diag)
		}
		out, diag, code = invoke("tag", "plain")
		if code != 0 || diag != "" || !strings.Contains(out, "plain") {
			t.Fatalf("tag read plain (%s): %d %q %q", lang, code, out, diag)
		}
	}
	t.Setenv("SSHC_LANG", "en")
	readEnv, readJSON := cliOKEnvelope(t, "tag", "shared-a")
	if readEnv["command"] != "tag" || readJSON["alias"] != "shared-a" || !reflect.DeepEqual(readJSON["tags"], []any{"Legacy", "Old Tag"}) {
		t.Fatalf("tag read json = %+v", readEnv)
	}
	plainJSON := cliOK(t, "tag", "plain")
	if !reflect.DeepEqual(plainJSON["tags"], []any{}) {
		t.Fatalf("tag read plain json = %+v", plainJSON)
	}
	// Custom --config works in read-only mode.
	altCfg := filepath.Join(t.TempDir(), "alt")
	if err := os.WriteFile(altCfg, []byte("# sshc: tags=alpha,beta\nHost custom\n"), 0600); err != nil {
		t.Fatal(err)
	}
	altJSON := cliOK(t, "--config", altCfg, "tag", "custom")
	if !reflect.DeepEqual(altJSON["tags"], []any{"alpha", "beta"}) {
		t.Fatalf("tag read --config: %+v", altJSON)
	}
	if !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal("read-only tag modified files")
	}

	// 2. Acceptance #1: `tag --add` changes ONLY that single `# sshc:` line and preserves CRLF & BOM.
	dry := cliOK(t, "tag", "web-1", "--add", "Prod", "--add", "api_1.0", "--dry-run")
	if dry["changed"] != false || dry["backup"] != nil || !strings.Contains(dry["diff"].(string), "+# sshc: tags=prod,api_1.0") || !reflect.DeepEqual(dry["tags"], []any{"prod", "api_1.0"}) || !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatalf("tag dry-run: %+v", dry)
	}
	resEnv, res := cliOKEnvelope(t, "tag", "web-1", "--add", "Prod", "--add", "api_1.0", "--no-verify")
	if resEnv["command"] != "tag" || res["changed"] != true || res["backup"] == nil || !reflect.DeepEqual(res["tags"], []any{"prod", "api_1.0"}) {
		t.Fatalf("tag add res: %+v", resEnv)
	}
	wantBackupDir := filepath.Join(home, ".local", "state", "sshc", "backups")
	if evalDir, err := filepath.EvalSymlinks(wantBackupDir); err == nil {
		wantBackupDir = evalDir
	}
	if !strings.HasPrefix(res["backup"].(string), wantBackupDir) {
		t.Fatalf("backup outside state dir: got %v, want prefix %v", res["backup"], wantBackupDir)
	}
	gotRoot, _ := os.ReadFile(root)
	wantRoot := strings.Replace(rootOrig, "Host web-1\r\n", "# sshc: tags=prod,api_1.0\r\nHost web-1\r\n", 1)
	if string(gotRoot) != wantRoot {
		t.Fatalf("CRLF/BOM lossless mismatch:\ngot:  %q\nwant: %q", string(gotRoot), wantRoot)
	}

	// 3. Idempotent no-op: adding existing (case-insensitive) or removing absent returns changed: false, exit 0.
	snapAfterAdd := homeFiles(t, home)
	noop := cliOK(t, "tag", "web-1", "--add", "PROD", "--rm", "missing")
	if noop["changed"] != false || noop["backup"] != nil || !reflect.DeepEqual(noop["tags"], []any{"prod", "api_1.0"}) || !reflect.DeepEqual(snapAfterAdd, homeFiles(t, home)) {
		t.Fatalf("tag no-op: %+v", noop)
	}
	txtOut, txtDiag, txtCode := invoke("tag", "web-1", "--add", "prod", "--lang", "zh-CN")
	if txtCode != 0 || txtDiag != "" || !strings.Contains(txtOut, "无更改") {
		t.Fatalf("tag no-op zh: %d %q %q", txtCode, txtOut, txtDiag)
	}

	// 4. Simultaneous --add/--rm on Include file & removing last tag deletes # sshc: line, undo restores byte-for-byte.
	res = cliOK(t, "tag", "db-main", "--add", "Canary", "--rm", "WEB", "--no-verify")
	if res["changed"] != true || !reflect.DeepEqual(res["tags"], []any{"prod", "canary"}) {
		t.Fatalf("tag include add/rm: %+v", res)
	}
	res = cliOK(t, "tag", "db-main", "--rm", "prod", "--rm", "canary", "--no-verify")
	if res["changed"] != true || !reflect.DeepEqual(res["tags"], []any{}) {
		t.Fatalf("tag clear last: %+v", res)
	}
	gotChild, _ := os.ReadFile(child)
	if string(gotChild) != "# keep comment\r\nHost db-main\r\n    HostName db.internal\r\nHost dup\r\nHost plain\r\n" {
		t.Fatalf("child after clear last tag: %q", string(gotChild))
	}
	cliOK(t, "undo", "--no-verify")
	cliOK(t, "undo", "--no-verify")
	if restored, _ := os.ReadFile(child); string(restored) != childOrig {
		t.Fatalf("child undo mismatch: %q", string(restored))
	}

	// 5. Multi-alias shared block protection, --all-aliases, and --split.
	cliError(t, 1, "multi_alias_block", "tag", "shared-a", "--add", "canary")
	cliError(t, 2, "invalid_usage", "tag", "shared-a", "--add", "canary", "--split", "--all-aliases")
	cliError(t, 2, "invalid_usage", "tag", "pat-a", "--add", "canary", "--split")
	res = cliOK(t, "tag", "shared-a", "--add", "canary", "--rm", "old tag", "--split", "--no-verify")
	if res["changed"] != true || !reflect.DeepEqual(res["tags"], []any{"Legacy", "canary"}) {
		t.Fatalf("tag split: %+v", res)
	}
	gotRoot, _ = os.ReadFile(root)
	if !strings.Contains(string(gotRoot), "Host shared-b\r\n    HostName 10.0.1.20\r\n# sshc: tags=Legacy,canary group=\"Work Team\"\r\nHost shared-a\r\n") {
		t.Fatalf("split root mismatch: %q", string(gotRoot))
	}
	cliOK(t, "undo", "--no-verify")
	res = cliOK(t, "tag", "shared-a", "--add", "canary", "--all-aliases", "--no-verify")
	if res["changed"] != true || !reflect.DeepEqual(res["tags"], []any{"Legacy", "Old Tag", "canary"}) {
		t.Fatalf("tag all-aliases: %+v", res)
	}
	cliOK(t, "undo", "--no-verify")
	cliOK(t, "undo", "--no-verify")
	if restored, _ := os.ReadFile(root); string(restored) != rootOrig {
		t.Fatalf("root undo mismatch: %q", string(restored))
	}

	// 6. Error paths (zero writes).
	snapErr := homeFiles(t, home)
	for _, tc := range []struct {
		status int
		code   string
		args   []string
	}{
		{2, "invalid_usage", []string{"tag", "web-1", "--add", "prod", "--rm", "PROD"}},
		{2, "invalid_usage", []string{"tag", "web-1", "--dry-run"}},
		{2, "invalid_usage", []string{"tag", "web-1", "--no-verify"}},
		{2, "invalid_usage", []string{"tag", "web-1", "--split"}},
		{2, "invalid_usage", []string{"tag", "web-1", "--all-aliases"}},
		{2, "invalid_usage", []string{"tag", "web-1", "extra"}},
		{2, "invalid_value", []string{"tag", "web-1", "--add", "bad tag"}},
		{2, "invalid_value", []string{"tag", "web-1", "--add", "生产"}},
		{2, "invalid_value", []string{"tag", "web-1", "--add", ""}},
		{2, "invalid_value", []string{"tag", "web-1", "--rm", ""}},
		{2, "invalid_value", []string{"tag", "web-1", "--rm", "a,b"}},
		{1, "host_not_found", []string{"tag", "missing", "--add", "prod"}},
		{1, "host_not_found", []string{"tag", "missing"}},
		{1, "ambiguous_host", []string{"tag", "dup", "--add", "prod"}},
	} {
		cliError(t, tc.status, tc.code, tc.args...)
	}
	if !reflect.DeepEqual(snapErr, homeFiles(t, home)) {
		t.Fatal("failed tag commands modified files")
	}
	// Custom --config and SSHC_CONFIG now support tag writes without mutating default ~/.ssh/config.
	if out, diag, code := invoke("--config", altCfg, "tag", "custom", "--add", "x", "--no-verify", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) {
		t.Fatalf("--config tag add: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", altCfg)
	if out, diag, code := invoke("tag", "custom", "--rm", "x", "--no-verify", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) {
		t.Fatalf("SSHC_CONFIG tag rm: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", "")

	// 7. Duplicate candidate cleanup & corrupted metadata protection (isolated fixture).
	t.Run("duplicate_and_invalid_meta", func(t *testing.T) {
		subHome := isolateCleanEnv(t)
		subDir := filepath.Join(subHome, ".ssh")
		_ = os.Mkdir(subDir, 0700)
		cfg := filepath.Join(subDir, "config")
		orig := "# sshc: tags=shadow\r\n# keep\r\n# sshc: tags=prod\r\nHost target\r\n# sshc: broken\r\nHost badmeta\r\n"
		_ = os.WriteFile(cfg, []byte(orig), 0600)

		// Read-only on corrupted meta emits warning in envelope warnings and returns empty tags with exit 0.
		badOut, badDiag, badCode := invoke("tag", "badmeta", "--json")
		if badCode != 0 || badDiag != "" || !strings.Contains(badOut, `"invalid_meta"`) || !strings.Contains(badOut, `"tags":[]`) {
			t.Fatalf("tag read badmeta: %d %q %q", badCode, badOut, badDiag)
		}
		// Write on corrupted meta refuses with invalid_meta (exit 1).
		out, diag, code := invoke("tag", "badmeta", "--add", "prod", "--json")
		var v schema.Envelope[struct{}]
		if code != 1 || diag != "" || json.Unmarshal([]byte(out), &v) != nil || v.Error == nil || v.Error.Code != "invalid_meta" {
			t.Fatalf("tag write badmeta: %d %q %q", code, out, diag)
		}
		// Removing last tag clears both effective and shadowed duplicate # sshc: lines, keeping # keep.
		out, diag, code = invoke("tag", "target", "--rm", "prod", "--json")
		if code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) || !strings.Contains(out, `"duplicate_meta"`) {
			t.Fatalf("tag clear duplicate: %d %q %q", code, out, diag)
		}
		got, _ := os.ReadFile(cfg)
		if string(got) != "# keep\r\nHost target\r\n# sshc: broken\r\nHost badmeta\r\n" {
			t.Fatalf("duplicate clear mismatch: %q", string(got))
		}
	})
}

func TestGroupLifecycleAndErrors(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	dir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(dir, "config")
	child := filepath.Join(dir, "work")
	rootOrig := "\ufeffInclude work\r\nHost nas\r\n    HostName 10.0.0.5\r\n# sshc: tags=prod group=work x-owner=ops\r\nHost shared-a shared-b\r\n    HostName 10.0.0.6\r\nHost pat-a pat-*\r\nHost dup\r\n"
	childOrig := "# keep\r\n# sshc: group=\"Work Team\"\r\nHost legacy\r\nHost dup\r\n"
	for p, s := range map[string]string{root: rootOrig, child: childOrig} {
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before := homeFiles(t, home)

	// 1. Set preserving case + --dry-run + lossless CRLF/BOM + idempotent no-op.
	dry := cliOK(t, "group", "nas", "Home_Lab-1.0", "--dry-run")
	if dry["changed"] != false || dry["backup"] != nil || dry["group"] != "Home_Lab-1.0" || !strings.Contains(dry["diff"].(string), "+# sshc: group=Home_Lab-1.0") || !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatalf("group dry-run: %+v", dry)
	}
	resEnv, res := cliOKEnvelope(t, "group", "nas", "Home_Lab-1.0", "--no-verify")
	if resEnv["command"] != "group" || res["changed"] != true || res["group"] != "Home_Lab-1.0" || res["backup"] == nil {
		t.Fatalf("group set: %+v", resEnv)
	}
	gotRoot, _ := os.ReadFile(root)
	wantRoot := strings.Replace(rootOrig, "Host nas\r\n", "# sshc: group=Home_Lab-1.0\r\nHost nas\r\n", 1)
	if string(gotRoot) != wantRoot {
		t.Fatalf("group set mismatch:\ngot:  %q\nwant: %q", string(gotRoot), wantRoot)
	}
	// Idempotent no-op on same value.
	snap := homeFiles(t, home)
	noop := cliOK(t, "group", "nas", "Home_Lab-1.0")
	if noop["changed"] != false || noop["backup"] != nil || noop["group"] != "Home_Lab-1.0" || !reflect.DeepEqual(snap, homeFiles(t, home)) {
		t.Fatalf("group no-op: %+v", noop)
	}
	// Overwrite existing group + text EN/ZH check.
	outTxt, diagTxt, codeTxt := invoke("group", "nas", "Work", "--lang", "zh-CN", "--no-verify")
	if codeTxt != 0 || diagTxt != "" || !strings.Contains(outTxt, "nas 分组：Work") {
		t.Fatalf("group overwrite zh: %d %q %q", codeTxt, outTxt, diagTxt)
	}

	// 2. --unset on Include file with legacy spaced group removes # sshc: line keeping ordinary comment.
	res = cliOK(t, "group", "legacy", "--unset", "--no-verify")
	if res["changed"] != true || res["group"] != "" {
		t.Fatalf("group unset legacy: %+v", res)
	}
	gotChild, _ := os.ReadFile(child)
	if string(gotChild) != "# keep\r\nHost legacy\r\nHost dup\r\n" {
		t.Fatalf("child after group unset: %q", string(gotChild))
	}
	// Idempotent --unset on already ungrouped host.
	noopUnset := cliOK(t, "group", "legacy", "--unset")
	if noopUnset["changed"] != false || noopUnset["backup"] != nil || noopUnset["group"] != "" {
		t.Fatalf("group unset no-op: %+v", noopUnset)
	}
	cliOK(t, "undo", "--no-verify")
	if restored, _ := os.ReadFile(child); string(restored) != childOrig {
		t.Fatalf("child undo mismatch: %q", string(restored))
	}

	// 3. Multi-alias shared block, --all-aliases, --split.
	cliError(t, 1, "multi_alias_block", "group", "shared-a", "Ops")
	cliError(t, 2, "invalid_usage", "group", "shared-a", "Ops", "--split", "--all-aliases")
	cliError(t, 2, "invalid_usage", "group", "pat-a", "Ops", "--split")
	res = cliOK(t, "group", "shared-a", "Ops", "--split", "--no-verify")
	if res["changed"] != true || res["group"] != "Ops" {
		t.Fatalf("group split: %+v", res)
	}
	gotRoot, _ = os.ReadFile(root)
	if !strings.Contains(string(gotRoot), "Host shared-b\r\n    HostName 10.0.0.6\r\n# sshc: tags=prod group=Ops\r\nHost shared-a\r\n") {
		t.Fatalf("group split mismatch: %q", string(gotRoot))
	}
	cliOK(t, "undo", "--no-verify")
	cliOK(t, "group", "shared-a", "--unset", "--all-aliases", "--no-verify")
	gotRoot, _ = os.ReadFile(root)
	if !strings.Contains(string(gotRoot), "# sshc: tags=prod x-owner=ops\r\nHost shared-a shared-b\r\n") {
		t.Fatalf("group all-aliases unset mismatch: %q", string(gotRoot))
	}
	cliOK(t, "undo", "--no-verify")
	cliOK(t, "undo", "--no-verify")
	cliOK(t, "undo", "--no-verify")
	if restored, _ := os.ReadFile(root); string(restored) != rootOrig {
		t.Fatalf("root undo mismatch: %q", string(restored))
	}

	// 4. Error paths (zero writes).
	snapErr := homeFiles(t, home)
	altCfg := filepath.Join(t.TempDir(), "alt")
	_ = os.WriteFile(altCfg, []byte("Host custom\n"), 0600)
	for _, tc := range []struct {
		status int
		code   string
		args   []string
	}{
		{2, "invalid_usage", []string{"group", "nas"}},
		{2, "invalid_usage", []string{"group", "nas", "work", "--unset"}},
		{2, "invalid_usage", []string{"group", "nas", "work", "extra"}},
		{2, "invalid_value", []string{"group", "nas", "work team"}},
		{2, "invalid_value", []string{"group", "nas", `a"b`}},
		{2, "invalid_value", []string{"group", "nas", "工作组"}},
		{2, "invalid_value", []string{"group", "nas", ""}},
		{1, "host_not_found", []string{"group", "missing", "work"}},
		{1, "ambiguous_host", []string{"group", "dup", "work"}},
	} {
		cliError(t, tc.status, tc.code, tc.args...)
	}
	if !reflect.DeepEqual(snapErr, homeFiles(t, home)) {
		t.Fatal("failed group commands modified files")
	}
	// Custom --config and SSHC_CONFIG support group writes.
	if out, diag, code := invoke("--config", altCfg, "group", "custom", "work", "--no-verify", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) {
		t.Fatalf("--config group set: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", altCfg)
	if out, diag, code := invoke("group", "custom", "--unset", "--no-verify", "--json"); code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) {
		t.Fatalf("SSHC_CONFIG group unset: code=%d out=%q diag=%q", code, out, diag)
	}
	t.Setenv("SSHC_CONFIG", "")

	// 5. Duplicate candidate cleanup & corrupted metadata protection.
	t.Run("duplicate_and_invalid_meta", func(t *testing.T) {
		subHome := isolateCleanEnv(t)
		subDir := filepath.Join(subHome, ".ssh")
		_ = os.Mkdir(subDir, 0700)
		cfg := filepath.Join(subDir, "config")
		orig := "# sshc: group=old\r\n# keep\r\n# sshc: group=\"Work Team\"\r\nHost target\r\n# sshc: broken\r\nHost badmeta\r\n"
		_ = os.WriteFile(cfg, []byte(orig), 0600)

		out, diag, code := invoke("group", "badmeta", "work", "--json")
		var v schema.Envelope[struct{}]
		if code != 1 || diag != "" || json.Unmarshal([]byte(out), &v) != nil || v.Error == nil || v.Error.Code != "invalid_meta" {
			t.Fatalf("group write badmeta: %d %q %q", code, out, diag)
		}
		out, diag, code = invoke("group", "target", "--unset", "--json")
		if code != 0 || diag != "" || !strings.Contains(out, `"changed":true`) || !strings.Contains(out, `"duplicate_meta"`) {
			t.Fatalf("group clear duplicate: %d %q %q", code, out, diag)
		}
		got, _ := os.ReadFile(cfg)
		if string(got) != "# keep\r\nHost target\r\n# sshc: broken\r\nHost badmeta\r\n" {
			t.Fatalf("duplicate clear mismatch: %q", string(got))
		}
	})
}

func TestUndoMixedSingleFileAndMove(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(sshDir, "config.d"), 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sshDir, "config")
	work := filepath.Join(sshDir, "config.d", "work")
	rootOrig := "Include config.d/*\nHost web-1\n    HostName 10.0.0.1\n"
	workOrig := "Host db-1\n    HostName 10.0.0.2\n"
	if err := os.WriteFile(root, []byte(rootOrig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(work, []byte(workOrig), 0600); err != nil {
		t.Fatal(err)
	}

	// rename -> mv -> cp -> three consecutive undos restore both files byte-for-byte.
	cliOK(t, "rename", "web-1", "web-prod")
	if out, diag, code := invoke("mv", "web-prod", "--file", work); code != 0 || diag != "" {
		t.Fatalf("mv failed: %d %q %q", code, out, diag)
	}
	cliOK(t, "cp", "web-prod", "web-prod-2", "--hostname", "10.0.0.3")

	// 1st undo: reverts cp (single-file).
	u1 := cliOK(t, "undo")
	if u1["changed"] != true {
		t.Fatalf("u1: %+v", u1)
	}
	// 2nd undo: reverts mv (two-file atomic transaction).
	out, diag, code := invoke("undo", "--lang", "en")
	if code != 0 || diag != "" || !strings.Contains(out, "Restored ~/.ssh/config and ~/.ssh/config.d/work from the backup before mv web-prod") {
		t.Fatalf("u2 text en: %d %q %q", code, out, diag)
	}
	// 3rd undo: reverts rename (single-file).
	cliOK(t, "undo")

	if got, _ := os.ReadFile(root); string(got) != rootOrig {
		t.Fatalf("root mismatch:\ngot:  %q\nwant: %q", string(got), rootOrig)
	}
	if got, _ := os.ReadFile(work); string(got) != workOrig {
		t.Fatalf("work mismatch:\ngot:  %q\nwant: %q", string(got), workOrig)
	}
	cliError(t, 1, "nothing_to_undo", "undo")
}

func TestAddDescAndMetadataValidation(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sshDir, "config")
	orig := "# top comment\n# default prelude\nHost *\n    ServerAliveInterval 30\n"
	if err := os.WriteFile(root, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}

	// 1. Dry-run add with --tag, --group, and --desc (spaces, quotes, backslash, Unicode) leaves disk untouched.
	descVal := `Primary API "A" \ 生产节点`
	beforeDry := homeFiles(t, home)
	dryEnv, dry := cliOKEnvelope(t, "add", "staging", "--hostname", "10.0.2.5", "--user", "ubuntu", "--port", "22",
		"--tag", "Prod.1", "--tag", "prod.1", "--tag", "web_2-a", "--group", "Work_Team-1", "--desc", descVal, "--dry-run")
	if dry["changed"] != false || dry["backup"] != nil || !strings.Contains(dry["diff"].(string), "+Host staging") {
		t.Fatalf("unexpected dry add: %+v", dryEnv)
	}
	if wList, ok := dryEnv["warnings"].([]any); !ok || len(wList) != 0 {
		t.Fatalf("expected warnings: [] on dry add, got %+v", dryEnv["warnings"])
	}
	if !reflect.DeepEqual(beforeDry, homeFiles(t, home)) {
		t.Fatalf("add --dry-run modified disk")
	}

	// 2. Real commit inserts before Host * + preceding comment, writes tags/group/desc in order, and round-trips via ls/export.
	resEnv, res := cliOKEnvelope(t, "add", "staging", "--hostname", "10.0.2.5", "--user", "ubuntu", "--port", "22",
		"--tag", "Prod.1", "--tag", "prod.1", "--tag", "web_2-a", "--group", "Work_Team-1", "--desc", descVal)
	if res["changed"] != true || res["backup"] == nil {
		t.Fatalf("unexpected add commit: %+v", resEnv)
	}
	if wList, ok := resEnv["warnings"].([]any); !ok || len(wList) != 0 {
		t.Fatalf("expected warnings: [] on add commit, got %+v", resEnv["warnings"])
	}
	gotRoot, _ := os.ReadFile(root)
	wantMeta := `# sshc: tags=prod.1,web_2-a group=Work_Team-1 desc="Primary API \"A\" \\ 生产节点"`
	idxMeta := strings.Index(string(gotRoot), wantMeta+"\nHost staging\n")
	idxPrelude := strings.Index(string(gotRoot), "# default prelude\nHost *\n")
	if idxMeta < 0 || idxPrelude < 0 || idxMeta > idxPrelude {
		t.Fatalf("add block/meta/position mismatch:\n%s", string(gotRoot))
	}

	// Verify export & ls --json read back exact tags, group, desc.
	expOut, expDiag, expCode := invoke("export", "--json")
	if expCode != 0 || expDiag != "" {
		t.Fatalf("export failed: code=%d out=%q diag=%q", expCode, expOut, expDiag)
	}
	var expEnv struct {
		Data struct {
			Hosts []struct {
				Alias string `json:"alias"`
				Meta  struct {
					Tags  []string `json:"tags"`
					Group *string  `json:"group"`
					Desc  *string  `json:"desc"`
				} `json:"meta"`
			} `json:"hosts"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(expOut), &expEnv); err != nil || len(expEnv.Data.Hosts) != 1 {
		t.Fatalf("decode export: %v %q", err, expOut)
	}
	h := expEnv.Data.Hosts[0]
	if h.Alias != "staging" || !reflect.DeepEqual(h.Meta.Tags, []string{"prod.1", "web_2-a"}) ||
		h.Meta.Group == nil || *h.Meta.Group != "Work_Team-1" || h.Meta.Desc == nil || *h.Meta.Desc != descVal {
		t.Fatalf("round-trip metadata mismatch: %+v", h)
	}

	// Duplicate alias returns host_exists (1) with zero writes.
	snapExists := homeFiles(t, home)
	cliError(t, 1, "host_exists", "add", "staging", "--hostname", "10.0.2.6")
	cliError(t, 1, "host_exists", "add", "staging", "--file", root, "--hostname", "10.0.2.6")
	if !reflect.DeepEqual(snapExists, homeFiles(t, home)) {
		t.Fatalf("host_exists modified files")
	}

	// Undo restores root byte-for-byte.
	cliOK(t, "undo")
	if restored, _ := os.ReadFile(root); string(restored) != orig {
		t.Fatalf("undo did not restore root byte-for-byte:\ngot  %q\nwant %q", string(restored), orig)
	}

	// 3. EOF append without Host * isolates orphan # sshc: metadata line.
	orphanOrig := "Host old\n    HostName 10.0.0.1\n# sshc: group=orphan\n"
	if err := os.WriteFile(root, []byte(orphanOrig), 0600); err != nil {
		t.Fatal(err)
	}
	cliOK(t, "add", "tail-host", "--hostname", "10.0.0.2", "--desc", "tail")
	gotOrphan, _ := os.ReadFile(root)
	if !strings.Contains(string(gotOrphan), "# sshc: group=orphan\n\n# sshc: desc=tail\nHost tail-host\n") {
		t.Fatalf("orphan metadata not separated at EOF:\n%q", string(gotOrphan))
	}

	// 4. Tag/group validation rules (EN & ZH).
	snapErr := homeFiles(t, home)
	for _, badArgs := range [][]string{
		{"add", "bad-tag", "--tag", "a b"},
		{"add", "bad-tag", "--tag", "a,b"},
		{"add", "bad-tag", "--tag", "标签"},
		{"add", "bad-tag", "--tag", ""},
		{"add", "bad-grp", "--group", "work team"},
		{"add", "bad-grp", "--group", "工作组"},
		{"add", "bad-grp", "--group", ""},
	} {
		cliError(t, 2, "invalid_value", badArgs...)
	}
	if tOut, tDiag, tCode := invoke("--lang", "zh-CN", "add", "bad-tag", "--tag", "标签"); tCode != 2 || tOut != "" || !strings.Contains(tDiag, "值无效") {
		t.Fatalf("zh invalid --tag text: code=%d out=%q diag=%q", tCode, tOut, tDiag)
	}
	if !reflect.DeepEqual(snapErr, homeFiles(t, home)) {
		t.Fatalf("invalid tag/group modified disk")
	}
}

func TestAddFileIncludeTreeAndConcurrency(t *testing.T) {
	// 1. Empty HOME: --file ~/.ssh/config succeeds & creates private ~/.ssh/config; undo deletes it back to non-existent.
	emptyHome := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	t.Setenv("XDG_STATE_HOME", filepath.Join(emptyHome, "state"))

	resEmpty := cliOK(t, "add", "first-host", "--hostname", "10.0.0.1", "--file", "~/.ssh/config")
	rootEmpty := filepath.Join(emptyHome, ".ssh", "config")
	if resEmpty["file"] != rootEmpty || resEmpty["changed"] != true {
		t.Fatalf("empty HOME add --file ~/.ssh/config: %+v", resEmpty)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Dir(rootEmpty)); err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("expected ~/.ssh mode 0700, got %v %v", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(rootEmpty); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("expected ~/.ssh/config mode 0600, got %v %v", st.Mode().Perm(), err)
		}
	}
	cliOK(t, "undo")
	if _, err := os.Stat(rootEmpty); !os.IsNotExist(err) {
		t.Fatalf("undo did not remove newly created ~/.ssh/config: %v", err)
	}

	// 2. Include tree with nested symlinked Include, new glob file (missing parent dir), conditional Include, and add --template / --like --file.
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(sshDir, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(sshDir, "config")
	nestedPath := filepath.Join(sshDir, "nested", "work.conf")
	nestedOrig := "\xef\xbb\xbfHost web-1\r\n    HostName 10.0.1.11\r\n    User deploy\r\n"
	var nestedReal string
	if runtime.GOOS != "windows" {
		linkedDir := filepath.Join(home, "linked")
		if err := os.MkdirAll(linkedDir, 0700); err != nil {
			t.Fatal(err)
		}
		nestedReal = filepath.Join(linkedDir, "real_nested.conf")
		if err := os.WriteFile(nestedReal, []byte(nestedOrig), 0640); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(nestedReal, nestedPath); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(nestedPath, []byte(nestedOrig), 0600); err != nil {
			t.Fatal(err)
		}
	}
	rootOrig := "Include nested/work.conf\n" +
		"Include config.d/*\n" +
		"Host special\n" +
		"    Include cond.d/*\n"
	if err := os.WriteFile(root, []byte(rootOrig), 0600); err != nil {
		t.Fatal(err)
	}
	// Save a template to test add --template --file.
	invokeTemplateJSONOK(t, "template save", "template", "save", "web-tpl", "--from", "web-1")

	// 2a. add --like with --file pointing to new file matching Include config.d/* (missing parent dir).
	newGlobFile := filepath.Join(sshDir, "config.d", "apps.conf")
	resGlobEnv, resGlob := cliOKEnvelope(t, "add", "web-2", "--like", "web-1", "--hostname", "10.0.1.12", "--file", "~/.ssh/config.d/apps.conf", "--no-verify")
	if resGlob["file"] != newGlobFile || resGlob["changed"] != true {
		t.Fatalf("add --like --file new glob: %+v", resGlobEnv)
	}
	if wList, ok := resGlobEnv["warnings"].([]any); !ok || len(wList) != 0 {
		t.Fatalf("unexpected warnings on unconditional glob file: %+v", resGlobEnv["warnings"])
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, resGlob["backup"].(string)) {
		t.Fatalf("backup outside XDG_STATE_HOME: %v", resGlob["backup"])
	}
	// Source Include file & root config must stay byte-for-byte untouched!
	if b, _ := os.ReadFile(nestedPath); string(b) != nestedOrig {
		t.Fatalf("source Include file modified when --file targeted another file")
	}
	if b, _ := os.ReadFile(root); string(b) != rootOrig {
		t.Fatalf("root config modified when --file targeted glob file")
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(filepath.Dir(newGlobFile)); err != nil || st.Mode().Perm() != 0700 {
			t.Fatalf("expected new Include dir 0700, got %v %v", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(newGlobFile); err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("expected new Include file 0600, got %v %v", st.Mode().Perm(), err)
		}
	}
	// Undo removes the newly created glob file.
	cliOK(t, "undo", "--no-verify")
	if _, err := os.Stat(newGlobFile); !os.IsNotExist(err) {
		t.Fatalf("undo did not delete newly created glob target: %v", err)
	}

	// 2b. add --template with relative --file pointing to symlinked nested/work.conf preserves symlink, mode, BOM, CRLF.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(sshDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	resRel := cliOK(t, "add", "web-tpl-1", "--template", "web-tpl", "--hostname", "10.0.1.20", "--file", filepath.Join("nested", "work.conf"), "--no-verify")
	if resRel["file"] != nestedPath || resRel["changed"] != true {
		t.Fatalf("add --template relative --file: %+v", resRel)
	}
	if nestedReal != "" {
		if linfo, err := os.Lstat(nestedPath); err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("nested symlink broken after add --file: %v", err)
		}
		if st, err := os.Stat(nestedReal); err != nil || st.Mode().Perm() != 0640 {
			t.Fatalf("nested file mode changed: %v %v", st.Mode().Perm(), err)
		}
	}
	if gotNested, _ := os.ReadFile(nestedPath); !bytes.HasPrefix(gotNested, []byte{0xEF, 0xBB, 0xBF}) || !strings.Contains(string(gotNested), "Host web-tpl-1\r\n    HostName 10.0.1.20\r\n    User deploy\r\n") {
		t.Fatalf("nested file BOM/CRLF/content mismatch:\n%q", string(gotNested))
	}

	// 2c. Conditional Include emits both same_hostname and conditional_include warnings (JSON warnings[] + text stderr).
	condFile := filepath.Join(sshDir, "cond.d", "only.conf")
	jOut, jDiag, jCode := invoke("add", "web-cond", "--like", "web-1", "--file", condFile, "--no-verify", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("conditional include JSON add: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var condRes schema.Envelope[schema.EditData]
	if err := json.Unmarshal([]byte(jOut), &condRes); err != nil || !condRes.OK || condRes.Data == nil || !condRes.Data.Changed || condRes.Data.File != condFile || len(condRes.Warnings) != 2 {
		t.Fatalf("expected 2 warnings (same_hostname + conditional_include): %+v raw=%q", condRes, jOut)
	}
	if condRes.Warnings[0].Code != "same_hostname" || condRes.Warnings[1].Code != "conditional_include" {
		t.Fatalf("unexpected warning codes: %+v", condRes.Warnings)
	}
	// Text mode dry-run emits both warnings to stderr in Chinese.
	tOut, tDiag, tCode := invoke("--lang", "zh-CN", "add", "web-cond-2", "--like", "web-1", "--file", condFile, "--dry-run")
	if tCode != 0 || !strings.Contains(tOut, "预览完成") || !strings.Contains(tDiag, "指向同一地址") || !strings.Contains(tDiag, "条件 Include") {
		t.Fatalf("zh conditional+same_hostname text dry-run: code=%d out=%q diag=%q", tCode, tOut, tDiag)
	}

	// 2d. Backup directory overlapping ~/.ssh returns write_failed (1) with zero writes.
	t.Setenv("XDG_STATE_HOME", sshDir)
	beforeBadBackup := homeFiles(t, home)
	cliError(t, 1, "write_failed", "add", "blocked-host", "--hostname", "10.0.9.1")
	if !reflect.DeepEqual(beforeBadBackup, homeFiles(t, home)) {
		t.Fatalf("write_failed on forbidden backup dir modified files")
	}

	// 2e. Bilingual add --help exposes --desc and --file, and __complete enables file completion for add --file.
	hEN, hDiagEN, hCodeEN := invoke("add", "--help", "--lang", "en", "--color=never")
	if hCodeEN != 0 || hDiagEN != "" || !strings.Contains(hEN, "--desc") || !strings.Contains(hEN, "--file") {
		t.Fatalf("en add --help: code=%d out=%q diag=%q", hCodeEN, hEN, hDiagEN)
	}
	hZH, hDiagZH, hCodeZH := invoke("add", "--help", "--lang", "zh-CN", "--color=never")
	if hCodeZH != 0 || hDiagZH != "" || !strings.Contains(hZH, "主机说明") || !strings.Contains(hZH, "Include 树中的目标配置文件路径") {
		t.Fatalf("zh add --help: code=%d out=%q diag=%q", hCodeZH, hZH, hDiagZH)
	}
	cOut, _, cCode := invoke("__complete", "add", "new-host", "--file", "")
	if cCode != 0 || !strings.HasSuffix(strings.TrimSpace(cOut), ":0") {
		t.Fatalf("expected file completion (:0) for add --file, got code=%d out=%q", cCode, cOut)
	}
}

func TestRmConfirmRMSettingInteractiveAndNonInteractiveContracts(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	cfgDir := filepath.Join(home, "xdg-cfg")
	stateDir := filepath.Join(home, "xdg-state")
	t.Setenv("XDG_CONFIG_HOME", cfgDir)
	t.Setenv("XDG_STATE_HOME", stateDir)
	sshcDir := filepath.Join(cfgDir, "sshc")
	if err := os.MkdirAll(sshcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	configToml := filepath.Join(sshcDir, "config.toml")

	orig := "\ufeff# keep header\r\nHost web-1\r\n    HostName 10.0.0.1\r\n\r\nHost shared-a shared-b\r\n    HostName 10.0.0.2\r\n\r\nHost web-2\r\n    HostName 10.0.0.3\r\n"
	resetConfig := func() {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	ttyProber := terminal.NewProber(func(int) bool { return true }, func(uintptr) bool { return false }, nil, nil)
	nonTTYProber := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)

	// 1. confirm_rm = false in interactive text terminal deletes directly without prompting or reading stdin.
	resetConfig()
	if err := os.WriteFile(configToml, []byte("confirm_rm = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Open pipe (write end stays open) wrapped as TTY proves stdin is never read/blocked.
	pr, pw := io.Pipe()
	defer pw.Close()
	defer pr.Close()
	var out, diag bytes.Buffer
	code := runWithConfig([]string{"--lang", "en", "rm", "web-1", "--no-verify"}, &out, &diag, runConfig{
		stdin:       fakeFDReader{Reader: pr, fd: 401},
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: ttyProber},
	})
	if code != 0 || diag.String() != "" || strings.Contains(out.String(), "[y/N]") {
		t.Fatalf("interactive rm with confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
	gotAfter, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotAfter), "Host web-1") || !bytes.HasPrefix(gotAfter, []byte("\ufeff# keep header\r\n")) || !strings.Contains(string(gotAfter), "Host web-2\r\n") {
		t.Fatalf("lossless rm with confirm_rm=false corrupted config:\n%q", string(gotAfter))
	}

	// 2. Non-interactive pipe (open write end) with confirm_rm = false still returns confirmation_required (1) without blocking.
	resetConfig()
	pr2, pw2 := io.Pipe()
	defer pw2.Close()
	defer pr2.Close()
	out.Reset()
	diag.Reset()
	code = runWithConfig([]string{"--lang", "en", "rm", "web-1"}, &out, &diag, runConfig{
		stdin:       pr2,
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: nonTTYProber},
	})
	if code != 1 || out.String() != "" || !strings.Contains(diag.String(), "--yes") {
		t.Fatalf("non-interactive rm with confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != orig {
		t.Fatal("non-interactive confirmation_required modified config")
	}

	// 3. --json mode (even on TTY) with confirm_rm = false still returns confirmation_required (1).
	out.Reset()
	diag.Reset()
	code = runWithConfig([]string{"--lang", "en", "rm", "web-1", "--json"}, &out, &diag, runConfig{
		stdin:       fakeFDReader{Reader: pr, fd: 402},
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: ttyProber},
	})
	if code != 1 || diag.String() != "" || !strings.Contains(out.String(), `"code":"confirmation_required"`) {
		t.Fatalf("json rm with confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}

	// 4. Shared multi-alias block still fails with multi_alias_block and --dry-run still writes nothing when confirm_rm = false.
	out.Reset()
	diag.Reset()
	code = runWithConfig([]string{"--lang", "en", "rm", "shared-a"}, &out, &diag, runConfig{
		stdin:       fakeFDReader{Reader: pr, fd: 403},
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: ttyProber},
	})
	if code != 1 || out.String() != "" || !strings.Contains(diag.String(), "Shared Host block") {
		t.Fatalf("shared block rm with confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
	out.Reset()
	diag.Reset()
	code = runWithConfig([]string{"--lang", "en", "rm", "web-1", "--dry-run"}, &out, &diag, runConfig{
		stdin:       pr2,
		getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
		userHomeDir: func() (string, error) { return home, nil },
		streamOpts:  ui.StreamOptions{Prober: nonTTYProber},
	})
	if code != 0 || diag.String() != "" || !strings.Contains(out.String(), "Dry run, nothing written") {
		t.Fatalf("dry-run rm with confirm_rm=false: code=%d out=%q diag=%q", code, out.String(), diag.String())
	}
	if b, _ := os.ReadFile(cfgPath); string(b) != orig {
		t.Fatal("dry-run rm modified config")
	}

	// 5. confirm_rm = true and invalid confirm_rm = "false" (fallback to true + warning) still prompt in interactive TTY.
	for _, tc := range []struct {
		name      string
		tomlBody  string
		wantWarn  bool
	}{
		{"explicit_true", "confirm_rm = true\n", false},
		{"invalid_string_fallback", "confirm_rm = \"false\"\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetConfig()
			if err := os.WriteFile(configToml, []byte(tc.tomlBody), 0o600); err != nil {
				t.Fatal(err)
			}
			var oBuf, eBuf bytes.Buffer
			c := runWithConfig([]string{"--lang", "en", "rm", "web-1"}, &oBuf, &eBuf, runConfig{
				stdin:       fakeFDReader{Reader: strings.NewReader("n\n"), fd: 404},
				getenv:      mapEnv(map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": cfgDir, "XDG_STATE_HOME": stateDir, "NO_COLOR": "1"}),
				userHomeDir: func() (string, error) { return home, nil },
				streamOpts:  ui.StreamOptions{Prober: ttyProber},
			})
			if c != 0 || !strings.Contains(oBuf.String(), "Cancelled") || !strings.Contains(eBuf.String(), "[y/N]") {
				t.Fatalf("%s: code=%d out=%q err=%q", tc.name, c, oBuf.String(), eBuf.String())
			}
			if tc.wantWarn && !strings.Contains(eBuf.String(), "confirm_rm") {
				t.Fatalf("%s: expected warning mentioning confirm_rm, got %q", tc.name, eBuf.String())
			}
			if b, _ := os.ReadFile(cfgPath); string(b) != orig {
				t.Fatalf("%s: cancelled rm modified config", tc.name)
			}
		})
	}
}
