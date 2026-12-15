package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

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
func cliOK(t *testing.T, args ...string) map[string]any {
	t.Helper()
	out, diag, code := invoke(append(args, "--json")...)
	var data map[string]any
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &data) != nil || data["schema"] != "sshc/v1" {
		t.Fatalf("%v: %v %s %s", args, code, out, diag)
	}
	return data
}
func cliError(t *testing.T, status int, key string, args ...string) {
	t.Helper()
	out, diag, code := invoke(append(args, "--output", "json")...)
	var v errorPayload
	if code != status || diag != "" || json.Unmarshal([]byte(out), &v) != nil || v.Error.Code != key || v.Schema != "sshc/v1" {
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
		before := homeFiles(t, home)
		d := cliOK(t, append(append([]string{}, args...), "--dry-run")...)
		if d["changed"] != false || d["backup"] != nil || !strings.Contains(d["diff"].(string), "@@") || !reflect.DeepEqual(before, homeFiles(t, home)) {
			t.Fatal(args, d)
		}
		d = cliOK(t, args...)
		if d["command"] != args[0] || d["changed"] != true || d["backup"] == nil {
			t.Fatal(d)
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
	cliOK(t, "set", "a", "Port", "abc", "--force")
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
				var v errorPayload
				if diag != "" || json.Unmarshal([]byte(out), &v) != nil || v.Schema != "sshc/v1" || v.Error.Code != "confirmation_required" {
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
	var preview map[string]any
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &preview) != nil || preview["changed"] != false || preview["backup"] != nil || !strings.Contains(preview["diff"].(string), "-Host test") || !reflect.DeepEqual(before, homeFiles(t, home)) {
		t.Fatal(code, out, diag)
	}
	out, diag, code = invokeRm(t, input, prober, "--yes", "--json")
	var result map[string]any
	config := filepath.Join(home, ".ssh", "config")
	if code != 0 || diag != "" || json.Unmarshal([]byte(out), &result) != nil || result["command"] != "rm" || result["alias"] != "test" || result["changed"] != true || result["backup"] == nil || result["file"] == nil {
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
	for _, name := range []string{"ls", "show", "add", "set", "unset", "rm", "cp", "rename", "undo"} {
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
		{"insert", "\ufeff# sshc: group=defaults\r\n# kept\r\nHost *", "\ufeff# sshc: tags=prod,db group=work\r\nHost new\r\n# sshc: group=defaults\r\n# kept\r\nHost *", []string{"add", "new", "--tag", "prod", "--tag", "db", "--group", "work"}},
		{"tag only", "", "# sshc: tags=\"two words\"\nHost new\n", []string{"add", "new", "--tag", "two words"}},
		{"group only", "", "# sshc: group=\"a\\\\b\\\"c\"\nHost new\n", []string{"add", "new", "--group", "a\\b\"c"}},
		{"append orphan", "# sshc: tags=lost", "# sshc: tags=lost\n\nHost new\n", []string{"add", "new"}},
		{"rename", meta + notes + single + neighbor, meta + notes + "Host renamed\r\n Port 22\n" + neighbor, []string{"rename", "db", "renamed"}},
		{"copy", meta + notes + single + neighbor, meta + notes + single + meta + "Host copy\r\n Port 22\n" + neighbor, []string{"cp", "db", "copy"}},
		{"set", meta + notes + single + neighbor, meta + notes + "Host db\r\n Port 23\n" + neighbor, []string{"set", "db", "Port", "23"}},
		{"unset", meta + notes + single + neighbor, meta + notes + "Host db\r\n" + neighbor, []string{"unset", "db", "Port"}},
		{"unset exposes orphan", "Host db\n # sshc: tags=old\n Port 22\nHost next", "Host db\n # sshc: tags=old\n\nHost next", []string{"unset", "db", "Port"}},
		{"split", meta + notes + shared + neighbor, meta + notes + "Host other\r\n Port 22\n# sshc: tags=prod group=\"work team\" desc=\"db node\"\r\nHost db\r\n Port 23\n" + neighbor, []string{"set", "db", "Port", "23", "--split"}},
		{"remove", "\ufeff" + meta + notes + single + neighbor, "\ufeff" + notes + neighbor, []string{"rm", "db", "--yes"}},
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
					if row["group"] != "a\\b\"c" {
						t.Fatal(row)
					}
				case "tag only":
					if !reflect.DeepEqual(row["tags"], []any{"two words"}) {
						t.Fatal(row)
					}
				case "append orphan":
					if len(row["tags"].([]any)) != 0 {
						t.Fatal(row)
					}
				}
			}
			cliOK(t, "undo")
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
