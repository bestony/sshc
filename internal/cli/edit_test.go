package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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
	if !strings.Contains(string(data), "Include work\nHost staging\n") || !strings.Contains(string(data), "# sshc: group=work\nHost *") {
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
func TestConfirmation(t *testing.T) {
	home := isolateCleanEnv(t)
	t.Setenv("SSHC_LANG", "en")
	cliOK(t, "add", "test")
	stdin := os.Stdin
	t.Cleanup(func() { os.Stdin = stdin })
	for _, reply := range []string{"", "\n", "y\n"} {
		r, w, e := os.Pipe()
		if e != nil {
			t.Fatal(e)
		}
		os.Stdin = r
		w.WriteString(reply)
		w.Close()
		before := homeFiles(t, home)
		out, diag, code := invoke("rm", "test")
		r.Close()
		if code != 0 || !strings.Contains(diag, "(1 lines)? [y/N]") {
			t.Fatal(out, diag, code)
		}
		if reply != "y\n" && !reflect.DeepEqual(before, homeFiles(t, home)) {
			t.Fatal("cancelled removal changed files")
		}
		if reply == "y\n" && !strings.Contains(out, "Backup saved") {
			t.Fatal(out)
		}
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
