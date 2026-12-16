package secrets

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

type fakePassCall struct {
	args  []string
	stdin string
}

type fakePassRunner struct {
	binPath string
	lookErr error
	dir     string
	calls   []fakePassCall
	entries map[string]string
}

func (r *fakePassRunner) LookPath(file string) (string, error) {
	if r.lookErr != nil {
		return "", r.lookErr
	}
	return r.binPath, nil
}

func (r *fakePassRunner) Run(_ context.Context, _ string, args []string, stdin []byte, _ []string) ([]byte, []byte, error) {
	r.calls = append(r.calls, fakePassCall{
		args:  append([]string(nil), args...),
		stdin: string(stdin),
	})
	if len(args) == 0 {
		return nil, []byte("no command"), errors.New("exit 1")
	}
	switch args[0] {
	case "insert":
		name := args[len(args)-1]
		val := strings.TrimRight(string(stdin), "\r\n")
		r.entries[name] = val
		p := filepath.Join(r.dir, filepath.FromSlash(name)+".gpg")
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return nil, nil, err
		}
		if err := os.WriteFile(p, []byte("FAKE-GPG-CIPHERTEXT"), 0600); err != nil {
			return nil, nil, err
		}
		return nil, nil, nil
	case "show":
		name := args[len(args)-1]
		v, ok := r.entries[name]
		if !ok {
			return nil, []byte("Error: " + name + " is not in the password store.\n"), errors.New("exit 1")
		}
		return []byte(v + "\n"), nil, nil
	case "rm":
		name := args[len(args)-1]
		delete(r.entries, name)
		_ = os.Remove(filepath.Join(r.dir, filepath.FromSlash(name)+".gpg"))
		return nil, nil, nil
	default:
		return nil, []byte("unexpected"), errors.New("exit 1")
	}
}

func TestPassStoreCRUDListAndUnavailable(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	storeDir := filepath.Join(t.TempDir(), "store")
	if err := os.MkdirAll(storeDir, 0700); err != nil {
		t.Fatal(err)
	}
	getenv := func(k string) string {
		if k == "PASSWORD_STORE_DIR" {
			return storeDir
		}
		return ""
	}
	homeFn := func() (string, error) { return home, nil }

	// Windows NTFS cannot store ':' in pass filenames -> secret_store_unavailable.
	var se *Error
	if _, err := Resolve(ResolveOptions{
		Mode:        ModePass,
		GOOS:        "windows",
		Getenv:      getenv,
		UserHomeDir: homeFn,
		PassRunner:  &fakePassRunner{binPath: "pass", dir: storeDir, entries: map[string]string{}},
	}); !errors.As(err, &se) || se.Code != "secret_store_unavailable" {
		t.Fatalf("windows pass store = %v, want secret_store_unavailable", err)
	}

	// Missing pass binary -> secret_store_unavailable.
	if _, err := Resolve(ResolveOptions{
		Mode:        ModePass,
		GOOS:        "linux",
		Getenv:      getenv,
		UserHomeDir: homeFn,
		PassRunner:  &fakePassRunner{lookErr: errors.New("not found")},
	}); !errors.As(err, &se) || se.Code != "secret_store_unavailable" {
		t.Fatalf("missing pass bin = %v, want secret_store_unavailable", err)
	}

	// Uninitialized store (.gpg-id missing) -> secret_store_unavailable.
	runner := &fakePassRunner{binPath: "/usr/bin/pass", dir: storeDir, entries: map[string]string{}}
	if _, err := Resolve(ResolveOptions{
		Mode:        ModePass,
		GOOS:        "linux",
		Getenv:      getenv,
		UserHomeDir: homeFn,
		PassRunner:  runner,
	}); !errors.As(err, &se) || se.Code != "secret_store_unavailable" {
		t.Fatalf("uninitialized store = %v, want secret_store_unavailable", err)
	}

	if runtime.GOOS == "windows" {
		// On Windows NTFS, ':' in <user>@<host>:<port>.gpg is interpreted as an Alternate Data Stream,
		// so filesystem-backed Unix pass store tests only run on POSIX hosts.
		return
	}

	// Initialize store with .gpg-id.
	if err := os.WriteFile(filepath.Join(storeDir, ".gpg-id"), []byte("DEADBEEF\n"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := Resolve(ResolveOptions{
		Mode:        ModePass,
		GOOS:        "linux",
		Getenv:      getenv,
		UserHomeDir: homeFn,
		PassRunner:  runner,
	})
	if err != nil || st.Kind() != BackendPass {
		t.Fatalf("Resolve(pass) = (%v, %v)", st, err)
	}

	// Empty List does not invoke pass CLI.
	entries, err := st.List()
	if err != nil || len(entries) != 0 || len(runner.calls) != 0 {
		t.Fatalf("empty List = (%v, %v, calls=%d)", entries, err, len(runner.calls))
	}

	// Set passes secret ONLY via stdin, never argv.
	const secret = "top-secret-42"
	if err := st.Set("admin@10.0.0.9:22", []byte(secret)); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if len(runner.calls) != 1 {
		t.Fatalf("calls = %d, want 1", len(runner.calls))
	}
	if slices.Contains(runner.calls[0].args, secret) {
		t.Fatalf("secret leaked into pass CLI args: %v", runner.calls[0].args)
	}
	if runner.calls[0].stdin != secret+"\n" {
		t.Fatalf("stdin = %q, want %q", runner.calls[0].stdin, secret+"\n")
	}

	// List scans .gpg files directly without invoking pass CLI / GPG decryption.
	callsBeforeList := len(runner.calls)
	entries, err = st.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(runner.calls) != callsBeforeList {
		t.Fatalf("List unexpectedly invoked pass CLI")
	}
	wantEntries := []EntryMeta{{
		Account:  "admin@10.0.0.9:22",
		Store:    BackendPass,
		Location: "pass (sshc/admin@10.0.0.9:22)",
	}}
	if !reflect.DeepEqual(entries, wantEntries) {
		t.Fatalf("List = %+v, want %+v", entries, wantEntries)
	}

	// Get & Delete & idempotent Delete.
	got, err := st.Get("admin@10.0.0.9:22")
	if err != nil || string(got) != secret {
		t.Fatalf("Get = (%q, %v)", string(got), err)
	}
	removed, err := st.Delete("admin@10.0.0.9:22")
	if err != nil || !removed {
		t.Fatalf("Delete existing = (%v, %v)", removed, err)
	}
	callsBeforeNoop := len(runner.calls)
	removed, err = st.Delete("admin@10.0.0.9:22")
	if err != nil || removed || len(runner.calls) != callsBeforeNoop {
		t.Fatalf("Delete absent = (%v, %v, calls delta=%d)", removed, err, len(runner.calls)-callsBeforeNoop)
	}
}

func TestValidateAccount(t *testing.T) {
	t.Parallel()

	for _, valid := range []string{
		"admin@192.168.1.20:22",
		"deploy@db.internal:2222",
		"ops@[2001:db8::1]:22",
	} {
		if err := ValidateAccount(valid); err != nil {
			t.Fatalf("ValidateAccount(%q) failed: %v", valid, err)
		}
	}
	for _, invalid := range []string{
		"",
		"no-at-sign:22",
		"@host:22",
		"user@:22",
		"user@host:",
		"user@host",
		"../evil@host:22",
		"user/sub@host:22",
		"user\\sub@host:22",
		"user @host:22",
		"user@host:22\n",
	} {
		if err := ValidateAccount(invalid); err == nil {
			t.Fatalf("ValidateAccount(%q) unexpectedly succeeded", invalid)
		}
	}
}
