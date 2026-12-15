package sshconfig

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPackageImportsStrictlyIsolated(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("ParseFile(%s): %v", name, err)
		}
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatalf("Unquote import %s: %v", imp.Path.Value, err)
			}
			if p == "os/exec" || p == "syscall" || p == "net" {
				t.Errorf("%s imports forbidden package %q (Match exec / KnownHostsCommand / zero-network hard isolation violated)", name, p)
			}
			if strings.Contains(p, "internal/cli") {
				t.Errorf("%s imports CLI package %q (core parser must stay decoupled from CLI/TUI)", name, p)
			}
			if strings.Contains(p, ".") {
				t.Errorf("%s imports third-party package %q (parser package must remain pure stdlib)", name, p)
			}
		}
	}
}

func TestMatchExecAndDynamicCriteriaNeverExecute(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "should-never-exist")
	fsys := &fakeFS{
		home:     "/home/u",
		targetOS: "linux",
		files: map[string][]byte{
			"/home/u/.ssh/config": []byte(`Include sub.conf

Host target
  HostName 10.0.0.10

Match exec "touch ` + canary + `"
  User evil_exec

Match canonical host *.corp
  User canonical_user

Match localnetwork 10.0.0.0/8
  User lan_user
`),
			"/home/u/.ssh/sub.conf": []byte(`Host unrelated
  Port 9999
Match exec "sh -c 'exit 0'"
  Port 9998
`),
			"/home/u/.ssh/inactive.conf": []byte(`Match exec "sh -c 'exit 0'"
  User inactive_exec
`),
		},
	}
	fsys.files["/home/u/.ssh/config"] = append(fsys.files["/home/u/.ssh/config"], []byte("\nHost other\n  Include inactive.conf\n")...)

	tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
	if err != nil {
		t.Fatalf("LoadDefault error: %v", err)
	}

	if !tree.HasMatchExec {
		t.Fatalf("expected tree.HasMatchExec = true")
	}
	if len(tree.MatchExecLocations) != 3 {
		t.Errorf("expected 3 MatchExecLocations (root + sub.conf + inactive.conf), got %+v", tree.MatchExecLocations)
	}

	res := tree.Resolve("target", EvalContext{LocalUser: "dev"})
	if _, statErr := os.Stat(canary); !os.IsNotExist(statErr) {
		t.Fatalf("Match exec side-effect file %q exists or failed unexpectedly: %v", canary, statErr)
	}
	if !res.HasMatchExec {
		t.Errorf("expected res.HasMatchExec = true")
	}
	if !res.Incomplete {
		t.Errorf("expected res.Incomplete = true")
	}
	if v, ok := res.Get("User"); ok {
		t.Errorf("dynamic Match blocks must not apply User silently, got %+v", v)
	}

	reasons := map[string]bool{}
	for _, sm := range res.SkippedDynamic {
		reasons[sm.Reason] = true
	}
	for _, want := range []string{"exec", "canonical", "localnetwork"} {
		if !reasons[want] {
			t.Errorf("expected SkippedDynamic reason %q, got %+v", want, res.SkippedDynamic)
		}
	}

	diagCount := 0
	for _, d := range res.Diagnostics {
		if d.Code == ErrDynamicMatchSkipped {
			diagCount++
		}
	}
	// 1 in top-level sub.conf + 3 in root config; inactive.conf was under non-matching `Host other` so not visited during eval,
	// yet tree.HasMatchExec still captured it at load time!
	if diagCount != 4 {
		t.Errorf("expected 4 dynamic_match_skipped diagnostics, got %d (%+v)", diagCount, res.Diagnostics)
	}
}

func TestKnownHostsCommandNeverExecutes(t *testing.T) {
	canary := filepath.Join(t.TempDir(), "known-hosts-cmd-should-never-exist")
	fsys := &fakeFS{
		home:     "/home/u",
		targetOS: "linux",
		files: map[string][]byte{
			"/home/u/.ssh/config": []byte(`Host db-main
  HostName db.internal
  Port 2222
  KnownHostsCommand /bin/sh -c "touch ` + canary + `"
`),
			"/home/u/.ssh/known_hosts": []byte("[db.internal]:2222 " + testED25519Type + " " + testED25519Key + "\n"),
		},
	}

	tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
	if err != nil {
		t.Fatalf("LoadDefault error: %v", err)
	}
	res := tree.Resolve("db-main", EvalContext{HomeDir: "/home/u", LocalUser: "u"})
	col := LoadKnownHostsForConfig(res, WithFileSystem(fsys), WithTargetOS("linux"))

	if _, statErr := os.Stat(canary); !os.IsNotExist(statErr) {
		t.Fatalf("KnownHostsCommand side-effect file %q exists or failed unexpectedly: %v", canary, statErr)
	}
	if !col.Plan.HasKnownHostsCommand || !col.Plan.Incomplete || !col.Incomplete {
		t.Fatalf("expected HasKnownHostsCommand=true and Incomplete=true, got plan=%+v col.Incomplete=%v", col.Plan, col.Incomplete)
	}
	if col.Plan.KnownHostsCommandPos.Line != 4 {
		t.Errorf("KnownHostsCommandPos = %+v, want line 4", col.Plan.KnownHostsCommandPos)
	}

	foundDiag := false
	for _, d := range col.Diagnostics {
		if d.Code == ErrKnownHostsCommandSkipped && d.Severity == SeverityWarning && d.Pos.Line == 4 {
			foundDiag = true
		}
	}
	if !foundDiag {
		t.Errorf("expected known_hosts_command_skipped warning diagnostic at line 4, got %+v", col.Diagnostics)
	}

	// Regular known_hosts file still loaded and matched despite skipped KnownHostsCommand.
	matches := col.Match()
	if len(matches) != 1 || matches[0].Line != 1 {
		t.Errorf("expected static known_hosts file to still match line 1, got %+v", matches)
	}
}
