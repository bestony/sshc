package hosts

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormatDirectiveValue(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"~/.1password/agent.sock", "~/.1password/agent.sock"},
		{`\\.\pipe\openssh-ssh-agent`, `\\.\pipe\openssh-ssh-agent`},
		{"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock", `"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"`},
		{`"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"`, `"~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"`},
		{"/tmp/my keys/id_test", `"/tmp/my keys/id_test"`},
	}
	for _, tc := range cases {
		if got := FormatDirectiveValue(tc.in); got != tc.want {
			t.Errorf("FormatDirectiveValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestPlanGlobalOptionLosslessBOMCRLFSymlinkAndDryRun(t *testing.T) {
	raw := "\xef\xbb\xbf# top comment\r\nHost web-1\r\n    HostName 10.0.0.1\r\n\r\n# before star\r\nHost *\r\n    ServerAliveInterval 30 # keep\r\n"
	c := fixture(t, map[string]string{"config": raw})

	// Symlink config target to verify symlink preservation.
	cfgPath := c.Tree.RootPath
	target := filepath.Join(filepath.Dir(cfgPath), "config.real")
	if err := os.Rename(cfgPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, cfgPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	c = reload(t)

	mac1P := "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
	gp, err := c.PlanGlobalOption("agent use", "IdentityAgent", mac1P)
	if err != nil {
		t.Fatal(err)
	}
	if gp.AddedHostStar || gp.MultipleHostStar || gp.Line != 6 {
		t.Fatalf("unexpected global plan metadata: %+v", gp)
	}
	if err := gp.Plan.Capture(); err != nil {
		t.Fatal(err)
	}

	// Dry-run: diff non-empty, disk bytes and backups untouched.
	diff := gp.Plan.Diff()
	if !strings.Contains(diff, `+    IdentityAgent "`+mac1P+`"`) {
		t.Fatalf("unexpected diff:\n%s", diff)
	}
	diskNow, _ := os.ReadFile(target)
	if !bytes.Equal(diskNow, []byte(raw)) {
		t.Fatal("dry-run modified file")
	}

	// Commit preserves BOM, CRLF, untouched lines, inline comment, and symlink.
	gp.Plan.Verify = VerifyOptions{Disabled: true}
	backup, err := gp.Plan.Commit()
	if err != nil || backup == "" {
		t.Fatalf("commit failed: backup=%q err=%v", backup, err)
	}
	after, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	want := raw + "    IdentityAgent \"" + mac1P + "\"\r\n"
	if string(after) != want {
		t.Fatalf("after mismatch:\ngot:  %q\nwant: %q", string(after), want)
	}
	if dst, err := os.Readlink(cfgPath); err != nil || dst != target {
		t.Fatalf("symlink broken: dst=%q err=%v", dst, err)
	}

	// Re-applying identical value produces no-op diff and no backup.
	gp2, err := reload(t).PlanGlobalOption("agent use", "IdentityAgent", mac1P)
	if err != nil {
		t.Fatal(err)
	}
	if err := gp2.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if gp2.Plan.Diff() != "" {
		t.Fatalf("expected empty diff on idempotent update, got:\n%s", gp2.Plan.Diff())
	}
	if b2, err := gp2.Plan.Commit(); err != nil || b2 != "" {
		t.Fatalf("expected no backup on idempotent commit: backup=%q err=%v", b2, err)
	}
}

func TestPlanGlobalOptionAppendsHostStarAndWarnsMultiple(t *testing.T) {
	// Missing Host * appends at end (line 3, consistent with add).
	c := fixture(t, map[string]string{"config": "Host web-1\n    HostName 10.0.0.1\n"})
	gp, err := c.PlanGlobalOption("agent use", "IdentityAgent", "~/.1password/agent.sock")
	if err != nil {
		t.Fatal(err)
	}
	if !gp.AddedHostStar || gp.Line != 3 {
		t.Fatalf("expected AddedHostStar at line 3, got %+v", gp)
	}
	if err := gp.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := gp.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(c.Tree.RootPath)
	want := "Host web-1\n    HostName 10.0.0.1\nHost *\n    IdentityAgent ~/.1password/agent.sock\n"
	if string(got) != want {
		t.Fatalf("got:\n%q\nwant:\n%q", string(got), want)
	}

	// Brand-new missing ~/.ssh/config creates ~/.ssh and config with Host *.
	cNew := fixture(t, nil)
	gpNew, err := cNew.PlanGlobalOption("agent use", "IdentityAgent", "~/.1password/agent.sock")
	if err != nil {
		t.Fatal(err)
	}
	if !gpNew.AddedHostStar || gpNew.Line != 1 {
		t.Fatalf("expected brand-new Host * at line 1, got %+v", gpNew)
	}
	if err := gpNew.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := gpNew.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	gotNew, err := os.ReadFile(cNew.Tree.RootPath)
	if err != nil || string(gotNew) != "Host *\n    IdentityAgent ~/.1password/agent.sock\n" {
		t.Fatalf("brand-new config mismatch: got=%q err=%v", string(gotNew), err)
	}

	// Multiple Host * updates the first one and sets MultipleHostStar=true.
	c2 := fixture(t, map[string]string{"config": "Host *\n    ServerAliveInterval 30\nHost *\n    Compression yes\n"})
	gp2, err := c2.PlanGlobalOption("agent use", "IdentityAgent", "SSH_AUTH_SOCK")
	if err != nil {
		t.Fatal(err)
	}
	if !gp2.MultipleHostStar || gp2.Line != 1 {
		t.Fatalf("expected MultipleHostStar=true line=1, got %+v", gp2)
	}
	if err := gp2.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := gp2.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	got2, _ := os.ReadFile(c2.Tree.RootPath)
	want2 := "Host *\n    ServerAliveInterval 30\n    IdentityAgent SSH_AUTH_SOCK\nHost *\n    Compression yes\n"
	if string(got2) != want2 {
		t.Fatalf("got:\n%q\nwant:\n%q", string(got2), want2)
	}
}

func TestPlanKeyBindingConflictForceAndMultiAlias(t *testing.T) {
	raw := "Host db-main\n    HostName db.internal\n    IdentityFile ~/.ssh/id_old\n\nHost web-1 web-2\n    HostName 10.0.0.1\n\nHost app-1 app-*\n    User deploy\n"
	c := fixture(t, map[string]string{"config": raw})

	// Existing different IdentityFile without --force fails with identity_conflict.
	if _, _, err := c.PlanKeyBinding("db-main", "~/.ssh/id_db-main", false, false, false); !codeIs(err, "identity_conflict") {
		t.Fatalf("expected identity_conflict, got %v", err)
	}

	// With --force, replaces IdentityFile in place losslessly.
	p, line, err := c.PlanKeyBinding("db-main", "~/.ssh/id_db-main", false, false, true)
	if err != nil || line != 1 {
		t.Fatalf("force binding failed: line=%d err=%v", line, err)
	}
	if p.Command != "key gen" {
		t.Fatalf("plan command=%q, want 'key gen'", p.Command)
	}
	if err := p.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(c.Tree.RootPath)
	if !strings.Contains(string(got), "    IdentityFile ~/.ssh/id_db-main\n") || strings.Contains(string(got), "id_old") {
		t.Fatalf("unexpected config after force bind:\n%s", string(got))
	}

	// Multi-alias block protection & wildcard --split rejection.
	c = reload(t)
	if _, _, err := c.PlanKeyBinding("web-1", "~/.ssh/id_web-1", false, false, false); !codeIs(err, "multi_alias_block") {
		t.Fatalf("expected multi_alias_block, got %v", err)
	}
	if _, _, err := c.PlanKeyBinding("app-1", "~/.ssh/id_app-1", true, false, false); !codeIs(err, "invalid_usage") {
		t.Fatalf("expected invalid_usage for wildcard --split, got %v", err)
	}
	pSplit, _, err := c.PlanKeyBinding("web-1", "~/.ssh/id_web-1", true, false, false)
	if err != nil {
		t.Fatalf("expected --split to succeed on concrete multi-alias block: %v", err)
	}
	if !strings.Contains(pSplit.Diff(), "+Host web-1\n") || !strings.Contains(pSplit.Diff(), "+    IdentityFile ~/.ssh/id_web-1\n") {
		t.Fatalf("unexpected split diff:\n%s", pSplit.Diff())
	}
}

func TestExtensionsSyntaxErrorReturnsReadFailedWithLocation(t *testing.T) {
	c := fixture(t, map[string]string{"config": "Host \"unterminated\n    HostName 10.0.0.1\n"})
	_, err := c.PlanGlobalOption("agent use", "IdentityAgent", "SSH_AUTH_SOCK")
	if !codeIs(err, "read_failed") || !strings.Contains(err.Error(), ":1:") {
		t.Fatalf("expected read_failed with file:line, got %v", err)
	}
	_, _, err = c.PlanKeyBinding("web-1", "~/.ssh/id_web-1", false, false, false)
	if !codeIs(err, "read_failed") || !strings.Contains(err.Error(), ":1:") {
		t.Fatalf("expected read_failed with file:line for PlanKeyBinding, got %v", err)
	}
}
