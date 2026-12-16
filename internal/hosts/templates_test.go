package hosts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func assertHostErrCode(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %q, got nil", want)
	}
	var he *Error
	if !errors.As(err, &he) {
		t.Fatalf("expected *hosts.Error %q, got %T (%v)", want, err, err)
	}
	if he.Code != want {
		t.Fatalf("error code = %q, want %q (detail=%q)", he.Code, want, he.Detail)
	}
}

func TestExtractTemplateOptions(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(sshDir, "work.conf")

	incContent := "\xef\xbb\xbf# ordinary comment\r\n" +
		"# sshc: tags=prod,web group=work\r\n" +
		"Host web-1 web-2\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    user deploy # inline note\r\n" +
		"    Port 2222\r\n" +
		"    Port 9999\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    LocalForward 5432 127.0.0.1:5432\r\n" +
		"    LocalForward 6379 127.0.0.1:6379\r\n" +
		"    ProxyJump bastion\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"    ChallengeResponseAuthentication no\r\n" +
		"\r\n" +
		"Host dup\r\n" +
		"    User a\r\n"

	rootContent := "Include work.conf\n" +
		"Host dup\n" +
		"    User b\n" +
		"Host prod-*\n" +
		"    User wild\n" +
		"Match exec \"exit 1\"\n" +
		"    User dynamic\n" +
		"Host *\n" +
		"    ServerAliveInterval 30\n"

	if err := os.WriteFile(incPath, []byte(incContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, []byte(rootContent), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(rootPath, sc.WithHomeDir(home), sc.WithSSHDir(sshDir))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	got, err := cat.ExtractTemplateOptions("web-2")
	if err != nil {
		t.Fatalf("ExtractTemplateOptions(web-2): %v", err)
	}
	want := []Setting{
		{Key: "User", Value: "deploy"},
		{Key: "Port", Value: "2222"},
		{Key: "Port", Value: "9999"},
		{Key: "IdentityFile", Value: "~/.ssh/prod_ed25519"},
		{Key: "IdentityFile", Value: "~/.ssh/fallback_rsa"},
		{Key: "LocalForward", Value: "5432 127.0.0.1:5432"},
		{Key: "LocalForward", Value: "6379 127.0.0.1:6379"},
		{Key: "ProxyJump", Value: "bastion"},
		{Key: "UseKeychain", Value: "yes"},
		{Key: "UseKeychain", Value: "no"},
		{Key: "KbdInteractiveAuthentication", Value: "no"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractTemplateOptions mismatch:\ngot  %+v\nwant %+v", got, want)
	}

	// Missing host or wildcard-only match returns host_not_found.
	_, err = cat.ExtractTemplateOptions("missing")
	assertHostErrCode(t, err, "host_not_found")
	_, err = cat.ExtractTemplateOptions("prod-1")
	assertHostErrCode(t, err, "host_not_found")

	// Ambiguous host returns ambiguous_host.
	_, err = cat.ExtractTemplateOptions("dup")
	assertHostErrCode(t, err, "ambiguous_host")

	// Invalid alias returns invalid_usage.
	for _, bad := range []string{"", "-bad", "a b", "prod-*"} {
		_, err = cat.ExtractTemplateOptions(bad)
		assertHostErrCode(t, err, "invalid_usage")
	}

	// Ensure config files were untouched byte-for-byte.
	if b, _ := os.ReadFile(incPath); string(b) != incContent {
		t.Fatalf("Include file modified during ExtractTemplateOptions")
	}
	if b, _ := os.ReadFile(rootPath); string(b) != rootContent {
		t.Fatalf("Root file modified during ExtractTemplateOptions")
	}

	// Syntax error in source ssh_config returns read_failed with file path and line number.
	badPath := filepath.Join(home, "broken_config")
	if err := os.WriteFile(badPath, []byte("Host broken\n    User \"unterminated\n"), 0600); err != nil {
		t.Fatal(err)
	}
	badTree, err := sc.LoadFile(badPath, sc.WithHomeDir(home), sc.WithSSHDir(sshDir))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Index(badTree).ExtractTemplateOptions("broken")
	assertHostErrCode(t, err, "read_failed")
	var he *Error
	if !errors.As(err, &he) || !strings.Contains(he.Detail, badPath+":2:") {
		t.Fatalf("expected file:line in read_failed detail, got %q", he.Detail)
	}
}

func TestAddWithBaseSettingsMergeRoundTripBackupAndUndo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	orig := "\xef\xbb\xbf# top comment\r\n" +
		"Host web-2\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    User deploy\r\n" +
		"    Port 2222\r\n" +
		"    Port 9999\r\n" +
		"    IdentityFile ~/.ssh/prod1\r\n" +
		"    IdentityFile ~/.ssh/prod2\r\n" +
		"    ProxyJump bastion\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"\r\n" +
		"Host *\r\n" +
		"    ServerAliveInterval 30\r\n"
	if err := os.WriteFile(rootPath, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	base, err := cat.ExtractTemplateOptions("web-2")
	if err != nil {
		t.Fatal(err)
	}

	// Plan without overriding Port / IdentityFile / UseKeychain keeps all duplicate lines in order.
	keepPlan, err := cat.Plan(Request{
		Command:      "add",
		Alias:        "web-5",
		BaseSettings: base,
		Settings:     []Setting{{Key: "HostName", Value: "10.0.1.15"}},
	})
	if err != nil {
		t.Fatalf("Plan add keeping duplicates: %v", err)
	}
	wantKeepBlock := "Host web-5\r\n" +
		"    HostName 10.0.1.15\r\n" +
		"    User deploy\r\n" +
		"    Port 2222\r\n" +
		"    Port 9999\r\n" +
		"    IdentityFile ~/.ssh/prod1\r\n" +
		"    IdentityFile ~/.ssh/prod2\r\n" +
		"    ProxyJump bastion\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n"
	if !strings.Contains(string(keepPlan.After), wantKeepBlock) {
		t.Fatalf("expected all duplicate base lines preserved in order:\n%q", string(keepPlan.After))
	}

	// Merge with CLI overrides: HostName first, User replaced in-place, Port overrides both duplicate Ports, IdentityFile list replaced by 2 new keys, ForwardAgent appended.
	plan, err := cat.Plan(Request{
		Command:      "add",
		Alias:        "web-6",
		Tags:         []string{"Canary", "canary"},
		Group:        "Prod_1",
		BaseSettings: base,
		Settings: []Setting{
			{Key: "HostName", Value: "10.0.1.16"},
			{Key: "user", Value: "admin"},
			{Key: "Port", Value: "2200"},
			{Key: "IdentityFile", Value: "~/.ssh/custom1"},
			{Key: "IdentityFile", Value: "~/.ssh/custom2"},
			{Key: "ForwardAgent", Value: "yes"},
		},
	})
	if err != nil {
		t.Fatalf("Plan add with BaseSettings: %v", err)
	}
	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}

	// Verify UTF-8 BOM, CRLF, Host * insertion position, and exact merged lines.
	if !bytes.HasPrefix(plan.After, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("UTF-8 BOM lost")
	}
	wantBlock := "# sshc: tags=canary group=Prod_1\r\n" +
		"Host web-6\r\n" +
		"    HostName 10.0.1.16\r\n" +
		"    User admin\r\n" +
		"    Port 2200\r\n" +
		"    IdentityFile ~/.ssh/custom1\r\n" +
		"    IdentityFile ~/.ssh/custom2\r\n" +
		"    ProxyJump bastion\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"    ForwardAgent yes\r\n"
	afterStr := string(plan.After)
	idxBlock := strings.Index(afterStr, wantBlock)
	idxStar := strings.Index(afterStr, "Host *\r\n")
	if idxBlock < 0 || idxStar < 0 || idxBlock > idxStar {
		t.Fatalf("unexpected merged config:\n%q", afterStr)
	}
	if strings.Count(afterStr, "IdentityFile ~/.ssh/prod1") != 1 {
		t.Fatalf("expected original web-2 IdentityFile untouched and web-6 not inheriting prod1:\n%s", afterStr)
	}

	backup, err := plan.Commit()
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(home, "state", "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, backup) {
		t.Fatalf("backup placed in unexpected location: %q (want under %q)", backup, wantBackupDir)
	}
	// Verify no backup leaked into ~/.ssh.
	sshEntries, err := os.ReadDir(sshDir)
	if err != nil || len(sshEntries) != 1 || sshEntries[0].Name() != "config" {
		t.Fatalf("unexpected files in ~/.ssh: %v (err=%v)", sshEntries, err)
	}

	// Undo must restore original bytes byte-for-byte.
	treeAfter, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	undoPlan, err := Index(treeAfter).UndoPlan()
	if err != nil {
		t.Fatalf("UndoPlan: %v", err)
	}
	if err := undoPlan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := undoPlan.Commit(); err != nil {
		t.Fatalf("Undo Commit: %v", err)
	}
	restored, err := os.ReadFile(rootPath)
	if err != nil || string(restored) != orig {
		t.Fatalf("undo did not restore exact bytes:\ngot  %q\nwant %q", string(restored), orig)
	}

	// Validation & error cases.
	_, err = cat.Plan(Request{Command: "add", Alias: "web-2", BaseSettings: base})
	assertHostErrCode(t, err, "host_exists")

	_, err = cat.Plan(Request{Command: "add", Alias: "web-err", BaseSettings: base, Settings: []Setting{{Key: "Port", Value: "abc"}}})
	assertHostErrCode(t, err, "invalid_value")

	_, err = cat.Plan(Request{Command: "add", Alias: "web-dup", Settings: []Setting{{Key: "Port", Value: "22"}, {Key: "Port", Value: "2222"}}})
	assertHostErrCode(t, err, "invalid_usage")

	_, err = cat.Plan(Request{Command: "add", Alias: "web-badbase", BaseSettings: []Setting{{Key: "Host", Value: "evil"}}})
	assertHostErrCode(t, err, "read_failed")

	_, err = cat.Plan(Request{Command: "add", Alias: "web-badhn", BaseSettings: []Setting{{Key: "HostName", Value: "1.2.3.4"}}})
	assertHostErrCode(t, err, "read_failed")
}
