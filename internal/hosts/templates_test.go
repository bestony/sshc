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

	plan.Verify = VerifyOptions{Disabled: true}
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
	undoPlan.Verify = VerifyOptions{Disabled: true}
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

func TestExtractLikeSource(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(sshDir, "work.conf")

	incContent := "\xef\xbb\xbf# ordinary comment\r\n" +
		"# sshc: tags=Prod,web group=\"work team\" desc=\"web-2 only\" auth=password knock=tcp:7000 knock-delay=200ms x-owner=ops\r\n" +
		"Host web-1 web-2\r\n" +
		"    user deploy # inline note\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    Port 2222\r\n" +
		"    Port 9999\r\n" +
		"    IdentityFile ~/.ssh/prod_ed25519\r\n" +
		"    IdentityFile ~/.ssh/fallback_rsa\r\n" +
		"    ProxyJump bastion\r\n" +
		"    UseKeychain yes\r\n" +
		"    UseKeychain no\r\n" +
		"\r\n" +
		"# sshc: broken\r\n" +
		"Host broken-meta\r\n" +
		"    HostName 10.0.1.99\r\n" +
		"\r\n" +
		"Host bare\r\n" +
		"    User guest\r\n"

	rootContent := "Include work.conf\n" +
		"Host dup\n" +
		"    User a\n" +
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

	src, err := cat.ExtractLikeSource("web-2")
	if err != nil {
		t.Fatalf("ExtractLikeSource(web-2): %v", err)
	}
	wantOpts := []Setting{
		{Key: "User", Value: "deploy"},
		{Key: "HostName", Value: "10.0.1.12"},
		{Key: "Port", Value: "2222"},
		{Key: "Port", Value: "9999"},
		{Key: "IdentityFile", Value: "~/.ssh/prod_ed25519"},
		{Key: "IdentityFile", Value: "~/.ssh/fallback_rsa"},
		{Key: "ProxyJump", Value: "bastion"},
		{Key: "UseKeychain", Value: "yes"},
		{Key: "UseKeychain", Value: "no"},
	}
	if !reflect.DeepEqual(src.Options, wantOpts) {
		t.Fatalf("LikeSource.Options mismatch:\ngot  %+v\nwant %+v", src.Options, wantOpts)
	}
	if src.FirstHostName != "10.0.1.12" || src.File != absCleanPath(incPath) {
		t.Fatalf("LikeSource header mismatch: %+v", src)
	}
	if !reflect.DeepEqual(src.Tags, []string{"Prod", "web"}) || src.Group != "work team" {
		t.Fatalf("LikeSource metadata mismatch: tags=%v group=%q", src.Tags, src.Group)
	}

	bare, err := cat.ExtractLikeSource("bare")
	if err != nil || bare.FirstHostName != "" || len(bare.Options) != 1 {
		t.Fatalf("ExtractLikeSource(bare): %+v %v", bare, err)
	}

	_, err = cat.ExtractLikeSource("broken-meta")
	assertHostErrCode(t, err, "invalid_meta")
	_, err = cat.ExtractLikeSource("missing")
	assertHostErrCode(t, err, "host_not_found")
	_, err = cat.ExtractLikeSource("prod-1")
	assertHostErrCode(t, err, "host_not_found")
	_, err = cat.ExtractLikeSource("dup")
	assertHostErrCode(t, err, "ambiguous_host")
	for _, bad := range []string{"", "-bad", "a b", "prod-*", "*"} {
		_, err = cat.ExtractLikeSource(bad)
		assertHostErrCode(t, err, "invalid_usage")
	}
}

func TestAddLikePlanMetadataOrderWarningsAndUndo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	incPath := filepath.Join(sshDir, "work.conf")

	rootContent := "Include work.conf\nHost *\n    ServerAliveInterval 30\n"
	incOrig := "\xef\xbb\xbf# sshc: tags=Prod,web group=\"work team\" desc=\"web-2 only\" auth=password knock=tcp:7000 knock-delay=200ms x-owner=ops\r\n" +
		"Host web-1 web-2\r\n" +
		"    User deploy\r\n" +
		"    HostName 10.0.1.12\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/prod1\r\n" +
		"    IdentityFile ~/.ssh/prod2\r\n" +
		"    UseKeychain yes\r\n" +
		"\r\n" +
		"# default in include\r\n" +
		"Host *\r\n" +
		"    ControlMaster auto\r\n"

	if err := os.WriteFile(rootPath, []byte(rootContent), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(incPath, []byte(incOrig), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)

	// 1. add --like with overrides: writes into source Include file before Host *, keeps source order, merges tags/group/desc, no same_hostname warning.
	plan, err := cat.Plan(Request{
		Command:   "add",
		Alias:     "web-4",
		LikeAlias: "web-2",
		LikeSet:   true,
		Tags:      []string{"prod", "Canary"},
		Desc:      `web-4 "node"`,
		DescSet:   true,
		Settings: []Setting{
			{Key: "HostName", Value: "10.0.1.14"},
			{Key: "User", Value: "ops"},
			{Key: "IdentityFile", Value: "~/.ssh/new_key"},
			{Key: "ForwardAgent", Value: "yes"},
		},
	})
	if err != nil {
		t.Fatalf("Plan add --like: %v", err)
	}
	if plan.File != absCleanPath(incPath) || plan.CopiedCount != 8 || len(plan.Warnings) != 0 {
		t.Fatalf("unexpected plan metadata: file=%q copied=%d warnings=%+v", plan.File, plan.CopiedCount, plan.Warnings)
	}
	if !bytes.HasPrefix(plan.After, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("BOM lost in Include file")
	}
	wantBlock := "# sshc: tags=Prod,web,canary group=\"work team\" desc=\"web-4 \\\"node\\\"\"\r\n" +
		"Host web-4\r\n" +
		"    User ops\r\n" +
		"    HostName 10.0.1.14\r\n" +
		"    Port 2222\r\n" +
		"    Port 2299\r\n" +
		"    ProxyJump bastion\r\n" +
		"    IdentityFile ~/.ssh/new_key\r\n" +
		"    UseKeychain yes\r\n" +
		"    ForwardAgent yes\r\n"
	afterStr := string(plan.After)
	idxBlock := strings.Index(afterStr, wantBlock)
	idxDefaultComment := strings.Index(afterStr, "# default in include\r\n")
	if idxBlock < 0 || idxDefaultComment < 0 || idxBlock > idxDefaultComment {
		t.Fatalf("add --like block or position mismatch:\n%q", afterStr)
	}
	if strings.Contains(afterStr[idxBlock:idxDefaultComment], "auth=") || strings.Contains(afterStr[idxBlock:idxDefaultComment], "knock=") || strings.Contains(afterStr[idxBlock:idxDefaultComment], "x-owner=") {
		t.Fatalf("non-copied metadata leaked into new block:\n%s", afterStr[idxBlock:idxDefaultComment])
	}
	if err := plan.Capture(); err != nil {
		t.Fatal(err)
	}
	plan.Verify = VerifyOptions{Disabled: true}
	if _, err := plan.Commit(); err != nil {
		t.Fatal(err)
	}
	if gotRoot, _ := os.ReadFile(rootPath); string(gotRoot) != rootContent {
		t.Fatalf("root config modified by add --like defaulting to Include file")
	}

	// 2. add --like without HostName override copies HostName and emits same_hostname warning.
	tree2, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	warnPlan, err := Index(tree2).Plan(Request{
		Command:   "add",
		Alias:     "web-4b",
		LikeAlias: "web-2",
		LikeSet:   true,
		Group:     "Prod_Ops",
		GroupSet:  true,
	})
	if err != nil {
		t.Fatalf("Plan add --like without hostname: %v", err)
	}
	if len(warnPlan.Warnings) != 1 || warnPlan.Warnings[0] != (PlanWarning{
		Code:     "same_hostname",
		Alias:    "web-4b",
		Source:   "web-2",
		HostName: "10.0.1.12",
	}) {
		t.Fatalf("expected same_hostname warning, got %+v", warnPlan.Warnings)
	}
	if !strings.Contains(string(warnPlan.After), "# sshc: tags=Prod,web group=Prod_Ops\r\nHost web-4b\r\n    User deploy\r\n    HostName 10.0.1.12\r\n") {
		t.Fatalf("web-4b block mismatch:\n%q", string(warnPlan.After))
	}

	// 3. Undo restores Include file byte-for-byte.
	undoPlan, err := Index(tree2).UndoPlan()
	if err != nil {
		t.Fatal(err)
	}
	if err := undoPlan.Capture(); err != nil {
		t.Fatal(err)
	}
	undoPlan.Verify = VerifyOptions{Disabled: true}
	if _, err := undoPlan.Commit(); err != nil {
		t.Fatal(err)
	}
	if gotInc, _ := os.ReadFile(incPath); string(gotInc) != incOrig {
		t.Fatalf("undo did not restore Include file byte-for-byte:\ngot  %q\nwant %q", string(gotInc), incOrig)
	}

	// 4. Mutual exclusion & validation errors.
	_, err = cat.Plan(Request{Command: "add", Alias: "x", LikeAlias: "web-2", LikeSet: true, BaseSettings: []Setting{{Key: "User", Value: "a"}}})
	assertHostErrCode(t, err, "invalid_usage")
	_, err = cat.Plan(Request{Command: "add", Alias: "x", Desc: "   ", DescSet: true})
	assertHostErrCode(t, err, "invalid_value")
}
