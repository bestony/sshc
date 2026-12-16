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

func TestSetTemplateMissingPreservedForceAndLossless(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(sshDir, "config")
	extDir := filepath.Join(home, "ext-conf")
	if err := os.MkdirAll(extDir, 0700); err != nil {
		t.Fatal(err)
	}
	realInc := filepath.Join(extDir, "real-apps.conf")
	incPath := filepath.Join(sshDir, "apps.conf")

	incOrig := "\xef\xbb\xbf# apps include\r\n" +
		"Host app-1\r\n" +
		"  HostName 10.1.0.1\r\n" +
		"\r\n" +
		"Host web-1\r\n" +
		"  HostName 10.1.0.2\r\n" +
		"  ControlPath=~/.ssh/custom-%C  # keep me\r\n" +
		"  ControlPersist 30m\r\n" +
		"\r\n" +
		"Host web-2\r\n" +
		"  HostName 10.1.0.3\r\n" +
		"  ControlMaster auto\r\n" +
		"  ControlPath ~/.ssh/other-%C\r\n" +
		"  ControlPersist 10m\r\n" +
		"\r\n" +
		"Host web-3\r\n" +
		"  HostName 10.1.0.4\r\n" +
		"\r\n" +
		"Host web-4\r\n" +
		"  HostName 10.1.0.5\r\n" +
		"  User existing\r\n" +
		"  IdentityFile ~/.ssh/old_a\r\n" +
		"  IdentityFile ~/.ssh/old_b\r\n" +
		"\r\n" +
		"Host share-1 share-2\r\n" +
		"  HostName 10.1.0.6\r\n" +
		"\r\n" +
		"Host wild-1 wild-*\r\n" +
		"  HostName 10.1.0.7\r\n"

	rootOrig := "Include apps.conf\n" +
		"Match exec \"exit 1\"\n" +
		"    User dynamic\n" +
		"Host *\n" +
		"    ControlPath ~/.ssh/global-%C\n"

	if err := os.WriteFile(rootPath, []byte(rootOrig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(realInc, []byte(incOrig), 0600); err != nil {
		t.Fatal(err)
	}
	linked := true
	if err := os.Symlink(realInc, incPath); err != nil {
		linked = false
		if err := os.WriteFile(incPath, []byte(incOrig), 0600); err != nil {
			t.Fatal(err)
		}
		realInc = incPath
	}

	muxOpts := []Setting{
		{Key: "ControlMaster", Value: "auto"},
		{Key: "ControlPath", Value: "~/.ssh/cm-%C"},
		{Key: "ControlPersist", Value: "10m"},
	}

	loadCat := func(t *testing.T) *Catalog {
		t.Helper()
		tree, err := sc.LoadDefault()
		if err != nil {
			t.Fatalf("LoadDefault: %v", err)
		}
		return Index(tree)
	}

	// 1. Add all 3 missing multiplex options to app-1 with lossless BOM, CRLF, 2-space indent, symlink, backup in XDG_STATE_HOME, and undo round-trip.
	p1, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "app-1",
		TemplateSet:  true,
		BaseSettings: muxOpts,
	})
	if err != nil {
		t.Fatalf("Plan set app-1 --template multiplex: %v", err)
	}
	if len(p1.Warnings) != 0 {
		t.Fatalf("expected no warnings for app-1, got %+v", p1.Warnings)
	}
	if !bytes.HasPrefix(p1.After, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("BOM lost")
	}
	wantApp1 := "Host app-1\r\n" +
		"  HostName 10.1.0.1\r\n" +
		"  ControlMaster auto\r\n" +
		"  ControlPath ~/.ssh/cm-%C\r\n" +
		"  ControlPersist 10m\r\n"
	if !strings.Contains(string(p1.After), wantApp1) {
		t.Fatalf("app-1 after mismatch:\n%q", string(p1.After))
	}
	if err := p1.Capture(); err != nil {
		t.Fatal(err)
	}
	backupPath, err := p1.Commit()
	if err != nil || backupPath == "" {
		t.Fatalf("Commit app-1: backup=%q err=%v", backupPath, err)
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, backupPath) {
		t.Fatalf("backup stored outside XDG_STATE_HOME: %q (want under %q)", backupPath, wantBackupDir)
	}
	if linked {
		if li, err := os.Lstat(incPath); err != nil || li.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink lost after commit: %v", err)
		}
	}
	if gotRoot, _ := os.ReadFile(rootPath); string(gotRoot) != rootOrig {
		t.Fatalf("root config modified unexpectedly")
	}

	// Undo restores realInc byte-for-byte.
	undoP, err := loadCat(t).UndoPlan()
	if err != nil {
		t.Fatal(err)
	}
	if err := undoP.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := undoP.Commit(); err != nil {
		t.Fatal(err)
	}
	if gotInc, _ := os.ReadFile(realInc); string(gotInc) != incOrig {
		t.Fatalf("undo did not restore Include file byte-for-byte")
	}

	// 2. Host web-1 has existing ControlPath (with inline comment) and ControlPersist 30m:
	// without --force, keeps existing lines untouched and adds only ControlMaster auto + emits 2 option_preserved warnings.
	p2, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-1",
		TemplateSet:  true,
		BaseSettings: muxOpts,
	})
	if err != nil {
		t.Fatalf("Plan set web-1: %v", err)
	}
	if len(p2.Changes) != 1 || p2.Changes[0] != (Setting{Key: "ControlMaster", Value: "auto"}) {
		t.Fatalf("unexpected Changes: %+v", p2.Changes)
	}
	wantWarnings := []PlanWarning{
		{Code: "option_preserved", Alias: "web-1", Key: "ControlPath", ExistingValue: "~/.ssh/custom-%C", TemplateValue: "~/.ssh/cm-%C"},
		{Code: "option_preserved", Alias: "web-1", Key: "ControlPersist", ExistingValue: "30m", TemplateValue: "10m"},
	}
	if !reflect.DeepEqual(p2.Warnings, wantWarnings) {
		t.Fatalf("warnings = %+v, want %+v", p2.Warnings, wantWarnings)
	}
	wantWeb1Preserved := "Host web-1\r\n" +
		"  HostName 10.1.0.2\r\n" +
		"  ControlPath=~/.ssh/custom-%C  # keep me\r\n" +
		"  ControlPersist 30m\r\n" +
		"  ControlMaster auto\r\n"
	if !strings.Contains(string(p2.After), wantWeb1Preserved) {
		t.Fatalf("web-1 preserved block mismatch:\n%q", string(p2.After))
	}

	// 3. Host web-2 already defines all 3 options (with different ControlPath):
	// without --force, After == Before (changed=false, no backup), emits option_preserved only for ControlPath.
	p3, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-2",
		TemplateSet:  true,
		BaseSettings: muxOpts,
	})
	if err != nil {
		t.Fatalf("Plan set web-2: %v", err)
	}
	if !bytes.Equal(p3.Before, p3.After) {
		t.Fatalf("expected no byte changes for web-2, diff:\n%s", p3.Diff())
	}
	if len(p3.Warnings) != 1 || p3.Warnings[0].Code != "option_preserved" || p3.Warnings[0].Key != "ControlPath" {
		t.Fatalf("expected single ControlPath option_preserved warning, got %+v", p3.Warnings)
	}
	if err := p3.Capture(); err != nil {
		t.Fatal(err)
	}
	if b, err := p3.Commit(); err != nil || b != "" {
		t.Fatalf("expected no-op commit (empty backup), got backup=%q err=%v", b, err)
	}

	// 4. Host web-3 inherits ControlPath from Host * only: direct block gets all 3 options without touching Host *.
	p4, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-3",
		TemplateSet:  true,
		BaseSettings: muxOpts,
	})
	if err != nil {
		t.Fatalf("Plan set web-3: %v", err)
	}
	if len(p4.Warnings) != 0 || len(p4.Changes) != 3 {
		t.Fatalf("web-3 expected 3 additions & 0 warnings: changes=%+v warnings=%+v", p4.Changes, p4.Warnings)
	}

	// 5. web-1 with --force overwrites ControlPath in place (keeping `=` separator and `# keep me` comment) and ControlPersist, adds ControlMaster, zero warnings.
	p5, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-1",
		TemplateSet:  true,
		BaseSettings: muxOpts,
		Force:        true,
	})
	if err != nil {
		t.Fatalf("Plan set web-1 --force: %v", err)
	}
	if len(p5.Warnings) != 0 {
		t.Fatalf("expected 0 warnings with --force, got %+v", p5.Warnings)
	}
	wantWeb1Forced := "Host web-1\r\n" +
		"  HostName 10.1.0.2\r\n" +
		"  ControlPath=~/.ssh/cm-%C  # keep me\r\n" +
		"  ControlPersist 10m\r\n" +
		"  ControlMaster auto\r\n"
	if !strings.Contains(string(p5.After), wantWeb1Forced) {
		t.Fatalf("web-1 forced block mismatch:\n%q", string(p5.After))
	}
	if err := p5.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := p5.Commit(); err != nil {
		t.Fatal(err)
	}
	// Repeating --force on already matching host is idempotent (no-op).
	p5Repeat, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-1",
		TemplateSet:  true,
		BaseSettings: muxOpts,
		Force:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p5Repeat.Before, p5Repeat.After) || len(p5Repeat.Warnings) != 0 {
		t.Fatalf("expected idempotent repeat --force, diff:\n%s warnings=%+v", p5Repeat.Diff(), p5Repeat.Warnings)
	}

	// 6. Explicit CLI option overrides template key on web-2 (without --force):
	// CLI sets ControlPersist=5m while template keeps ControlPath preserved + emits warning for ControlPath.
	p6, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-2",
		TemplateSet:  true,
		BaseSettings: muxOpts,
		Settings:     []Setting{{Key: "ControlPersist", Value: "5m"}},
	})
	if err != nil {
		t.Fatalf("Plan set web-2 with CLI override: %v", err)
	}
	if !strings.Contains(string(p6.After), "  ControlPath ~/.ssh/other-%C\r\n  ControlPersist 5m\r\n") {
		t.Fatalf("CLI override with template mismatch:\n%q", string(p6.After))
	}
	if len(p6.Warnings) != 1 || p6.Warnings[0].Key != "ControlPath" {
		t.Fatalf("expected ControlPath warning, got %+v", p6.Warnings)
	}

	// 7. User-saved template with multiple IdentityFile and unknown directive UseKeychain on web-4.
	customTpl := []Setting{
		{Key: "User", Value: "deploy"},
		{Key: "IdentityFile", Value: "~/.ssh/new_1"},
		{Key: "IdentityFile", Value: "~/.ssh/new_2"},
		{Key: "UseKeychain", Value: "yes"},
	}
	p7Keep, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-4",
		TemplateSet:  true,
		BaseSettings: customTpl,
	})
	if err != nil {
		t.Fatalf("Plan set web-4 custom keep: %v", err)
	}
	wantWeb4Keep := "Host web-4\r\n" +
		"  HostName 10.1.0.5\r\n" +
		"  User existing\r\n" +
		"  IdentityFile ~/.ssh/old_a\r\n" +
		"  IdentityFile ~/.ssh/old_b\r\n" +
		"  UseKeychain yes\r\n"
	if !strings.Contains(string(p7Keep.After), wantWeb4Keep) {
		t.Fatalf("web-4 custom keep mismatch:\n%q", string(p7Keep.After))
	}
	if len(p7Keep.Warnings) != 2 || p7Keep.Warnings[0].Key != "User" || p7Keep.Warnings[1].Key != "IdentityFile" {
		t.Fatalf("web-4 keep warnings mismatch: %+v", p7Keep.Warnings)
	}

	p7Force, err := loadCat(t).Plan(Request{
		Command:      "set",
		Alias:        "web-4",
		TemplateSet:  true,
		BaseSettings: customTpl,
		Force:        true,
	})
	if err != nil {
		t.Fatalf("Plan set web-4 custom force: %v", err)
	}
	wantWeb4Force := "Host web-4\r\n" +
		"  HostName 10.1.0.5\r\n" +
		"  User deploy\r\n" +
		"  IdentityFile ~/.ssh/new_1\r\n" +
		"  IdentityFile ~/.ssh/new_2\r\n" +
		"  UseKeychain yes\r\n"
	if !strings.Contains(string(p7Force.After), wantWeb4Force) || len(p7Force.Warnings) != 0 {
		t.Fatalf("web-4 custom force mismatch:\n%q\nwarnings=%+v", string(p7Force.After), p7Force.Warnings)
	}

	// 8. Multi-alias guard, --split, --all-aliases, wildcard --split rejection, concurrent modification, and backup overlap.
	_, err = loadCat(t).Plan(Request{Command: "set", Alias: "share-1", TemplateSet: true, BaseSettings: muxOpts})
	assertHostErrCode(t, err, "multi_alias_block")

	_, err = loadCat(t).Plan(Request{Command: "set", Alias: "wild-1", TemplateSet: true, BaseSettings: muxOpts, Split: true})
	assertHostErrCode(t, err, "invalid_usage")

	pSplit, err := loadCat(t).Plan(Request{Command: "set", Alias: "share-1", TemplateSet: true, BaseSettings: muxOpts, Split: true})
	if err != nil {
		t.Fatalf("Plan set share-1 --split: %v", err)
	}
	if !strings.Contains(string(pSplit.After), "Host share-2\r\n  HostName 10.1.0.6\r\nHost share-1\r\n  HostName 10.1.0.6\r\n  ControlMaster auto\r\n  ControlPath ~/.ssh/cm-%C\r\n  ControlPersist 10m\r\n") {
		t.Fatalf("split block mismatch:\n%q", string(pSplit.After))
	}

	// Concurrent modification check.
	pConc, err := loadCat(t).Plan(Request{Command: "set", Alias: "share-1", TemplateSet: true, BaseSettings: muxOpts, AllAliases: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := pConc.Capture(); err != nil {
		t.Fatal(err)
	}
	external := append([]byte(nil), pConc.Before...)
	external = append(external, []byte("# external edit\r\n")...)
	if err := os.WriteFile(realInc, external, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = pConc.Commit()
	assertHostErrCode(t, err, "concurrent_modification")
	if cur, _ := os.ReadFile(realInc); !bytes.Equal(cur, external) {
		t.Fatalf("external edit was not preserved after concurrent_modification")
	}

	// Backup directory overlapping .ssh or Include directory fails with write_failed and leaves file untouched.
	t.Setenv("XDG_STATE_HOME", sshDir)
	pOverlap, err := loadCat(t).Plan(Request{Command: "set", Alias: "share-1", TemplateSet: true, BaseSettings: muxOpts, AllAliases: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := pOverlap.Capture(); err != nil {
		t.Fatal(err)
	}
	_, err = pOverlap.Commit()
	assertHostErrCode(t, err, "write_failed")
	if cur, _ := os.ReadFile(realInc); !bytes.Equal(cur, external) {
		t.Fatalf("file changed on backup overlap write_failed")
	}
}
