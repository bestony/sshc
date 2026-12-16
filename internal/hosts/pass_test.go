package hosts

import (
	"strings"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestResolveAccountStaticInheritanceIPv6RenameAndMatchGuard(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "should-not-exist")
	cfg := "Host nas\n  HostName 192.168.1.20\n  User bai\n\n" +
		"Host v6box\n  HostName 2001:db8::1\n  User ops\n  Port 2222\n\n" +
		"Host bare\n\n" +
		"Host badport\n  HostName 10.0.0.1\n  Port notaport\n\n" +
		"Match exec \"touch " + marker + "\"\n  User hacked\n\n" +
		"Host *\n  User defaultuser\n  Port 2200\n"
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	cat := Index(tree)
	ctx := sc.EvalContext{LocalUser: "localme", HomeDir: home}

	res, err := cat.ResolveAccount("nas", ctx)
	if err != nil {
		t.Fatalf("ResolveAccount(nas): %v", err)
	}
	if res.Account != "bai@192.168.1.20:2200" || !res.MatchAffected {
		t.Fatalf("nas resolution = %+v", res)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Match exec was executed during static ResolveAccount!")
	}

	resV6, err := cat.ResolveAccount("v6box", ctx)
	if err != nil {
		t.Fatalf("ResolveAccount(v6box): %v", err)
	}
	if resV6.Account != "ops@[2001:db8::1]:2222" {
		t.Fatalf("v6box account = %q, want ops@[2001:db8::1]:2222", resV6.Account)
	}

	resBare, err := cat.ResolveAccount("bare", ctx)
	if err != nil {
		t.Fatalf("ResolveAccount(bare): %v", err)
	}
	if resBare.Account != "defaultuser@bare:2200" {
		t.Fatalf("bare account = %q, want defaultuser@bare:2200", resBare.Account)
	}

	// Default port 22 and local user when Host * does not override them.
	simpleTree := sc.ParseBytes(cfgPath, []byte("Host solo\n"))
	simpleCat := Index(&sc.ConfigTree{Root: simpleTree, Files: []*sc.Document{simpleTree}, Exists: true})
	resSolo, err := simpleCat.ResolveAccount("solo", ctx)
	if err != nil || resSolo.Account != "localme@solo:22" || resSolo.MatchAffected {
		t.Fatalf("solo resolution = (%+v, %v)", resSolo, err)
	}

	// Invalid port -> invalid_value; missing host -> host_not_found.
	var he *Error
	if _, err := cat.ResolveAccount("badport", ctx); !errors.As(err, &he) || he.Code != "invalid_value" {
		t.Fatalf("badport err = %v, want invalid_value", err)
	}
	if _, err := cat.ResolveAccount("missing", ctx); !errors.As(err, &he) || he.Code != "host_not_found" {
		t.Fatalf("missing err = %v, want host_not_found", err)
	}

	// AccountAliases maps accounts to aliases cleanly.
	aliases, matchAny := cat.AccountAliases(ctx)
	if !matchAny || !reflect.DeepEqual(aliases["bai@192.168.1.20:2200"], []string{"nas"}) || !reflect.DeepEqual(aliases["ops@[2001:db8::1]:2222"], []string{"v6box"}) {
		t.Fatalf("AccountAliases = (%v, %v)", aliases, matchAny)
	}

	// Rename nas -> nas-new keeps identical user@hostname:port account!
	stateDir := t.TempDir()
	renamePlan, err := cat.Plan(Request{Command: "rename", Alias: "nas", Target: "nas-new"})
	if err != nil {
		t.Fatal(err)
	}
	renamePlan.getenv = func(k string) string {
		if k == "XDG_STATE_HOME" {
			return stateDir
		}
		return ""
	}
	renamePlan.userHomeDir = func() (string, error) { return home, nil }
	if err := renamePlan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := renamePlan.Commit(); err != nil {
		t.Fatal(err)
	}
	tree2, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	resAfter, err := Index(tree2).ResolveAccount("nas-new", ctx)
	if err != nil || resAfter.Account != res.Account {
		t.Fatalf("after rename account = (%q, %v), want %q", resAfter.Account, err, res.Account)
	}
}

func TestPlanPassAuthLosslessRoundTripSplitDryRunAndUndo(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	stateDir := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	initial := "\xef\xbb\xbf# top comment\r\n" +
		"# plain host comment\r\n" +
		"Host nas\r\n" +
		"    HostName 192.168.1.20\r\n" +
		"    User bai\r\n" +
		"\r\n" +
		"# sshc: tags=prod,db group=work x-owner=ops\r\n" +
		"Host web-1 web-2\r\n" +
		"    HostName 10.0.1.10\r\n" +
		"    User deploy\r\n" +
		"\r\n" +
		"Host wild *.corp\r\n" +
		"    User corp\r\n"

	realCfg := filepath.Join(t.TempDir(), "real-config")
	if err := os.WriteFile(realCfg, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(realCfg, cfgPath); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(cfgPath, []byte(initial), 0600); err != nil {
			t.Fatal(err)
		}
	}

	getenv := func(k string) string {
		if k == "XDG_STATE_HOME" {
			return stateDir
		}
		return ""
	}
	homeFn := func() (string, error) { return home, nil }
	load := func() *Catalog {
		t.Helper()
		tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		return Index(tree)
	}

	// 1. pass-set on nas adds ONLY `# sshc: auth=password\r\n` directly above Host nas.
	resSet, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-set", Alias: "nas"})
	if err != nil || !resSet.AuthChanged {
		t.Fatalf("PlanPassAuth(pass-set nas) = (%+v, %v)", resSet, err)
	}
	resSet.Plan.getenv = getenv
	resSet.Plan.userHomeDir = homeFn
	resSet.Plan.Verify = VerifyOptions{Disabled: true}
	if err := resSet.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	// Diff check (dry-run has zero disk side effects).
	if diff := resSet.Plan.Diff(); diff == "" {
		t.Fatalf("expected non-empty diff")
	}
	if cur, _ := os.ReadFile(cfgPath); string(cur) != initial {
		t.Fatalf("Plan/Diff mutated file before Commit")
	}
	backupPath, err := resSet.Plan.Commit()
	if err != nil || backupPath == "" {
		t.Fatalf("Commit pass-set: backup=%q err=%v", backupPath, err)
	}
	canonStateDir, err := filepath.EvalSymlinks(stateDir)
	if err != nil {
		canonStateDir = filepath.Clean(stateDir)
	}
	canonBackup, err := filepath.EvalSymlinks(backupPath)
	if err != nil {
		canonBackup = filepath.Clean(backupPath)
	}
	if rel, relErr := filepath.Rel(canonStateDir, canonBackup); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		t.Fatalf("backup %q (canon %q) not under XDG_STATE_HOME %q (canon %q)", backupPath, canonBackup, stateDir, canonStateDir)
	}
	wantAfterSet := "\xef\xbb\xbf# top comment\r\n" +
		"# plain host comment\r\n" +
		"# sshc: auth=password\r\n" +
		"Host nas\r\n" +
		"    HostName 192.168.1.20\r\n" +
		"    User bai\r\n" +
		"\r\n" +
		"# sshc: tags=prod,db group=work x-owner=ops\r\n" +
		"Host web-1 web-2\r\n" +
		"    HostName 10.0.1.10\r\n" +
		"    User deploy\r\n" +
		"\r\n" +
		"Host wild *.corp\r\n" +
		"    User corp\r\n"
	if got, _ := os.ReadFile(cfgPath); string(got) != wantAfterSet {
		t.Fatalf("after pass-set mismatch:\ngot:  %q\nwant: %q", string(got), wantAfterSet)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Lstat(cfgPath); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink broken after Commit: fi=%v err=%v", fi, err)
		}
	}

	// 2. Re-running pass-set on nas is idempotent for ssh_config (AuthChanged=false).
	resSet2, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-set", Alias: "nas"})
	if err != nil || resSet2.AuthChanged {
		t.Fatalf("idempotent pass-set = (%+v, %v)", resSet2, err)
	}

	// 3. pass-rm on nas restores initial bytes byte-for-byte!
	resRm, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-rm", Alias: "nas"})
	if err != nil || !resRm.AuthChanged {
		t.Fatalf("PlanPassAuth(pass-rm nas) = (%+v, %v)", resRm, err)
	}
	resRm.Plan.getenv = getenv
	resRm.Plan.userHomeDir = homeFn
	resRm.Plan.Verify = VerifyOptions{Disabled: true}
	if err := resRm.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := resRm.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != initial {
		t.Fatalf("after pass-rm did not restore byte-for-byte:\ngot:  %q\nwant: %q", string(got), initial)
	}

	// 4. pass-rm again when auth=password is absent -> AuthChanged=false.
	resRm2, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-rm", Alias: "nas"})
	if err != nil || resRm2.AuthChanged {
		t.Fatalf("idempotent pass-rm = (%+v, %v)", resRm2, err)
	}

	// 5. Multi-alias block protection, wildcard --split rejection, and concrete --split.
	var he *Error
	if _, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-set", Alias: "web-1"}); !errors.As(err, &he) || he.Code != "multi_alias_block" {
		t.Fatalf("multi-alias without flags = %v, want multi_alias_block", err)
	}
	if _, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-set", Alias: "wild", Split: true}); !errors.As(err, &he) || he.Code != "invalid_usage" {
		t.Fatalf("wildcard --split = %v, want invalid_usage", err)
	}
	splitRes, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-set", Alias: "web-1", Split: true})
	if err != nil || !splitRes.AuthChanged {
		t.Fatalf("concrete --split = (%+v, %v)", splitRes, err)
	}
	splitRes.Plan.getenv = getenv
	splitRes.Plan.userHomeDir = homeFn
	splitRes.Plan.Verify = VerifyOptions{Disabled: true}
	if err := splitRes.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	if _, err := splitRes.Plan.Commit(); err != nil {
		t.Fatal(err)
	}
	afterSplit := load()
	b1, err := afterSplit.Find("web-1")
	if err != nil || b1.Auth == nil || *b1.Auth != "password" || b1.Group != "work" || len(b1.Tags) != 2 {
		t.Fatalf("split web-1 = (%+v, %v)", b1, err)
	}
	b2, err := afterSplit.Find("web-2")
	if err != nil || b2.Auth != nil || b2.Extra["x-owner"] != "ops" {
		t.Fatalf("remaining web-2 = (%+v, %v)", b2, err)
	}

	// 6. Concurrent modification detection.
	concRes, err := load().PlanPassAuth(PassAuthRequest{Command: "pass-rm", Alias: "web-1"})
	if err != nil {
		t.Fatal(err)
	}
	concRes.Plan.getenv = getenv
	concRes.Plan.userHomeDir = homeFn
	if err := concRes.Plan.Capture(); err != nil {
		t.Fatal(err)
	}
	targetFile := cfgPath
	if runtime.GOOS != "windows" {
		targetFile = realCfg
	}
	curBytes, _ := os.ReadFile(targetFile)
	if err := os.WriteFile(targetFile, append(curBytes, []byte("# concurrent edit\r\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := concRes.Plan.Commit(); !errors.As(err, &he) || he.Code != "concurrent_modification" {
		t.Fatalf("concurrent commit err = %v, want concurrent_modification", err)
	}
}
