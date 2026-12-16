package hosts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func noSSHVersion(_ context.Context) (OpenSSHVersion, bool) {
	return OpenSSHVersion{}, false
}

func fixedSSHVersion(major, minor int) func(context.Context) (OpenSSHVersion, bool) {
	return func(_ context.Context) (OpenSSHVersion, bool) {
		return OpenSSHVersion{Major: major, Minor: minor}, true
	}
}

func safeDoctorOpts(home string) DoctorOptions {
	return DoctorOptions{
		HomeDir:          home,
		SSHDir:           filepath.Join(home, ".ssh"),
		DetectSSHVersion: fixedSSHVersion(9, 9),
		AuditPermissions: func(_ string, _ []string, _ string) []safewrite.PermissionIssue { return nil },
		LookPath: func(name string) (string, error) {
			return "/usr/bin/" + name, nil
		},
	}
}

func findByCode(findings []DoctorFinding, code string) []DoctorFinding {
	var out []DoctorFinding
	for _, f := range findings {
		if f.Code == code {
			out = append(out, f)
		}
	}
	return out
}

func TestDiagnoseCleanConfig(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(sshDir, "id_ed25519")
	if err := os.WriteFile(keyPath, []byte("synthetic-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"# sshc: tags=prod,web group=work",
		"Host web-1",
		"    HostName 10.0.1.11",
		"    User deploy",
		"    Port 2222",
		"    IdentityFile ~/.ssh/id_ed25519",
		"    IdentityFile none",
		"",
		"Host *",
		"    User ubuntu",
		"    ServerAliveInterval 30",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	opts := safeDoctorOpts(home)
	report := Diagnose(tree, opts)
	if !report.Exists || len(report.Findings) != 0 || report.Summary.Total != 0 || report.HasFailure() {
		t.Fatalf("expected clean report, got %+v", report)
	}
}

func TestDiagnoseIdentityFiles(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(sshDir, "id_ok")
	existingPub := filepath.Join(sshDir, "id_agent.pub")
	existingWeb1 := filepath.Join(sshDir, "id_web-1")
	for _, p := range []string{existing, existingPub, existingWeb1} {
		if err := os.WriteFile(p, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dangling := filepath.Join(sshDir, "id_dangling")
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(sshDir, "nonexistent_target"), dangling); err != nil {
			t.Fatal(err)
		}
	}

	lines := []string{
		"IdentityFile ~/.ssh/id_global_missing",
		"Host web-1 web-2",
		"    IdentityFile ~/.ssh/id_ok",
		"    IdentityFile ~/.ssh/id_agent.pub",
		"    IdentityFile ~/.ssh/id_missing_shared",
		"    IdentityFile ~/.ssh/id_%n",
		"    IdentityFile none",
		"    IdentityFile ${UNSET_SSHC_VAR}/id_skip",
		"Host *",
		"    IdentityFile ~/.ssh/id_%n",
	}
	if runtime.GOOS != "windows" {
		lines = append(lines, "Host link-host", "    IdentityFile ~/.ssh/id_dangling")
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	opts := safeDoctorOpts(home)
	opts.EvalCtx = sc.EvalContext{
		HomeDir:   home,
		LocalUser: "tester",
		LocalHost: "devbox.local",
		Env:       func(string) (string, bool) { return "", false },
	}
	opts.HasEvalCtx = true

	report := Diagnose(tree, opts)
	missing := findByCode(report.Findings, "missing_identity_file")

	wantCount := 3
	if runtime.GOOS != "windows" {
		wantCount = 4
	}
	if len(missing) != wantCount {
		t.Fatalf("expected %d missing_identity_file findings, got %d: %+v", wantCount, len(missing), missing)
	}
	// Line 1: global missing -> aliases=[]
	if *missing[0].Line != 1 || len(missing[0].Aliases) != 0 || missing[0].Severity != SeverityError {
		t.Fatalf("unexpected finding[0]: %+v", missing[0])
	}
	// Line 5: shared block missing -> aliases=["web-1", "web-2"]
	if *missing[1].Line != 5 || !slices.Equal(missing[1].Aliases, []string{"web-1", "web-2"}) {
		t.Fatalf("unexpected finding[1]: %+v", missing[1])
	}
	// Line 6: id_%n -> web-1 exists, only web-2 missing
	if *missing[2].Line != 6 || !slices.Equal(missing[2].Aliases, []string{"web-2"}) {
		t.Fatalf("unexpected finding[2]: %+v", missing[2])
	}
	if runtime.GOOS != "windows" {
		if *missing[3].Line != 12 || !slices.Equal(missing[3].Aliases, []string{"link-host"}) {
			t.Fatalf("unexpected dangling symlink finding: %+v", missing[3])
		}
	}
}

func TestDiagnoseKnockPath(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Plain config without knock does NOT trigger sshc_not_in_path even when PATH lacks sshc.
	plainCfg := filepath.Join(sshDir, "plain")
	if err := os.WriteFile(plainCfg, []byte("Host web-1\n    HostName 10.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	plainTree, err := sc.LoadFile(plainCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	opts := safeDoctorOpts(home)
	lookCalled := false
	opts.LookPath = func(string) (string, error) {
		lookCalled = true
		return "", errors.New("not found")
	}
	repPlain := Diagnose(plainTree, opts)
	if lookCalled || len(findByCode(repPlain.Findings, "sshc_not_in_path")) != 0 {
		t.Fatalf("plain config should not invoke lookPath or report sshc_not_in_path: called=%v findings=%+v", lookCalled, repPlain.Findings)
	}

	// 2. Explicit absolute path ProxyCommand does NOT trigger sshc_not_in_path.
	absCfg := filepath.Join(sshDir, "abs")
	if err := os.WriteFile(absCfg, []byte("Host web-abs\n    ProxyCommand /usr/local/bin/sshc proxy %n %h %p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	absTree, err := sc.LoadFile(absCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	repAbs := Diagnose(absTree, opts)
	if len(findByCode(repAbs.Findings, "sshc_not_in_path")) != 0 {
		t.Fatalf("absolute sshc path should not report sshc_not_in_path: %+v", repAbs.Findings)
	}

	// 3. Bare `sshc proxy` and `knock=` metadata without sshc in PATH -> error findings at exact lines.
	knockCfg := filepath.Join(sshDir, "knock")
	knockContent := strings.Join([]string{
		"# sshc: knock=tcp:7000,udp:8000",
		"Host web-knock",
		"    HostName 10.0.1.11",
		"    ProxyCommand sshc proxy %n %h %p",
		"",
		"# sshc: knock=tcp:9000",
		"Host meta-only",
		"    HostName 10.0.1.12",
		"",
	}, "\n")
	if err := os.WriteFile(knockCfg, []byte(knockContent), 0o600); err != nil {
		t.Fatal(err)
	}
	knockTree, err := sc.LoadFile(knockCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	repKnock := Diagnose(knockTree, opts)
	got := findByCode(repKnock.Findings, "sshc_not_in_path")
	if len(got) != 2 {
		t.Fatalf("expected 2 sshc_not_in_path findings, got %+v", got)
	}
	if got[0].Severity != SeverityError || *got[0].Line != 4 || !slices.Equal(got[0].Aliases, []string{"web-knock"}) {
		t.Fatalf("unexpected knock finding[0]: %+v", got[0])
	}
	if got[1].Severity != SeverityError || *got[1].Line != 6 || !slices.Equal(got[1].Aliases, []string{"meta-only"}) {
		t.Fatalf("unexpected knock finding[1]: %+v", got[1])
	}
}

func TestDiagnoseShadowedAndDuplicateOptions(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	key1 := filepath.Join(sshDir, "k1")
	key2 := filepath.Join(sshDir, "k2")
	_ = os.WriteFile(key1, []byte("k1"), 0o600)
	_ = os.WriteFile(key2, []byte("k2"), 0o600)

	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"Host *",                                 // 1
		"    User root",                          // 2
		"    ProxyJump bastion",                  // 3
		"",                                       // 4
		"Host web-1 web-2",                       // 5
		"    HostName 10.0.1.11",                 // 6
		"    User deploy",                        // 7 -> shadowed by line 2 (aggregated for web-1, web-2)
		"    Port 2222",                          // 8
		"    Port 2223",                          // 9 -> duplicate_option in same block (winner line 8)
		"    ProxyCommand ssh -W %h:%p jump",     // 10 -> proxy_conflict (error) with line 3 ProxyJump
		"    PubkeyAcceptedKeyTypes ssh-ed25519", // 11
		"    PubkeyAcceptedAlgorithms +ssh-rsa",  // 12 -> duplicate_option via deprecated alias
		"    IdentityFile ~/.ssh/k1",             // 13 (accumulative - NOT shadowed)
		"    IdentityFile ~/.ssh/k2",             // 14 (accumulative - NOT shadowed)
		"    LocalForward 8080 127.0.0.1:80",     // 15 (accumulative)
		"    LocalForward 8443 127.0.0.1:443",    // 16 (accumulative)
		"    SendEnv LANG",                       // 17 (accumulative)
		"    SendEnv LC_*",                       // 18 (accumulative)
		"    ProxyJump edge",                     // 19 -> shadowed by line 3 ProxyJump (same option)
		"",                                       // 20
		"Host bastion",                           // 21
		"    ProxyJump none",                     // 22 -> shadowed by line 3 ProxyJump (same option)
		"Host edge",                              // 23
		"    HostName 203.0.113.10",              // 24
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	report := Diagnose(tree, safeDoctorOpts(home))

	shadowed := findByCode(report.Findings, "shadowed_option")
	if len(shadowed) != 3 {
		t.Fatalf("expected 3 shadowed_option findings, got %+v", shadowed)
	}
	if *shadowed[0].Line != 7 || !slices.Equal(shadowed[0].Aliases, []string{"web-1", "web-2"}) || shadowed[0].Detail.WinnerLine != 2 || shadowed[0].Detail.PossibleMatch {
		t.Fatalf("unexpected shadowed[0]: %+v", shadowed[0])
	}
	if *shadowed[1].Line != 19 || shadowed[1].Detail.WinnerOption != "ProxyJump" || shadowed[1].Detail.WinnerLine != 3 {
		t.Fatalf("unexpected shadowed[1]: %+v", shadowed[1])
	}
	if *shadowed[2].Line != 22 || shadowed[2].Detail.WinnerOption != "ProxyJump" || shadowed[2].Detail.WinnerLine != 3 {
		t.Fatalf("unexpected shadowed[2]: %+v", shadowed[2])
	}

	conflicts := findByCode(report.Findings, "proxy_conflict")
	if len(conflicts) != 1 || conflicts[0].Severity != SeverityError || *conflicts[0].Line != 10 ||
		!slices.Equal(conflicts[0].Aliases, []string{"web-1", "web-2"}) ||
		conflicts[0].Detail.WinnerOption != "ProxyJump" || conflicts[0].Detail.WinnerLine != 3 {
		t.Fatalf("expected single error proxy_conflict on line 10, got %+v", conflicts)
	}

	dups := findByCode(report.Findings, "duplicate_option")
	if len(dups) != 2 {
		t.Fatalf("expected 2 duplicate_option findings, got %+v", dups)
	}
	if *dups[0].Line != 9 || dups[0].Detail.WinnerLine != 8 {
		t.Fatalf("unexpected duplicate_option[0]: %+v", dups[0])
	}
	if *dups[1].Line != 12 || dups[1].Detail.WinnerLine != 11 {
		t.Fatalf("unexpected duplicate_option[1]: %+v", dups[1])
	}
}

func TestDiagnoseMatchShadowingConservativeAndNoExec(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "exec-ran")
	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		`Match exec "touch ` + filepath.ToSlash(sentinel) + `"`, // 1
		"    User execuser",             // 2
		"Match final all",               // 3 (Pass 2 only -> must NOT shadow Pass 1)
		"    Port 2299",                 // 4
		"Match originalhost other-host", // 5 (statically excluded for app-1)
		"    ConnectTimeout 5",          // 6
		"Match all",                     // 7 (possible Match)
		"    ServerAliveInterval 15",    // 8
		"Host app-1",                    // 9
		"    HostName 10.0.2.10",        // 10
		"    User deploy",               // 11 -> possible shadow by line 2 (Match exec)
		"    Port 2222",                 // 12 -> NOT shadowed by Match final
		"    ConnectTimeout 10",         // 13 -> NOT shadowed by Match originalhost other-host
		"    ServerAliveInterval 30",    // 14 -> possible shadow by line 8 (Match all)
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	report := Diagnose(tree, safeDoctorOpts(home))

	// Match exec sentinel MUST NOT exist.
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatalf("Match exec was unexpectedly executed: sentinel stat err=%v", err)
	}

	shadowed := findByCode(report.Findings, "shadowed_option")
	if len(shadowed) != 2 {
		t.Fatalf("expected 2 possible Match shadowed_option findings, got %+v", shadowed)
	}
	if *shadowed[0].Line != 11 || !shadowed[0].Detail.PossibleMatch || shadowed[0].Detail.WinnerLine != 2 {
		t.Fatalf("unexpected Match exec shadow: %+v", shadowed[0])
	}
	if *shadowed[1].Line != 14 || !shadowed[1].Detail.PossibleMatch || shadowed[1].Detail.WinnerLine != 8 {
		t.Fatalf("unexpected Match all shadow: %+v", shadowed[1])
	}
}

func TestDiagnoseTypoSuggestionAndDuplicateAliases(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}
	incPath := filepath.Join(confD, "work.conf")
	if err := os.WriteFile(incPath, []byte("Host web-1\n    HostName 10.0.1.99\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"IgnoreUnknown VendorAllowed*", // 1
		"Host web-1",                   // 2
		"    HostName 10.0.1.11",       // 3
		"    ServerAliveIntervall 30",  // 4 -> typo for ServerAliveInterval
		"    IdenityFile ~/.ssh/k",     // 5 -> typo for IdentityFile
		"    VendorAllowedOpt yes",     // 6 -> ignored by IgnoreUnknown
		"    CompletelyUnrelatedXyz 1", // 7 -> unknown without suggestion
		"Include config.d/work.conf",   // 8 -> duplicate web-1 in incPath:1
		"Host *",                       // 9
		"    Compression yes",          // 10
		"Host *",                       // 11 (pattern block -> NOT duplicate_alias)
		"    TCPKeepAlive yes",         // 12
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	report := Diagnose(tree, safeDoctorOpts(home))

	unk := findByCode(report.Findings, "unknown_keyword")
	if len(unk) != 3 {
		t.Fatalf("expected 3 unknown_keyword findings, got %+v", unk)
	}
	if *unk[0].Line != 4 || unk[0].Detail.Suggestion != "ServerAliveInterval" {
		t.Fatalf("expected ServerAliveInterval suggestion at line 4, got %+v", unk[0])
	}
	if *unk[1].Line != 5 || unk[1].Detail.Suggestion != "IdentityFile" {
		t.Fatalf("expected IdentityFile suggestion at line 5, got %+v", unk[1])
	}
	if *unk[2].Line != 7 || unk[2].Detail.Suggestion != "" {
		t.Fatalf("expected empty suggestion at line 7, got %+v", unk[2])
	}

	dups := findByCode(report.Findings, "duplicate_alias")
	if len(dups) != 1 {
		t.Fatalf("expected 1 duplicate_alias finding, got %+v", dups)
	}
	if *dups[0].File != absCleanPath(incPath) || *dups[0].Line != 1 || !slices.Equal(dups[0].Aliases, []string{"web-1"}) || dups[0].Detail.FirstLine != 2 {
		t.Fatalf("unexpected duplicate_alias: %+v", dups[0])
	}
}

func TestDiagnoseIncludesBackupMetadataAndHardErrors(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}
	bakFile := filepath.Join(confD, "work.bak")
	hiddenBak := filepath.Join(confD, ".hidden.bak")
	bomFile := filepath.Join(confD, "bom.conf")
	cycleFile := filepath.Join(confD, "cycle.conf")
	if err := os.WriteFile(bakFile, []byte("Host from-bak\n    HostName 10.0.9.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hiddenBak, []byte("Host hidden\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bomFile, append([]byte{0xEF, 0xBB, 0xBF}, []byte("Host bom-host\n    HostName \"unterminated\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cycleFile, []byte("Include config.d/cycle.conf\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"Include config.d/old/*",            // 1 -> include_no_match (info)
		"Include config.d/*",                // 2 -> include_backup_file (warn, work.bak only, NOT .hidden.bak)
		"# sshc: tags=old",                  // 3 -> duplicate_meta (warn)
		"# sshc: knock=bad knock-delay=bad", // 4 -> invalid_meta (warn, deduplicated to 1)
		"Host meta-host",                    // 5
		"    HostName 10.0.3.1",             // 6
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	report := Diagnose(tree, safeDoctorOpts(home))

	noMatch := findByCode(report.Findings, "include_no_match")
	if len(noMatch) != 1 || noMatch[0].Severity != SeverityInfo || *noMatch[0].Line != 1 {
		t.Fatalf("unexpected include_no_match: %+v", noMatch)
	}
	baks := findByCode(report.Findings, "include_backup_file")
	if len(baks) != 1 || baks[0].Severity != SeverityWarn || *baks[0].Line != 2 || baks[0].Detail.MatchedFile != absCleanPath(bakFile) {
		t.Fatalf("unexpected include_backup_file: %+v", baks)
	}
	dupMeta := findByCode(report.Findings, "duplicate_meta")
	if len(dupMeta) != 1 || *dupMeta[0].Line != 3 || !slices.Equal(dupMeta[0].Aliases, []string{"meta-host"}) {
		t.Fatalf("unexpected duplicate_meta: %+v", dupMeta)
	}
	invMeta := findByCode(report.Findings, "invalid_meta")
	if len(invMeta) != 1 || *invMeta[0].Line != 4 || !slices.Equal(invMeta[0].Aliases, []string{"meta-host"}) {
		t.Fatalf("unexpected invalid_meta: %+v", invMeta)
	}
	boms := findByCode(report.Findings, string(sc.ErrCompatUTF8BOM))
	if len(boms) != 1 || boms[0].Severity != SeverityError || *boms[0].Line != 1 || *boms[0].File != absCleanPath(bomFile) {
		t.Fatalf("unexpected compat_utf8_bom: %+v", boms)
	}
	unterm := findByCode(report.Findings, string(sc.ErrUnterminatedQuote))
	if len(unterm) != 1 || unterm[0].Severity != SeverityError || *unterm[0].Line != 2 {
		t.Fatalf("unexpected unterminated_quote: %+v", unterm)
	}
	cycles := findByCode(report.Findings, string(sc.ErrIncludeCycle))
	if len(cycles) != 1 || cycles[0].Severity != SeverityError || *cycles[0].File != absCleanPath(cycleFile) || *cycles[0].Line != 1 {
		t.Fatalf("unexpected include_cycle: %+v", cycles)
	}
}

func TestDiagnoseOpenSSHVersionCompat(t *testing.T) {
	// Version parser checks across Linux, macOS, and Windows formats.
	for _, tc := range []struct {
		raw     string
		wantOK  bool
		wantStr string
	}{
		{"OpenSSH_for_Windows_8.1p1, LibreSSL 3.0.2", true, "8.1"},
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13", true, "9.6"},
		{"OpenSSH_8.9p1, LibreSSL 3.3.6", true, "8.9"},
		{"Dropbear v2022.83", false, ""},
	} {
		v, ok := ParseOpenSSHVersion(tc.raw)
		if ok != tc.wantOK || (ok && v.String() != tc.wantStr) {
			t.Fatalf("ParseOpenSSHVersion(%q) = (%v, %v), want (%s, %v)", tc.raw, v, ok, tc.wantStr, tc.wantOK)
		}
	}

	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"IgnoreUnknown RequiredRSASize",  // 1
		"Host app",                       // 2
		"    HostName 10.0.4.1 # inline", // 3 -> inline comment requires 8.5+
		"    Tag prod",                   // 4 -> requires 8.8+
		"    RequiredRSASize 3072",       // 5 -> requires 9.1+, but ignored by IgnoreUnknown!
		"    ObscureKeystrokeTiming no",  // 6 -> requires 9.5+
		"Match tagged prod",              // 7 -> requires 8.8+
		"    ForwardAgent no",            // 8
		"Match localnetwork 10.0.0.0/8",  // 9 -> requires 9.4+
		"    Compression no",             // 10
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}

	// OpenSSH 8.1 -> inline comment (line 3) + Tag (line 4) + ObscureKeystrokeTiming (line 6) + Match tagged (line 7) + Match localnetwork (line 9); line 5 ignored!
	opts81 := safeDoctorOpts(home)
	opts81.DetectSSHVersion = fixedSSHVersion(8, 1)
	rep81 := Diagnose(tree, opts81)
	if rep81.OpenSSHVersion == nil || *rep81.OpenSSHVersion != "8.1" {
		t.Fatalf("expected openssh_version 8.1, got %v", rep81.OpenSSHVersion)
	}
	if inline := findByCode(rep81.Findings, string(sc.ErrCompatOpenSSH81InlineComment)); len(inline) != 1 || *inline[0].Line != 3 {
		t.Fatalf("expected 1 inline comment compat warn at line 3 on 8.1, got %+v", inline)
	}
	vers81 := findByCode(rep81.Findings, string(sc.ErrCompatOpenSSHVersion))
	if len(vers81) != 4 {
		t.Fatalf("expected 4 compat_openssh_version findings on 8.1 (line 5 ignored), got %+v", vers81)
	}
	wantLines := []int{4, 6, 7, 9}
	for i, l := range wantLines {
		if *vers81[i].Line != l {
			t.Fatalf("vers81[%d] line = %d, want %d (%+v)", i, *vers81[i].Line, l, vers81[i])
		}
	}

	// OpenSSH 9.0 -> no inline comment, no Tag/Match tagged (8.8), only ObscureKeystrokeTiming (9.5, line 6) + Match localnetwork (9.4, line 9)
	opts90 := safeDoctorOpts(home)
	opts90.DetectSSHVersion = fixedSSHVersion(9, 0)
	rep90 := Diagnose(tree, opts90)
	if len(findByCode(rep90.Findings, string(sc.ErrCompatOpenSSH81InlineComment))) != 0 {
		t.Fatalf("unexpected inline comment warning on 9.0")
	}
	vers90 := findByCode(rep90.Findings, string(sc.ErrCompatOpenSSHVersion))
	if len(vers90) != 2 || *vers90[0].Line != 6 || *vers90[1].Line != 9 {
		t.Fatalf("expected lines [6, 9] on 9.0, got %+v", vers90)
	}

	// OpenSSH 9.9 -> zero compat warnings
	opts99 := safeDoctorOpts(home)
	opts99.DetectSSHVersion = fixedSSHVersion(9, 9)
	rep99 := Diagnose(tree, opts99)
	if len(findByCode(rep99.Findings, string(sc.ErrCompatOpenSSHVersion))) != 0 {
		t.Fatalf("unexpected compat warnings on 9.9: %+v", rep99.Findings)
	}

	// Missing ssh -> openssh_version nil, zero compat warnings
	optsMissing := safeDoctorOpts(home)
	optsMissing.DetectSSHVersion = noSSHVersion
	repMissing := Diagnose(tree, optsMissing)
	if repMissing.OpenSSHVersion != nil || len(findByCode(repMissing.Findings, string(sc.ErrCompatOpenSSHVersion))) != 0 {
		t.Fatalf("expected nil version and zero compat findings when ssh missing: %+v", repMissing)
	}
}

func TestDiagnoseInvalidTunnelMetadataSingleFinding(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	content := strings.Join([]string{
		"# sshc: tags=prod tunnel.db=L:5432:localhost:5432 x.team.owner=ops",
		"Host good-host",
		"    HostName 10.0.1.10",
		"# sshc: tunnel.db=X:5432:localhost:5432 tunnel.web=D:0",
		"Host bad-host",
		"    HostName 10.0.1.11",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	rep := Diagnose(tree, safeDoctorOpts(home))
	inv := findByCode(rep.Findings, "invalid_meta")
	if len(inv) != 1 || inv[0].Severity != SeverityWarn || *inv[0].Line != 4 || !slices.Equal(inv[0].Aliases, []string{"bad-host"}) {
		t.Fatalf("expected single invalid_meta warning on line 4 for bad-host, got %+v", inv)
	}
}

func TestDiagnoseUsesConfiguredSSHForVersionDetection(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host demo\n    HostName 10.0.1.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	fakeSSH := buildCustomSSHBinary(t, binDir, "fake-ssh-v", `package main
import ("fmt"; "os")
func main() {
	fmt.Fprintln(os.Stderr, "OpenSSH_8.4p1, OpenSSL 1.1.1")
}
`)

	// Custom ssh invoked even with empty PATH.
	t.Setenv("PATH", "")
	opts := safeDoctorOpts(home)
	opts.DetectSSHVersion = nil
	opts.LookPath = nil
	opts.SSH = settings.SSHSpec{Value: fakeSSH, Source: filepath.Join(home, "config.toml"), SourceType: settings.SourceFile}
	rep := Diagnose(tree, opts)
	if rep.OpenSSHVersion == nil || *rep.OpenSSHVersion != "8.4" {
		t.Fatalf("expected OpenSSHVersion 8.4 from custom ssh, got %v", rep.OpenSSHVersion)
	}

	// Missing custom ssh degrades gracefully to OpenSSHVersion == nil without error findings.
	optsMissing := safeDoctorOpts(home)
	optsMissing.DetectSSHVersion = nil
	optsMissing.LookPath = nil
	optsMissing.SSH = settings.SSHSpec{Value: filepath.Join(binDir, "no-such-ssh"), Source: filepath.Join(home, "config.toml"), SourceType: settings.SourceFile}
	repMissing := Diagnose(tree, optsMissing)
	if repMissing.OpenSSHVersion != nil || repMissing.HasFailure() {
		t.Fatalf("expected nil OpenSSHVersion and no failure for missing custom ssh, got %+v", repMissing)
	}
}

func TestDiagnoseJumpHostMissingAndDirectAddressExemptions(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confD, 0o700); err != nil {
		t.Fatal(err)
	}

	incPath := filepath.Join(confD, "jumps.conf")
	incBody := strings.Join([]string{
		"Host edge",
		"    HostName 203.0.113.10",
		"Host app-1",
		"    ProxyJump edge,missing-mid", // line 4 -> missing-mid
		"",
	}, "\n")
	if err := os.WriteFile(incPath, []byte(incBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(sshDir, "config")
	cfgBody := strings.Join([]string{
		"Include conf.d/*.conf",
		"Host web-1",
		"    ProxyJump baston", // line 3 -> missing (Host * and Host bast* must not mask)
		"Host direct-1",
		"    ProxyJump ops@jump-host:2222",
		"Host direct-2",
		"    ProxyJump ops@10.0.0.1",
		"Host direct-3",
		"    ProxyJump 10.0.0.2",
		"Host direct-4",
		"    ProxyJump [2001:db8::1]:2222",
		"Host direct-5",
		"    ProxyJump ssh://ops@edge.example.com:22",
		"Host direct-6",
		"    ProxyJump jump.example.com",
		"Host direct-7",
		"    ProxyJump bastion:2222",
		"Host direct-8",
		"    ProxyJump none",
		"Host bast*",
		"    ProxyJump %r@%h",
		"Host *",
		"    ServerAliveInterval 30",
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	rep := Diagnose(tree, safeDoctorOpts(home))
	missing := findByCode(rep.Findings, "jump_host_missing")
	if len(missing) != 2 {
		t.Fatalf("expected 2 jump_host_missing findings, got %+v", missing)
	}
	if missing[0].Severity != SeverityError || *missing[0].File != absCleanPath(cfgPath) || *missing[0].Line != 3 ||
		!slices.Equal(missing[0].Aliases, []string{"web-1"}) || missing[0].Detail.JumpTarget != "baston" {
		t.Fatalf("unexpected missing[0]: %+v", missing[0])
	}
	if missing[1].Severity != SeverityError || *missing[1].File != absCleanPath(incPath) || *missing[1].Line != 4 ||
		!slices.Equal(missing[1].Aliases, []string{"app-1"}) || missing[1].Detail.JumpTarget != "missing-mid" {
		t.Fatalf("unexpected missing[1]: %+v", missing[1])
	}
	if !rep.HasFailure() {
		t.Fatalf("jump_host_missing must fail doctor")
	}
}

func TestDiagnoseJumpCyclesAllVariants(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Two-hop, self-loop, 3-hop, comma cycle, and non-cycle node entering cycle (deduplicated).
	cfgPath := filepath.Join(sshDir, "config")
	body := strings.Join([]string{
		"Host A",                 // 1
		"    ProxyJump B",        // 2
		"Host B",                 // 3
		"    ProxyJump A",        // 4
		"Host web-entry",         // 5 -> enters A<->B cycle, should not duplicate
		"    ProxyJump A",        // 6
		"Host self",              // 7
		"    ProxyJump self",     // 8
		"Host h1",                // 9
		"    ProxyJump h2",       // 10
		"Host h2",                // 11
		"    ProxyJump h3",       // 12
		"Host h3",                // 13
		"    ProxyJump h1",       // 14
		"Host c1",                // 15
		"    ProxyJump c2,c3",    // 16
		"Host c2",                // 17
		"    ProxyJump c1",       // 18
		"Host c3",                // 19
		"    HostName 10.0.0.3",  // 20
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	rep := Diagnose(tree, safeDoctorOpts(home))
	cycles := findByCode(rep.Findings, "jump_cycle")
	if len(cycles) != 4 {
		t.Fatalf("expected 4 deduplicated jump_cycle findings, got %d: %+v", len(cycles), cycles)
	}
	for _, f := range cycles {
		if f.Severity != SeverityError || f.File == nil || f.Line == nil || *f.Line <= 0 || len(f.Detail.JumpChain) < 2 {
			t.Fatalf("malformed jump_cycle finding: %+v", f)
		}
	}
	if !slices.Equal(cycles[0].Detail.JumpChain, []string{"A", "B", "A"}) || *cycles[0].Line != 2 {
		t.Fatalf("unexpected A<->B cycle finding: %+v", cycles[0])
	}
	if !slices.Equal(cycles[1].Detail.JumpChain, []string{"self", "self"}) || *cycles[1].Line != 8 {
		t.Fatalf("unexpected self cycle finding: %+v", cycles[1])
	}

	// 2. Host * inherited self-loop (bastion missing ProxyJump none).
	inhPath := filepath.Join(sshDir, "inherited.conf")
	inhBody := strings.Join([]string{
		"Host bastion",
		"    HostName 203.0.113.1",
		"Host *",
		"    ProxyJump bastion",
		"",
	}, "\n")
	if err := os.WriteFile(inhPath, []byte(inhBody), 0o600); err != nil {
		t.Fatal(err)
	}
	inhTree, err := sc.LoadFile(inhPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	inhRep := Diagnose(inhTree, safeDoctorOpts(home))
	inhCycles := findByCode(inhRep.Findings, "jump_cycle")
	if len(inhCycles) != 1 || !inhCycles[0].Detail.InheritedLoop || *inhCycles[0].Line != 4 ||
		!slices.Equal(inhCycles[0].Aliases, []string{"bastion"}) ||
		!slices.Equal(inhCycles[0].Detail.JumpChain, []string{"bastion", "bastion"}) {
		t.Fatalf("expected inherited bastion self-loop at line 4, got %+v", inhCycles)
	}
}

func TestDiagnoseProxyConflictAndExemptions(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	body := strings.Join([]string{
		"Host edge",
		"    HostName 203.0.113.10",
		"Host same-pj-pc",
		"    ProxyJump edge",
		"    ProxyCommand ssh -W %h:%p other", // line 5 -> proxy_conflict (same block)
		"Host same-pc-pj",
		"    ProxyCommand ssh -W %h:%p other",
		"    ProxyJump edge", // line 8 -> proxy_conflict (same block)
		"Host ok-none",
		"    ProxyJump none",
		"    ProxyCommand ssh -W %h:%p other", // OK: ProxyJump none
		"Host ok-fallback",
		"    ProxyJump edge",
		"Host prod-*",
		"    ProxyJump edge",
		"    ProxyCommand ssh -W %h:%p other", // line 16 -> proxy_conflict (pattern block)
		"Host staging-*",
		"    ProxyJump none",
		"    ProxyJump edge",                  // shadowed by ProxyJump none; must NOT conflict with ProxyCommand
		"    ProxyCommand ssh -W %h:%p other", // OK: ProxyJump disabled by none
		"Match exec \"exit 1\"",
		"    ProxyJump edge",
		"Host after-match",
		"    ProxyCommand ssh -W %h:%p other", // line 24 -> warn shadowed_option (possible Match, NOT error proxy_conflict)
		"Host *",
		"    ProxyCommand ssh -W %h:%p fallback", // OK: fallback after ok-fallback
		"",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	rep := Diagnose(tree, safeDoctorOpts(home))
	conflicts := findByCode(rep.Findings, "proxy_conflict")
	if len(conflicts) != 3 {
		t.Fatalf("expected 3 proxy_conflict findings, got %d: %+v", len(conflicts), conflicts)
	}
	if *conflicts[0].Line != 5 || !conflicts[0].Detail.SameBlock || !slices.Equal(conflicts[0].Aliases, []string{"same-pj-pc"}) {
		t.Fatalf("unexpected conflict[0]: %+v", conflicts[0])
	}
	if *conflicts[1].Line != 8 || !conflicts[1].Detail.SameBlock || !slices.Equal(conflicts[1].Aliases, []string{"same-pc-pj"}) {
		t.Fatalf("unexpected conflict[1]: %+v", conflicts[1])
	}
	if *conflicts[2].Line != 16 || !conflicts[2].Detail.SameBlock || len(conflicts[2].Aliases) != 0 {
		t.Fatalf("unexpected conflict[2]: %+v", conflicts[2])
	}
	// Must NOT duplicate as duplicate_option or shadowed_option on lines 5, 8, 16.
	if dups := findByCode(rep.Findings, "duplicate_option"); len(dups) != 0 {
		t.Fatalf("expected 0 duplicate_option findings, got %+v", dups)
	}
	// Line 24 after Match exec must remain conservative warn shadowed_option.
	sh := findByCode(rep.Findings, "shadowed_option")
	if len(sh) != 1 || *sh[0].Line != 24 || !sh[0].Detail.PossibleMatch || sh[0].Severity != SeverityWarn {
		t.Fatalf("expected 1 possible Match shadowed_option on line 24, got %+v", sh)
	}
}

func TestDiagnoseJumpDepthThresholdAndStrictMode(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// Exactly 5 hops -> no warning.
	cfg5 := filepath.Join(sshDir, "five.conf")
	body5 := strings.Join([]string{
		"Host j5\n    HostName 10.0.0.5",
		"Host j4\n    ProxyJump j5",
		"Host j3\n    ProxyJump j4",
		"Host j2\n    ProxyJump j3",
		"Host j1\n    ProxyJump j2",
		"Host web-5\n    ProxyJump j1",
		"",
	}, "\n")
	if err := os.WriteFile(cfg5, []byte(body5), 0o600); err != nil {
		t.Fatal(err)
	}
	t5, err := sc.LoadFile(cfg5, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	opts5 := safeDoctorOpts(home)
	opts5.Strict = true
	r5 := Diagnose(t5, opts5)
	if len(findByCode(r5.Findings, "jump_depth_exceeded")) != 0 || r5.HasFailure() {
		t.Fatalf("5 hops should pass even in --strict, got %+v", r5.Findings)
	}

	// 6 hops (nested + comma) -> warn jump_depth_exceeded (default passes, --strict fails).
	cfg6 := filepath.Join(sshDir, "six.conf")
	body6 := strings.Join([]string{
		"Host j6\n    HostName 10.0.0.6",
		"Host j5\n    ProxyJump j6",
		"Host j4\n    ProxyJump j5",
		"Host j3\n    ProxyJump j4",
		"Host j2\n    ProxyJump j3",
		"Host j1\n    ProxyJump j2",
		"Host web-6\n    ProxyJump j1",
		"Host web-comma\n    ProxyJump j3,j2,j1",
		"",
	}, "\n")
	if err := os.WriteFile(cfg6, []byte(body6), 0o600); err != nil {
		t.Fatal(err)
	}
	t6, err := sc.LoadFile(cfg6, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	r6Default := Diagnose(t6, safeDoctorOpts(home))
	deep := findByCode(r6Default.Findings, "jump_depth_exceeded")
	if len(deep) != 2 {
		t.Fatalf("expected 2 jump_depth_exceeded warnings, got %+v", deep)
	}
	for _, f := range deep {
		if f.Severity != SeverityWarn || f.Detail.JumpDepth != 6 {
			t.Fatalf("unexpected depth finding: %+v", f)
		}
	}
	if r6Default.HasFailure() {
		t.Fatalf("warn-only jump_depth_exceeded should not fail default mode")
	}
	optsStrict := safeDoctorOpts(home)
	optsStrict.Strict = true
	if !Diagnose(t6, optsStrict).HasFailure() {
		t.Fatalf("jump_depth_exceeded must fail under --strict")
	}
}
