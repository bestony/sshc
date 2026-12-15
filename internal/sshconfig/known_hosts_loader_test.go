package sshconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPlanAndLoadKnownHostsForConfigDBMain(t *testing.T) {
	// End-to-end flow mirroring `sshc known ls db-main` across user + global known_hosts,
	// with both plain [db.internal]:2222 (ed25519) and |1| hashed [db.internal]:2222 (ecdsa).
	cfgText := `Host db-main
  HostName db.internal
  Port 2222
  HashKnownHosts yes
  FingerprintHash sha256
`
	userKH := strings.Join([]string{
		"# user known_hosts",
		"other.example " + testRSAType + " " + testRSAKey,
		"[db.internal]:2222 " + testED25519Type + " " + testED25519Key,
		testHashedDB2222 + " " + testECDSA256Type + " " + testECDSA256Key,
	}, "\n") + "\n"

	globalKH := "@cert-authority *.internal,[*.internal]:2222 " + testRSAType + " " + testRSAKey + "\n"

	fsys := &fakeFS{
		home:     "/home/dev",
		targetOS: "linux",
		files: map[string][]byte{
			"/home/dev/.ssh/config":      []byte(cfgText),
			"/home/dev/.ssh/known_hosts": []byte(userKH),
			"/etc/ssh/ssh_known_hosts":   []byte(globalKH),
		},
	}

	tree, err := LoadDefault(WithFileSystem(fsys), WithTargetOS("linux"))
	if err != nil {
		t.Fatalf("LoadDefault error: %v", err)
	}
	res := tree.Resolve("db-main", EvalContext{HomeDir: "/home/dev", LocalUser: "dev"})
	col := LoadKnownHostsForConfig(res, WithFileSystem(fsys), WithTargetOS("linux"))

	if col.Incomplete || col.Plan.HasKnownHostsCommand {
		t.Fatalf("expected complete static load, got plan=%+v", col.Plan)
	}
	if col.Plan.PrimaryTarget != "[db.internal]:2222" {
		t.Fatalf("PrimaryTarget = %q, want [db.internal]:2222", col.Plan.PrimaryTarget)
	}
	if !col.Plan.HashKnownHosts || col.Plan.FingerprintHash != FingerprintSHA256 {
		t.Fatalf("unexpected plan options: HashKnownHosts=%v FingerprintHash=%q", col.Plan.HashKnownHosts, col.Plan.FingerprintHash)
	}
	if len(col.Files) != 4 {
		t.Fatalf("expected 4 default known_hosts slots (2 user + 2 global), got %d", len(col.Files))
	}
	if !col.Files[0].Exists || col.Files[1].Exists || !col.Files[2].Exists || col.Files[3].Exists {
		t.Fatalf("unexpected file existence flags: %+v", col.Files)
	}
	if len(col.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics (missing known_hosts2 silently tolerated), got %+v", col.Diagnostics)
	}

	matches := col.Match()
	if len(matches) != 3 {
		t.Fatalf("expected 3 matches (2 user + 1 global CA), got %d: %+v", len(matches), matches)
	}

	// Match 0: user line 3 plain ed25519
	if matches[0].File != "/home/dev/.ssh/known_hosts" || matches[0].Scope != KnownHostsScopeUser || matches[0].Line != 3 || matches[0].IsHashed || matches[0].Entry.ShortKeyType != "ed25519" || matches[0].Entry.Fingerprint(col.Plan.FingerprintHash) != testED25519SHA256 {
		t.Errorf("match[0] unexpected: %+v", matches[0])
	}
	// Match 1: user line 4 hashed ecdsa
	if matches[1].File != "/home/dev/.ssh/known_hosts" || matches[1].Scope != KnownHostsScopeUser || matches[1].Line != 4 || !matches[1].IsHashed || matches[1].Entry.ShortKeyType != "ecdsa" || matches[1].Entry.Fingerprint(col.Plan.FingerprintHash) != testECDSA256SHA256 {
		t.Errorf("match[1] unexpected: %+v", matches[1])
	}
	// Match 2: global line 1 @cert-authority rsa
	if matches[2].File != "/etc/ssh/ssh_known_hosts" || matches[2].Scope != KnownHostsScopeGlobal || matches[2].Line != 1 || matches[2].Marker != MarkerCertAuthority || matches[2].Entry.ShortKeyType != "rsa" {
		t.Errorf("match[2] unexpected: %+v", matches[2])
	}
}

func TestPlanKnownHostsHostKeyAliasNoneAndCustomFiles(t *testing.T) {
	cfgText := `Host aliased
  HostName db.internal
  Port 2222
  HostKeyAlias DB-Tunnel-Alias
  UserKnownHostsFile ~/.ssh/custom_%n.kh rel/extra.kh
  GlobalKnownHostsFile none
  FingerprintHash md5
  CheckHostIP yes
  KnownHostsCommand none

Host disabled-user
  HostName example.org
  HostKeyAlias none
  UserKnownHostsFile none
  GlobalKnownHostsFile /opt/ssh/global_kh
`
	doc := ParseBytes("/home/dev/.ssh/config", []byte(cfgText))

	// Case 1: HostKeyAlias takes precedence (lowercased, NOT wrapped in [alias]:2222), GlobalKnownHostsFile none skipped.
	res1 := doc.Resolve("aliased", EvalContext{HomeDir: "/home/dev", LocalUser: "dev"})
	plan1 := PlanKnownHosts(res1, WithHomeDir("/home/dev"), WithTargetOS("linux"))

	if plan1.PrimaryTarget != "db-tunnel-alias" {
		t.Errorf("PrimaryTarget = %q, want db-tunnel-alias (no [alias]:port wrap)", plan1.PrimaryTarget)
	}
	if plan1.FingerprintHash != FingerprintMD5 || !plan1.CheckHostIP || plan1.HasKnownHostsCommand {
		t.Errorf("plan1 flags mismatch: %+v", plan1)
	}
	if len(plan1.Files) != 2 {
		t.Fatalf("plan1 files = %+v, want 2 user files and 0 global files", plan1.Files)
	}
	if plan1.Files[0].Path != "/home/dev/.ssh/custom_aliased.kh" || plan1.Files[0].Scope != KnownHostsScopeUser {
		t.Errorf("plan1.Files[0] = %+v", plan1.Files[0])
	}
	if plan1.Files[1].Path != "rel/extra.kh" || plan1.Files[1].Scope != KnownHostsScopeUser {
		t.Errorf("plan1.Files[1] = %+v (relative UserKnownHostsFile should remain relative)", plan1.Files[1])
	}

	// Case 2: HostKeyAlias none falls back to HostName, UserKnownHostsFile none skipped, custom GlobalKnownHostsFile loaded.
	res2 := doc.Resolve("disabled-user", EvalContext{HomeDir: "/home/dev", LocalUser: "dev"})
	fsys := &fakeFS{
		home:     "/home/dev",
		targetOS: "linux",
		files: map[string][]byte{
			"/opt/ssh/global_kh": []byte("192.0.2.10 " + testED25519Type + " " + testED25519Key + "\n"),
		},
	}
	col2 := LoadKnownHostsForConfig(res2, WithFileSystem(fsys), WithTargetOS("linux"))
	if col2.Plan.PrimaryTarget != "example.org" {
		t.Errorf("plan2 PrimaryTarget = %q, want example.org", col2.Plan.PrimaryTarget)
	}
	if len(col2.Plan.Files) != 1 || col2.Plan.Files[0].Scope != KnownHostsScopeGlobal || col2.Plan.Files[0].Path != "/opt/ssh/global_kh" {
		t.Fatalf("plan2 files unexpected: %+v", col2.Plan.Files)
	}
	// Match via caller-supplied optional IP address.
	matches := col2.Match(KnownHostsMatchOptions{Addresses: []string{"192.0.2.10"}})
	if len(matches) != 1 || matches[0].Scope != KnownHostsScopeGlobal || matches[0].MatchedTarget != "192.0.2.10" {
		t.Fatalf("IP match in global file unexpected: %+v", matches)
	}
}

func TestPlanAndLoadKnownHostsCrossPlatformDefaults(t *testing.T) {
	t.Setenv("ProgramData", `C:\ProgramData`)
	// Windows defaults: %USERPROFILE%\.ssh\known_hosts{,2} and %ProgramData%\ssh\ssh_known_hosts{,2}
	winFS := &fakeFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		files: map[string][]byte{
			`c:/users/alice/.ssh/known_hosts`:    []byte("[db.internal]:2222 " + testED25519Type + " " + testED25519Key + "\r\n"),
			`c:/programdata/ssh/ssh_known_hosts`: []byte(testHashedDB2222 + " " + testECDSA256Type + " " + testECDSA256Key + "\r\n"),
		},
	}
	resWin := ParseBytes(`C:\Users\alice\.ssh\config`, []byte("Host db-main\r\n  HostName db.internal\r\n  Port 2222\r\n")).
		Resolve("db-main", EvalContext{HomeDir: `C:\Users\alice`, LocalUser: "alice"})

	colWin := LoadKnownHostsForConfig(resWin, WithFileSystem(winFS), WithTargetOS("windows"))
	wantWinPaths := []string{
		`C:\Users\alice\.ssh\known_hosts`,
		`C:\Users\alice\.ssh\known_hosts2`,
		`C:\ProgramData\ssh\ssh_known_hosts`,
		`C:\ProgramData\ssh\ssh_known_hosts2`,
	}
	if len(colWin.Plan.Files) != len(wantWinPaths) {
		t.Fatalf("windows file count = %d, want %d", len(colWin.Plan.Files), len(wantWinPaths))
	}
	for i, want := range wantWinPaths {
		if colWin.Plan.Files[i].Path != want {
			t.Errorf("windows file[%d] = %q, want %q", i, colWin.Plan.Files[i].Path, want)
		}
	}
	winMatches := colWin.Match()
	if len(winMatches) != 2 || winMatches[0].Scope != KnownHostsScopeUser || winMatches[1].Scope != KnownHostsScopeGlobal || !winMatches[1].IsHashed {
		t.Fatalf("windows matches unexpected: %+v", winMatches)
	}

	// macOS defaults: /Users/alice/.ssh/known_hosts{,2} and /etc/ssh/ssh_known_hosts{,2}
	macPlan := PlanKnownHosts(resWin, WithHomeDir("/Users/alice"), WithTargetOS("darwin"))
	wantMacPaths := []string{
		"/Users/alice/.ssh/known_hosts",
		"/Users/alice/.ssh/known_hosts2",
		"/etc/ssh/ssh_known_hosts",
		"/etc/ssh/ssh_known_hosts2",
	}
	for i, want := range wantMacPaths {
		if macPlan.Files[i].Path != want {
			t.Errorf("darwin file[%d] = %q, want %q", i, macPlan.Files[i].Path, want)
		}
	}

	// Custom system SSH dir override (e.g. non-C: Windows ProgramData)
	customSysPlan := PlanKnownHosts(resWin, WithHomeDir(`D:\Users\alice`), WithSystemSSHDir(`D:\ProgramData\ssh`), WithTargetOS("windows"))
	if customSysPlan.Files[2].Path != `D:\ProgramData\ssh\ssh_known_hosts` {
		t.Errorf("custom systemSSHDir = %q, want D:\\ProgramData\\ssh\\ssh_known_hosts", customSysPlan.Files[2].Path)
	}
}

func TestLoadKnownHostsMissingPermissionACLAndSymlink(t *testing.T) {
	t.Setenv("ProgramData", `C:\ProgramData`)
	// Simulate Windows ACL denial on user known_hosts while global known_hosts (via symlink) remains readable.
	fsys := &fakeFS{
		home:     `C:\Users\alice`,
		targetOS: "windows",
		files: map[string][]byte{
			`c:/programdata/ssh/real_known_hosts`: []byte("example.org " + testED25519Type + " " + testED25519Key + "\r\n"),
		},
		symlinks: map[string]string{
			`c:/programdata/ssh/ssh_known_hosts`: `C:\ProgramData\ssh\real_known_hosts`,
		},
		denied: map[string]bool{
			`c:/users/alice/.ssh/known_hosts`: true,
		},
	}

	res := ParseBytes("cfg", []byte("Host ex\n  HostName example.org\n")).Resolve("ex", EvalContext{HomeDir: `C:\Users\alice`})
	col := LoadKnownHostsForConfig(res, WithFileSystem(fsys), WithTargetOS("windows"))

	// File 0 (denied): Exists=true, ErrorCode=file_permission_denied, Document=nil.
	if !col.Files[0].Exists || col.Files[0].ErrorCode != ErrFilePermissionDenied || col.Files[0].Document != nil {
		t.Fatalf("denied user known_hosts result unexpected: %+v", col.Files[0])
	}
	// File 1 (known_hosts2): missing, silently tolerated.
	if col.Files[1].Exists || col.Files[1].ErrorCode != "" || len(col.Files[1].Diagnostics) != 0 {
		t.Fatalf("missing known_hosts2 result unexpected: %+v", col.Files[1])
	}
	// File 2 (global symlink): readable, canonical path recorded, matches example.org.
	if !col.Files[2].Exists || col.Files[2].Document == nil || col.Files[2].Document.Canonical != `c:\programdata\ssh\real_known_hosts` {
		t.Fatalf("global symlink result unexpected: %+v", col.Files[2])
	}

	foundPermDiag := false
	for _, d := range col.Diagnostics {
		if d.Code == ErrFilePermissionDenied && d.Severity == SeverityError && d.Pos.File == `C:\Users\alice\.ssh\known_hosts` {
			foundPermDiag = true
		}
	}
	if !foundPermDiag {
		t.Errorf("expected file_permission_denied diagnostic in collection, got %+v", col.Diagnostics)
	}

	matches := col.Match()
	if len(matches) != 1 || matches[0].Scope != KnownHostsScopeGlobal || matches[0].Line != 1 {
		t.Fatalf("expected readable global file to match despite denied user file, got %+v", matches)
	}

	// Single-file loader surfaces structured permission error on ACL-denied file.
	deniedDoc, err := LoadKnownHostsFile(`C:\Users\alice\.ssh\known_hosts`, WithFileSystem(fsys), WithTargetOS("windows"))
	if err == nil || len(deniedDoc.Diagnostics) != 1 || deniedDoc.Diagnostics[0].Code != ErrFilePermissionDenied {
		t.Fatalf("LoadKnownHostsFile(denied) = (%+v, %v), want file_permission_denied error", deniedDoc, err)
	}
}

func TestLoadKnownHostsRealFSReadOnlyAndZeroSideEffects(t *testing.T) {
	// Isolated home with no .ssh, .config/sshc, or .local/state/sshc directories.
	emptyHome := t.TempDir()
	xdgConfig := filepath.Join(emptyHome, ".config")
	xdgState := filepath.Join(emptyHome, ".local", "state")
	t.Setenv("HOME", emptyHome)
	t.Setenv("USERPROFILE", emptyHome)
	t.Setenv("XDG_CONFIG_HOME", xdgConfig)
	t.Setenv("XDG_STATE_HOME", xdgState)

	res := (&ConfigTree{Exists: false}).Resolve("db-main", EvalContext{HomeDir: emptyHome})
	col := LoadKnownHostsForConfig(res, WithHomeDir(emptyHome), WithSystemSSHDir(filepath.Join(emptyHome, "no-etc-ssh")))

	if len(col.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics when all known_hosts files are missing, got %+v", col.Diagnostics)
	}
	if len(col.Match()) != 0 {
		t.Fatalf("expected 0 matches, got %+v", col.Match())
	}
	for _, forbidden := range []string{
		filepath.Join(emptyHome, ".ssh"),
		filepath.Join(xdgConfig, "sshc"),
		filepath.Join(xdgState, "sshc"),
	} {
		if _, err := os.Stat(forbidden); !os.IsNotExist(err) {
			t.Errorf("read-only known_hosts load must not create %q (stat err=%v)", forbidden, err)
		}
	}

	// Verify real symlink traversal never mutates target bytes, symlink target, or file mode.
	workDir := t.TempDir()
	realKH := filepath.Join(workDir, "real_known_hosts")
	origBytes := []byte("[db.internal]:2222 " + testED25519Type + " " + testED25519Key + "\r\n")
	if err := os.WriteFile(realKH, origBytes, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	linkKH := filepath.Join(workDir, "known_hosts_link")
	if err := os.Symlink(realKH, linkKH); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation unavailable on Windows without privileges: %v", err)
		}
		t.Fatalf("Symlink: %v", err)
	}

	doc, err := LoadKnownHostsFile(linkKH)
	if err != nil {
		t.Fatalf("LoadKnownHostsFile(symlink) error: %v", err)
	}
	if !bytes.Equal(doc.Bytes(), origBytes) {
		t.Fatalf("round-trip bytes differ from file on disk")
	}
	if len(doc.MatchHost("db.internal", "2222")) != 1 {
		t.Fatalf("expected symlinked known_hosts to match db.internal:2222")
	}

	afterBytes, err := os.ReadFile(realKH)
	if err != nil {
		t.Fatalf("ReadFile after load: %v", err)
	}
	if !bytes.Equal(afterBytes, origBytes) {
		t.Fatalf("source file was modified during read-only load")
	}
	targetAfter, err := os.Readlink(linkKH)
	if err != nil || targetAfter != realKH {
		t.Fatalf("symlink target changed: got %q err=%v, want %q", targetAfter, err, realKH)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(realKH)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("file mode changed: got %o, want 0600", info.Mode().Perm())
		}
	}
}
