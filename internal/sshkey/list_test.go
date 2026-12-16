package sshkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/sshagent"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func genSynthEd25519Pair(t *testing.T, comment string) (privPEM []byte, pubLine []byte, pubBlob []byte, meta *ParsedKeyMeta) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubBlob = encodeEd25519PublicKeyBlob(pub)
	privPEM = buildSynthOpenSSHKeyV1(pubBlob, "none", comment)
	pubLine = []byte("ssh-ed25519 " + base64.StdEncoding.EncodeToString(pubBlob) + " " + comment + "\n")
	meta, err = ParseWirePublicKey(pubBlob, comment)
	if err != nil {
		t.Fatal(err)
	}
	return privPEM, pubLine, pubBlob, meta
}

func genSynthRSAPair(t *testing.T, bits int, comment string) (privPEM []byte, pubLine []byte, pubBlob []byte, meta *ParsedKeyMeta) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	pubBlob = encodeRSAPublicKeyBlob(&priv.PublicKey)
	privPEM = buildSynthOpenSSHKeyV1(pubBlob, "aes256-ctr", "")
	pubLine = []byte("ssh-rsa " + base64.StdEncoding.EncodeToString(pubBlob) + " " + comment + "\n")
	meta, err = ParseWirePublicKey(pubBlob, comment)
	if err != nil {
		t.Fatal(err)
	}
	return privPEM, pubLine, pubBlob, meta
}

func findKeyBySuffix(keys []KeyEntry, suffix string) *KeyEntry {
	for i := range keys {
		if keys[i].Path != nil && strings.HasSuffix(filepath.ToSlash(*keys[i].Path), suffix) {
			return &keys[i]
		}
	}
	return nil
}

func findAgentOnlyByFP(keys []KeyEntry, fp string) *KeyEntry {
	for i := range keys {
		if keys[i].Path == nil && keys[i].Fingerprint != nil && *keys[i].Fingerprint == fp {
			return &keys[i]
		}
	}
	return nil
}

func TestListThreeSourcesMergeStaticOwnershipAndMatchExecSafety(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "config.d")
	extDir := filepath.Join(tmp, "ext-keys")
	for _, d := range []string{sshDir, confD, extDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	// 1. ~/.ssh/id_web (pair, referenced via Host web-1 web-2 and also .pub) + loaded in system agent.
	webPriv, webPub, webBlob, webMeta := genSynthEd25519Pair(t, "web@pub")
	if err := os.WriteFile(filepath.Join(sshDir, "id_web"), webPriv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_web.pub"), webPub, 0644); err != nil {
		t.Fatal(err)
	}

	// 2. ~/.ssh/id_unused (pair, not referenced anywhere -> unused).
	unusedPriv, unusedPub, _, unusedMeta := genSynthEd25519Pair(t, "old@box")
	if err := os.WriteFile(filepath.Join(sshDir, "id_unused"), unusedPriv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_unused.pub"), unusedPub, 0644); err != nil {
		t.Fatal(err)
	}

	// 3. ~/.ssh/id_1p.pub (standalone .pub, matched to 1Password agent & referenced by Host app).
	_, onePubLine, oneBlob, oneMeta := genSynthEd25519Pair(t, "1p@vault")
	if err := os.WriteFile(filepath.Join(sshDir, "id_1p.pub"), onePubLine, 0644); err != nil {
		t.Fatal(err)
	}

	// 4. ~/.ssh/id_enc_legacy (encrypted legacy PEM without .pub -> passphrase_required, unused).
	encLegacyPEM := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY",
		Headers: map[string]string{
			"Proc-Type": "4,ENCRYPTED",
			"DEK-Info":  "AES-128-CBC,0123456789ABCDEF0123456789ABCDEF",
		},
		Bytes: []byte("encrypted-rsa-payload"),
	})
	if err := os.WriteFile(filepath.Join(sshDir, "id_enc_legacy"), encLegacyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	// 5. External key outside ~/.ssh referenced via Host * and ${KEY_DIR} + %u.
	extPriv, extPub, _, extMeta := genSynthRSAPair(t, 2048, "deploy@ext")
	extPath := filepath.Join(extDir, "deploy_alice")
	if err := os.WriteFile(extPath, extPriv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extPath+".pub", extPub, 0644); err != nil {
		t.Fatal(err)
	}

	// 6. Non-key files in ~/.ssh that MUST be ignored.
	for name, body := range map[string]string{
		"known_hosts":     "example.com ssh-ed25519 " + base64.StdEncoding.EncodeToString(webBlob) + "\n",
		"authorized_keys": string(webPub),
		".hidden_tmp":     string(webPriv),
		"README.txt":      "not a key\n",
	} {
		if err := os.WriteFile(filepath.Join(sshDir, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}

	// 7. Agent-only identity (exists in both system & 1password -> must deduplicate to 1 row!).
	_, _, agentOnlyBlob, agentOnlyMeta := genSynthEd25519Pair(t, "vault-only@1p")

	// 8. Sentinel path for Match exec that must NEVER be created.
	execSentinel := filepath.Join(tmp, "match_exec_ran")

	// Include file for Host app (references id_1p.pub and id_%n missing).
	incCfg := strings.Join([]string{
		"Host app",
		"    HostName app.internal",
		"    IdentityFile ~/.ssh/id_1p.pub",
		"    IdentityFile %d/.ssh/id_%n_missing",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(confD, "apps.conf"), []byte(incCfg), 0600); err != nil {
		t.Fatal(err)
	}

	// Main config with multi-alias Host, Host *, IdentityFile none, unset ${VAR}, and Match exec.
	mainCfgPath := filepath.Join(sshDir, "config")
	mainCfg := strings.Join([]string{
		"Include config.d/*.conf",
		"",
		"Match exec \"touch " + execSentinel + "\"",
		"    IdentityFile ~/.ssh/id_should_not_exec",
		"",
		"Host web-1 web-2",
		"    HostName 10.0.0.10",
		"    IdentityFile ~/.ssh/id_web",
		"    IdentityFile ~/.ssh/id_web.pub",
		"    IdentityFile none",
		"    IdentityFile ${UNSET_SSHC_TEST_VAR}/ignored",
		"",
		"Host *",
		"    IdentityFile ${KEY_DIR}/deploy_%u",
		"    IdentityFile ~/.ssh/id_%n",
		"",
	}, "\n")
	if err := os.WriteFile(mainCfgPath, []byte(mainCfg), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(mainCfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}

	sysCount := 2
	opCount := 2
	res, err := List(tree, ListOptions{
		HomeDir:  home,
		SSHDir:   sshDir,
		TargetOS: "linux",
		EvalCtx: sc.EvalContext{
			HomeDir:   home,
			LocalUser: "alice",
			LocalHost: "devbox.local",
			Env: func(k string) (string, bool) {
				if k == "KEY_DIR" {
					return extDir, true
				}
				return "", false
			},
		},
		HasEvalCtx: true,
		AgentOptions: sshagent.ListOptions{
			TargetOS: "linux",
			Getenv: func(k string) string {
				if k == "SSH_AUTH_SOCK" {
					return "/tmp/sys.sock"
				}
				return ""
			},
			ProbeEndpoint: func(path string, _ time.Duration) sshagent.ProbeOutcome {
				if path == "/tmp/sys.sock" {
					return sshagent.ProbeOutcome{
						Status: sshagent.StatusRunning,
						Keys:   &sysCount,
						Identities: []sshagent.AgentIdentity{
							{KeyBlob: webBlob, Comment: "web@agent"},
							{KeyBlob: agentOnlyBlob, Comment: "vault-only@1p"},
						},
					}
				}
				if strings.HasSuffix(path, "agent.sock") {
					return sshagent.ProbeOutcome{
						Status: sshagent.StatusRunning,
						Keys:   &opCount,
						Identities: []sshagent.AgentIdentity{
							{KeyBlob: oneBlob, Comment: "1p@vault"},
							{KeyBlob: agentOnlyBlob, Comment: "vault-only@1p"},
						},
					}
				}
				return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
			},
		},
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}

	// Match exec MUST NOT have executed.
	if _, err := os.Stat(execSentinel); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Match exec sentinel should not exist: err=%v", err)
	}

	// Check id_web: merged .pub + private + system agent + used_by=["web-1", "web-2"], no duplicate row.
	webKey := findKeyBySuffix(res.Keys, "/.ssh/id_web")
	if webKey == nil {
		t.Fatalf("missing id_web in %+v", res.Keys)
	}
	if !webKey.HasPrivate || !webKey.HasPublic || !webKey.InAgent || webKey.Status != KeyStatusInUse || webKey.Code != nil {
		t.Fatalf("unexpected id_web flags: %+v", webKey)
	}
	if webKey.Fingerprint == nil || *webKey.Fingerprint != webMeta.FingerprintSHA256 || webKey.Bits == nil || *webKey.Bits != 256 || webKey.Comment != "web@pub" {
		t.Fatalf("unexpected id_web meta: %+v", webKey)
	}
	if !slices.Equal(webKey.UsedBy, []string{"web-1", "web-2"}) {
		t.Fatalf("unexpected id_web used_by: %v", webKey.UsedBy)
	}
	if findKeyBySuffix(res.Keys, "/.ssh/id_web.pub") != nil {
		t.Fatalf("id_web.pub must merge into id_web without duplicate row")
	}

	// Check id_unused: unused local key.
	unusedKey := findKeyBySuffix(res.Keys, "/.ssh/id_unused")
	if unusedKey == nil || unusedKey.Status != KeyStatusUnused || len(unusedKey.UsedBy) != 0 || unusedKey.InAgent || *unusedKey.Fingerprint != unusedMeta.FingerprintSHA256 {
		t.Fatalf("unexpected id_unused: %+v", unusedKey)
	}

	// Check id_1p.pub: standalone .pub, used_by=["app"], in_agent=true.
	oneKey := findKeyBySuffix(res.Keys, "/.ssh/id_1p.pub")
	if oneKey == nil || oneKey.HasPrivate || !oneKey.HasPublic || !oneKey.InAgent || oneKey.Status != KeyStatusInUse || !slices.Equal(oneKey.UsedBy, []string{"app"}) || *oneKey.Fingerprint != oneMeta.FingerprintSHA256 {
		t.Fatalf("unexpected id_1p.pub: %+v", oneKey)
	}

	// Check id_enc_legacy: passphrase_required=true, fingerprint=nil, bits=nil, type=rsa, status=unused.
	encKey := findKeyBySuffix(res.Keys, "/.ssh/id_enc_legacy")
	if encKey == nil || !encKey.HasPrivate || encKey.HasPublic || !encKey.PassphraseRequired || encKey.Fingerprint != nil || encKey.Bits != nil || encKey.Type == nil || *encKey.Type != "rsa" || encKey.Status != KeyStatusUnused {
		t.Fatalf("unexpected id_enc_legacy: %+v", encKey)
	}

	// Check external key in Host * -> used by ALL concrete hosts (app, web-1, web-2)!
	extKey := findKeyBySuffix(res.Keys, "/ext-keys/deploy_alice")
	if extKey == nil || !extKey.HasPrivate || !extKey.HasPublic || extKey.Status != KeyStatusInUse || *extKey.Fingerprint != extMeta.FingerprintSHA256 || *extKey.Bits != 2048 || *extKey.Type != "rsa" {
		t.Fatalf("unexpected external key: %+v", extKey)
	}
	if !slices.Equal(extKey.UsedBy, []string{"app", "web-1", "web-2"}) {
		t.Fatalf("Host * key should belong to all concrete hosts [app web-1 web-2], got %v", extKey.UsedBy)
	}

	// Check missing key id_app_missing (from %d/.ssh/id_%n_missing) -> status=missing, code=missing_identity_file.
	missKey := findKeyBySuffix(res.Keys, "/.ssh/id_app_missing")
	if missKey == nil || missKey.Status != KeyStatusMissing || missKey.Code == nil || *missKey.Code != CodeMissingIdentityFile || missKey.HasPrivate || missKey.HasPublic || missKey.Fingerprint != nil || !slices.Equal(missKey.UsedBy, []string{"app"}) {
		t.Fatalf("unexpected missing key: %+v", missKey)
	}

	// Check agent-only key deduplicated across system + 1password -> single row, path=nil, status=agent.
	agentOnlyCount := 0
	for _, k := range res.Keys {
		if k.Path == nil {
			agentOnlyCount++
		}
	}
	if agentOnlyCount != 1 {
		t.Fatalf("expected 1 deduplicated agent-only key, got %d", agentOnlyCount)
	}
	agentOnly := findAgentOnlyByFP(res.Keys, agentOnlyMeta.FingerprintSHA256)
	if agentOnly == nil || agentOnly.Status != KeyStatusAgent || !agentOnly.InAgent || agentOnly.HasPrivate || agentOnly.HasPublic || len(agentOnly.UsedBy) != 0 {
		t.Fatalf("unexpected agent-only key: %+v", agentOnly)
	}

	// Check missing_identity_file warning emitted and no spurious agent warnings.
	hasMissingWarn := false
	for _, w := range res.Warnings {
		if w.Code == CodeMissingIdentityFile && strings.HasSuffix(filepath.ToSlash(w.Target), "/.ssh/id_app_missing") {
			hasMissingWarn = true
		}
		if w.Code == "agent_unavailable" || w.Code == "agent_permission_denied" {
			t.Fatalf("unexpected agent warning when both agents running: %+v", w)
		}
	}
	if !hasMissingWarn {
		t.Fatalf("expected missing_identity_file warning in %+v", res.Warnings)
	}

	// Ensure non-key files were never listed.
	for _, nonKey := range []string{"known_hosts", "authorized_keys", ".hidden_tmp", "README.txt", "config"} {
		if findKeyBySuffix(res.Keys, "/.ssh/"+nonKey) != nil {
			t.Fatalf("non-key file %s was erroneously listed", nonKey)
		}
	}
}

func TestListWildcardFallbackNoConcreteHostsAndDanglingSymlink(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	priv, pub, _, _ := genSynthEd25519Pair(t, "corp@key")
	if err := os.WriteFile(filepath.Join(sshDir, "id_corp"), priv, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "id_corp.pub"), pub, 0644); err != nil {
		t.Fatal(err)
	}

	cfgLines := []string{
		"Host *.corp",
		"    IdentityFile ~/.ssh/id_corp",
		"Host *",
		"    IdentityFile ~/.ssh/id_missing_star",
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(sshDir, "nonexistent_target"), filepath.Join(sshDir, "id_dangling")); err != nil {
			t.Fatal(err)
		}
		cfgLines = append(cfgLines, "Host *", "    IdentityFile ~/.ssh/id_dangling")
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(strings.Join(cfgLines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	res, err := List(tree, ListOptions{
		HomeDir:  home,
		SSHDir:   sshDir,
		TargetOS: "linux",
		AgentOptions: sshagent.ListOptions{
			TargetOS: "linux",
			Getenv:   func(string) string { return "" },
			ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
				return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &zero}
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	corp := findKeyBySuffix(res.Keys, "/.ssh/id_corp")
	if corp == nil || corp.Status != KeyStatusInUse || !slices.Equal(corp.UsedBy, []string{"*.corp"}) {
		t.Fatalf("wildcard-referenced key should not be marked unused: %+v", corp)
	}
	missStar := findKeyBySuffix(res.Keys, "/.ssh/id_missing_star")
	if missStar == nil || missStar.Status != KeyStatusMissing || *missStar.Code != CodeMissingIdentityFile || !slices.Equal(missStar.UsedBy, []string{"*"}) {
		t.Fatalf("missing Host * key failed: %+v", missStar)
	}
	if runtime.GOOS != "windows" {
		dang := findKeyBySuffix(res.Keys, "/.ssh/id_dangling")
		if dang == nil || dang.Status != KeyStatusMissing || *dang.Code != CodeMissingIdentityFile {
			t.Fatalf("dangling symlink should be marked missing: %+v", dang)
		}
	}
}

func TestListSymlinkDedupAndWindowsPathNormalization(t *testing.T) {
	// 1. Symlink deduplication on Unix: ~/.ssh/id_link -> ext/id_real referenced via real path.
	if runtime.GOOS != "windows" {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "home")
		sshDir := filepath.Join(home, ".ssh")
		extDir := filepath.Join(tmp, "ext")
		for _, d := range []string{sshDir, extDir} {
			if err := os.MkdirAll(d, 0700); err != nil {
				t.Fatal(err)
			}
		}
		priv, pub, _, _ := genSynthEd25519Pair(t, "linked@key")
		realPriv := filepath.Join(extDir, "id_real")
		realPub := filepath.Join(extDir, "id_real.pub")
		if err := os.WriteFile(realPriv, priv, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(realPub, pub, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPriv, filepath.Join(sshDir, "id_link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realPub, filepath.Join(sshDir, "id_link.pub")); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(sshDir, "config")
		if err := os.WriteFile(cfgPath, []byte("Host prod\n    IdentityFile "+realPriv+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
		if err != nil {
			t.Fatal(err)
		}
		zero := 0
		res, err := List(tree, ListOptions{
			HomeDir:  home,
			SSHDir:   sshDir,
			TargetOS: "linux",
			AgentOptions: sshagent.ListOptions{
				TargetOS: "linux",
				Getenv:   func(string) string { return "" },
				ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
					return sshagent.ProbeOutcome{Status: sshagent.StatusRunning, Keys: &zero}
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Keys) != 1 || res.Keys[0].Status != KeyStatusInUse || !slices.Equal(res.Keys[0].UsedBy, []string{"prod"}) {
			t.Fatalf("symlink and target should merge into 1 in_use key, got %+v", res.Keys)
		}
	}

	// 2. Simulated Windows case-insensitive path & backslash normalization + shared pipe warning.
	winPriv, winPub, _, winMeta := genSynthEd25519Pair(t, "win@host")
	winHome := `C:\Users\Dev`
	winSSH := `C:\Users\Dev\.ssh`
	cfgDoc := sc.ParseBytes(`C:\Users\Dev\.ssh\config`, []byte("Host win-srv\r\n    IdentityFile ~\\.ssh\\ID_WIN\r\n"))
	winTree := &sc.ConfigTree{
		RootPath: `C:\Users\Dev\.ssh\config`,
		Exists:   true,
		Root:     cfgDoc,
		Files:    []*sc.Document{cfgDoc},
	}

	files := map[string][]byte{
		`c:/users/dev/.ssh/id_win`:     winPriv,
		`c:/users/dev/.ssh/id_win.pub`: winPub,
	}
	resWin, err := List(winTree, ListOptions{
		HomeDir:  winHome,
		SSHDir:   winSSH,
		TargetOS: "windows",
		EvalCtx:  sc.EvalContext{HomeDir: winHome, LocalUser: "Dev"},
		HasEvalCtx: true,
		ReadDir: func(string) ([]fs.DirEntry, error) {
			return []fs.DirEntry{fakeDirEntry("id_win"), fakeDirEntry("id_win.pub")}, nil
		},
		Stat: func(p string) (fs.FileInfo, error) {
			k := normalizePathKey(p, "windows")
			if b, ok := files[k]; ok {
				return fakeFileInfo{name: filepath.Base(k), size: int64(len(b))}, nil
			}
			return nil, fs.ErrNotExist
		},
		ReadFile: func(p string) ([]byte, error) {
			k := normalizePathKey(p, "windows")
			if b, ok := files[k]; ok {
				return b, nil
			}
			return nil, fs.ErrNotExist
		},
		EvalSymlinks: func(p string) (string, error) { return p, nil },
		AgentOptions: sshagent.ListOptions{
			TargetOS: "windows",
			Getenv:   func(string) string { return "" },
			ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
				return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
			},
			WinSSHAgentRunning: func() (bool, error) { return false, nil },
		},
	})
	if err != nil {
		t.Fatalf("List(windows): %v", err)
	}
	if len(resWin.Keys) != 1 || resWin.Keys[0].Status != KeyStatusInUse || !slices.Equal(resWin.Keys[0].UsedBy, []string{"win-srv"}) || *resWin.Keys[0].Fingerprint != winMeta.FingerprintSHA256 {
		t.Fatalf("Windows case/slash dedup failed: %+v", resWin.Keys)
	}
	var gotAgentWarn, gotPipeWarn bool
	for _, w := range resWin.Warnings {
		if w.Code == "agent_unavailable" {
			gotAgentWarn = true
		}
		if w.Code == "windows_shared_pipe" {
			gotPipeWarn = true
		}
	}
	if !gotAgentWarn || !gotPipeWarn {
		t.Fatalf("expected agent_unavailable and windows_shared_pipe warnings, got %+v", resWin.Warnings)
	}
}

func TestListAgentErrorsMissingDirsAndUnreadableKeyDegradation(t *testing.T) {
	// 1. Clean empty home with missing ~/.ssh and nil config tree -> zero side effects + agent_unavailable warning.
	cleanHome := t.TempDir()
	resEmpty, err := List(nil, ListOptions{
		HomeDir:  cleanHome,
		SSHDir:   filepath.Join(cleanHome, ".ssh"),
		TargetOS: "darwin",
		AgentOptions: sshagent.ListOptions{
			TargetOS: "darwin",
			Getenv:   func(string) string { return "" },
			ProbeEndpoint: func(string, time.Duration) sshagent.ProbeOutcome {
				return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resEmpty.Keys) != 0 || len(resEmpty.Agents) != 2 {
		t.Fatalf("unexpected empty result: %+v", resEmpty)
	}
	if len(resEmpty.Warnings) != 1 || resEmpty.Warnings[0].Code != "agent_unavailable" {
		t.Fatalf("expected single agent_unavailable warning, got %+v", resEmpty.Warnings)
	}
	entries, _ := os.ReadDir(cleanHome)
	if len(entries) != 0 {
		t.Fatalf("List created files in empty home: %v", entries)
	}

	// 2. Permission denied on system agent + unreadable referenced key -> non-fatal warnings, exit clean.
	tmp := t.TempDir()
	sshDir := filepath.Join(tmp, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	badKeyPath := filepath.Join(sshDir, "id_bad")
	if err := os.WriteFile(badKeyPath, []byte("not-a-valid-key"), 0600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host broken\n    IdentityFile ~/.ssh/id_bad\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(tmp))
	if err != nil {
		t.Fatal(err)
	}
	resDeg, err := List(tree, ListOptions{
		HomeDir:  tmp,
		SSHDir:   sshDir,
		TargetOS: "linux",
		AgentOptions: sshagent.ListOptions{
			TargetOS: "linux",
			Getenv: func(k string) string {
				if k == "SSH_AUTH_SOCK" {
					return "/restricted.sock"
				}
				return ""
			},
			ProbeEndpoint: func(path string, _ time.Duration) sshagent.ProbeOutcome {
				if path == "/restricted.sock" {
					return sshagent.ProbeOutcome{Status: sshagent.StatusPermissionDenied, ErrMsg: "permission denied"}
				}
				return sshagent.ProbeOutcome{Status: sshagent.StatusNotRunning}
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resDeg.Keys) != 1 || !resDeg.Keys[0].Unreadable || resDeg.Keys[0].Fingerprint != nil {
		t.Fatalf("expected unreadable key entry, got %+v", resDeg.Keys)
	}
	var gotPerm, gotUnreadable bool
	for _, w := range resDeg.Warnings {
		if w.Code == "agent_permission_denied" {
			gotPerm = true
		}
		if w.Code == "key_unreadable" {
			gotUnreadable = true
		}
	}
	if !gotPerm || !gotUnreadable {
		t.Fatalf("expected agent_permission_denied and key_unreadable warnings, got %+v", resDeg.Warnings)
	}
}

type fakeFileInfo struct {
	name string
	size int64
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode  { return 0600 }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

type fakeDirEntry string

func (d fakeDirEntry) Name() string               { return string(d) }
func (d fakeDirEntry) IsDir() bool                { return false }
func (d fakeDirEntry) Type() fs.FileMode          { return 0 }
func (d fakeDirEntry) Info() (fs.FileInfo, error) { return fakeFileInfo{name: string(d)}, nil }
