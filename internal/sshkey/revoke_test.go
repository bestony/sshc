package sshkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
)

func TestPlanRevokeSingleTagValidationAndStaticResolution(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	confD := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(confD, 0700); err != nil {
		t.Fatal(err)
	}

	key1 := filepath.Join(sshDir, "id_web1")
	key2 := filepath.Join(sshDir, "id_web2")
	explicitKey := filepath.Join(sshDir, "id_explicit.pub")
	privOnly := filepath.Join(sshDir, "id_priv_only")

	pub1Line := synthEd25519PubLine(101, "web1@test")
	pub2Line := synthEd25519PubLine(102, "web2@test")
	expLine := synthEd25519PubLine(103, "explicit@test")

	// Include UTF-8 BOM and CRLF in pub1 to verify cross-platform tolerance.
	pub1Bytes := append([]byte{0xEF, 0xBB, 0xBF}, []byte(strings.TrimSuffix(pub1Line, "\n")+"\r\n")...)
	if err := os.WriteFile(key1+".pub", pub1Bytes, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key2+".pub", []byte(pub2Line), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(explicitKey, []byte(expLine), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privOnly, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nsynth\n-----END OPENSSH PRIVATE KEY-----\n"), 0600); err != nil {
		t.Fatal(err)
	}

	sentinel := filepath.Join(home, "match_exec_ran")
	mainCfg := filepath.Join(sshDir, "config")
	incCfg := filepath.Join(confD, "extra.conf")

	mainBody := "\xEF\xBB\xBF" + strings.Join([]string{
		"Include conf.d/*.conf",
		"",
		"# sshc: tags=Prod,web",
		"Host web-1",
		"    HostName 10.0.1.1",
		"    User deploy",
		"    Port 2222",
		`    IdentityFile ~\.ssh\id_web1`,
		"",
		"# sshc: tags=prod,db",
		"Host db-1",
		"    HostName 10.0.2.1",
		"    IdentityFile ~/.ssh/id_missing",
		"",
		"Host bad-port",
		"    HostName 10.0.3.1",
		"    Port notaport",
		"    IdentityFile ~/.ssh/id_web1",
		"",
		"Host dup-host",
		"    HostName 10.0.4.1",
		"    IdentityFile ~/.ssh/id_web1",
		"",
		"# sshc: tags=prod,web",
		"Host dup-tag",
		"    HostName 10.0.5.1",
		"    IdentityFile ~/.ssh/id_web1",
		"",
		"Host *.pattern",
		"    User wild",
		"",
		fmt.Sprintf(`Match exec "touch %s"`, sentinel),
		"    User hacked",
	}, "\r\n") + "\r\n"
	if err := os.WriteFile(mainCfg, []byte(mainBody), 0600); err != nil {
		t.Fatal(err)
	}

	incBody := strings.Join([]string{
		"# sshc: tags=PROD,WEB",
		"Host web-2",
		"    HostName 10.0.1.2",
		"    IdentityFile ~/.ssh/id_web2",
		"",
		"Host dup-host",
		"    HostName 10.0.4.2",
		"",
		"# sshc: tags=prod,web",
		"Host dup-tag",
		"    HostName 10.0.5.2",
		"    IdentityFile ~/.ssh/id_web2",
	}, "\n") + "\n"
	if err := os.WriteFile(incCfg, []byte(incBody), 0600); err != nil {
		t.Fatal(err)
	}

	tree, err := sc.LoadFile(mainCfg, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "localdev"}
	homeFn := func() (string, error) { return home, nil }

	// 1. Single alias with default key resolution (handles BOM, CRLF, Windows ~\ path).
	plan, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Alias:       "web-1",
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("PlanRevoke single failed: %v", err)
	}
	if len(plan.Targets) != 1 {
		t.Fatalf("expected 1 target, got %d", len(plan.Targets))
	}
	got := plan.Targets[0]
	if got.Alias != "web-1" || got.Host != "10.0.1.1" || got.User != "deploy" || got.Port != 2222 || got.PublicKey.Path != key1+".pub" {
		t.Fatalf("unexpected target: %+v", got)
	}
	if _, statErr := os.Stat(sentinel); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Match exec must never execute during PlanRevoke")
	}

	// 2. --tag case-insensitive AND intersection across Include + main config, deduplicating duplicate aliases with warning.
	tagPlan, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Tags:        []string{"prod", "WEB"},
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("PlanRevoke --tag failed: %v", err)
	}
	var gotAliases []string
	for _, tgt := range tagPlan.Targets {
		gotAliases = append(gotAliases, tgt.Alias)
	}
	// Include is loaded before remaining blocks in main config.
	if !slices.Equal(gotAliases, []string{"web-2", "dup-tag", "web-1"}) {
		t.Fatalf("unexpected --tag target order/dedup: %v", gotAliases)
	}
	if len(tagPlan.Warnings) != 1 || tagPlan.Warnings[0].Code != "duplicate_alias" || tagPlan.Warnings[0].Alias != "dup-tag" {
		t.Fatalf("expected duplicate_alias warning for dup-tag, got %+v", tagPlan.Warnings)
	}
	// Each host resolved its own default key.
	if tagPlan.Targets[0].PublicKey.Path != key2+".pub" || tagPlan.Targets[2].PublicKey.Path != key1+".pub" {
		t.Fatalf("expected per-host default keys, got %q and %q", tagPlan.Targets[0].PublicKey.Path, tagPlan.Targets[2].PublicKey.Path)
	}

	// 3. Explicit --key overrides per-host default keys.
	expPlan, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Tags:        []string{"prod", "db"},
		KeyPath:     "~/.ssh/id_explicit.pub",
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("PlanRevoke explicit --key failed: %v", err)
	}
	if len(expPlan.Targets) != 1 || expPlan.Targets[0].Alias != "db-1" || expPlan.Targets[0].PublicKey.Path != explicitKey {
		t.Fatalf("unexpected explicit key plan: %+v", expPlan.Targets)
	}

	// 4. --tag with 0 matches returns empty targets + no_matching_hosts warning.
	emptyPlan, err := PlanRevoke(tree, evalCtx, RevokePlanRequest{
		Tags:        []string{"does-not-exist"},
		UserHomeDir: homeFn,
	})
	if err != nil {
		t.Fatalf("expected nil err on 0-match --tag, got %v", err)
	}
	if len(emptyPlan.Targets) != 0 || len(emptyPlan.Warnings) != 1 || emptyPlan.Warnings[0].Code != "no_matching_hosts" {
		t.Fatalf("unexpected empty --tag plan: %+v", emptyPlan)
	}

	// 5. Validation & pre-flight errors.
	errCases := []struct {
		name     string
		req      RevokePlanRequest
		wantCode string
	}{
		{"neither alias nor tag", RevokePlanRequest{UserHomeDir: homeFn}, "invalid_usage"},
		{"both alias and tag", RevokePlanRequest{Alias: "web-1", Tags: []string{"prod"}, UserHomeDir: homeFn}, "invalid_usage"},
		{"flag-like alias", RevokePlanRequest{Alias: "-bad", UserHomeDir: homeFn}, "invalid_usage"},
		{"empty tag", RevokePlanRequest{Tags: []string{"  "}, UserHomeDir: homeFn}, "invalid_value"},
		{"comma in tag", RevokePlanRequest{Tags: []string{"a,b"}, UserHomeDir: homeFn}, "invalid_value"},
		{"control char in tag", RevokePlanRequest{Tags: []string{"a\nb"}, UserHomeDir: homeFn}, "invalid_value"},
		{"empty explicit key", RevokePlanRequest{Alias: "web-1", KeyPath: "", KeyPathSet: true, UserHomeDir: homeFn}, "invalid_value"},
		{"private key passed to --key", RevokePlanRequest{Alias: "web-1", KeyPath: privOnly, UserHomeDir: homeFn}, "invalid_value"},
		{"missing --key file", RevokePlanRequest{Alias: "web-1", KeyPath: filepath.Join(sshDir, "nope.pub"), UserHomeDir: homeFn}, "key_not_found"},
		{"missing host", RevokePlanRequest{Alias: "missing", UserHomeDir: homeFn}, "host_not_found"},
		{"pattern host rejected", RevokePlanRequest{Alias: "*.pattern", UserHomeDir: homeFn}, "host_not_found"},
		{"ambiguous host", RevokePlanRequest{Alias: "dup-host", UserHomeDir: homeFn}, "ambiguous_host"},
		{"host missing default pubkey", RevokePlanRequest{Alias: "db-1", UserHomeDir: homeFn}, "key_not_found"},
		{"tag batch host missing default pubkey fails fast", RevokePlanRequest{Tags: []string{"prod"}, UserHomeDir: homeFn}, "key_not_found"},
		{"invalid port", RevokePlanRequest{Alias: "bad-port", UserHomeDir: homeFn}, "invalid_value"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PlanRevoke(tree, evalCtx, tc.req)
			var ke *Error
			if !errors.As(err, &ke) || ke.Code != tc.wantCode {
				t.Fatalf("got err=%v, want code=%q", err, tc.wantCode)
			}
		})
	}
}

func TestSSHAuthTrackerAndErrorClassification(t *testing.T) {
	pubA, err := ParsePublicKeyBytes("a.pub", []byte(synthEd25519PubLine(201, "a@test")))
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := ParsePublicKeyBytes("b.pub", []byte(synthEd25519PubLine(202, "b@test")))
	if err != nil {
		t.Fatal(err)
	}

	authCases := []struct {
		name      string
		lines     []string
		target    *PublicKeyInfo
		wantMatch bool
	}{
		{
			name: "OpenSSH 9.x direct publickey match",
			lines: []string{
				"debug1: Offering public key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256 + " explicit",
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256 + " explicit",
				`Authenticated to db.internal ([10.0.0.1]:22) using "publickey".`,
				"debug1: Sending command: sh -c '...'",
			},
			target:    pubA,
			wantMatch: true,
		},
		{
			name: "OpenSSH 8.1 Windows direct publickey match",
			lines: []string{
				"debug1: Offering public key: C:\\Users\\dev\\.ssh\\id_a ED25519 " + pubA.FingerprintSHA256 + " explicit",
				"debug1: Server accepts key: C:\\Users\\dev\\.ssh\\id_a ED25519 " + pubA.FingerprintSHA256 + " explicit",
				"debug1: Authentication succeeded (publickey).",
				"debug1: Sending command: sh -c '...'",
			},
			target:    pubA,
			wantMatch: true,
		},
		{
			name: "FingerprintHash md5 match",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintMD5,
				`Authenticated to db.internal ([10.0.0.1]:22) using "publickey".`,
			},
			target:    pubA,
			wantMatch: true,
		},
		{
			name: "different public key accepted does not match",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_b ED25519 " + pubB.FingerprintSHA256,
				`Authenticated to db.internal ([10.0.0.1]:22) using "publickey".`,
			},
			target:    pubA,
			wantMatch: false,
		},
		{
			name: "offered target key failed signing then second key succeeded",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256,
				"debug1: sign_and_send_pubkey: signing failed",
				"debug1: Server accepts key: /home/u/.ssh/id_b ED25519 " + pubB.FingerprintSHA256,
				`Authenticated to db.internal ([10.0.0.1]:22) using "publickey".`,
			},
			target:    pubA,
			wantMatch: false,
		},
		{
			name: "accepted key fell back to password auth",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256,
				`Authenticated to db.internal ([10.0.0.1]:22) using "password".`,
			},
			target:    pubA,
			wantMatch: false,
		},
		{
			name: "ProxyJump bastion uses target key A but target host uses key B",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256,
				`Authenticated to bastion.internal ([10.0.0.10]:22) using "publickey".`,
				"debug1: Server accepts key: /home/u/.ssh/id_b ED25519 " + pubB.FingerprintSHA256,
				`Authenticated to target.internal (via proxy) using "publickey".`,
			},
			target:    pubA,
			wantMatch: false,
		},
		{
			name: "ProxyJump bastion uses target key A and target host uses password",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256,
				"debug1: Authentication succeeded (publickey).",
				"debug1: Authentication succeeded (keyboard-interactive).",
			},
			target:    pubA,
			wantMatch: false,
		},
		{
			name: "ProxyJump bastion uses key B and target host uses target key A",
			lines: []string{
				"debug1: Server accepts key: /home/u/.ssh/id_b ED25519 " + pubB.FingerprintSHA256,
				`Authenticated to bastion.internal ([10.0.0.10]:22) using "publickey".`,
				"debug1: Server accepts key: /home/u/.ssh/id_a ED25519 " + pubA.FingerprintSHA256,
				`Authenticated to target.internal (via proxy) using "publickey".`,
			},
			target:    pubA,
			wantMatch: true,
		},
	}

	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			tr := newSSHAuthTracker()
			for _, l := range tc.lines {
				tr.feedLine(l + "\n")
			}
			if got := tr.matchesPublicKey(tc.target); got != tc.wantMatch {
				t.Fatalf("matchesPublicKey() = %v, want %v", got, tc.wantMatch)
			}
		})
	}

	classCases := []struct {
		name   string
		stderr string
		err    error
		want   string
	}{
		{"dns fail linux", "ssh: Could not resolve hostname bad.invalid: Name or service not known\n", errors.New("exit 255"), "unreachable"},
		{"dns fail windows", "ssh: Could not resolve hostname bad.invalid: No such host is known.\n", errors.New("exit 255"), "unreachable"},
		{"connection refused", "ssh: connect to host 127.0.0.1 port 2222: Connection refused\n", errors.New("exit 255"), "unreachable"},
		{"connect timeout", "ssh: connect to host 10.255.255.1 port 22: Connection timed out\n", errors.New("exit 255"), "unreachable"},
		{"deadline exceeded", "debug1: Connecting...\n", context.DeadlineExceeded, "unreachable"},
		{"no route", "ssh: connect to host 10.0.0.9 port 22: No route to host\n", errors.New("exit 255"), "unreachable"},
		{"kex reset", "kex_exchange_identification: Connection closed by remote host\n", errors.New("exit 255"), "unreachable"},
		{"proxyjump refused", "channel 0: open failed: connect failed: Connection refused\nstdio forwarding failed\n", errors.New("exit 255"), "unreachable"},
		{"permission denied pubkey", "debug1: No more authentication methods to try.\nuser@host: Permission denied (publickey).\n", errors.New("exit 255"), "key_revoke_failed"},
		{"host key changed", "Host key verification failed.\n", errors.New("exit 255"), "key_revoke_failed"},
		{"unknown error", "some unexpected error\n", errors.New("exit 1"), "key_revoke_failed"},
	}
	for _, tc := range classCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifySSHRevokeError(tc.stderr, tc.err); got != tc.want {
				t.Fatalf("classifySSHRevokeError() = %q, want %q", got, tc.want)
			}
		})
	}

	diag := extractSSHDiagnostic("OpenSSH_9.6p1\ndebug1: Connecting to host\nssh: connect to host 127.0.0.1 port 22: Connection refused\n", errors.New("exit 255"))
	if diag != "ssh: connect to host 127.0.0.1 port 22: Connection refused" {
		t.Fatalf("unexpected diagnostic: %q", diag)
	}
}

func TestExecuteRevokeBatchSelfLockoutDryRunAndSSHArgs(t *testing.T) {
	pubA, err := ParsePublicKeyBytes("/keys/a.pub", []byte(synthEd25519PubLine(211, "a@test")))
	if err != nil {
		t.Fatal(err)
	}
	plan := &RevokePlan{
		Targets: []RevokeTarget{
			{Alias: "h1", Host: "10.0.0.1", User: "u1", Port: 22, PublicKey: pubA},
			{Alias: "h2", Host: "10.0.0.2", User: "u2", Port: 2222, PublicKey: pubA},
			{Alias: "h3", Host: "10.0.0.3", User: "u3", Port: 22, PublicKey: pubA},
			{Alias: "h4", Host: "10.0.0.4", User: "u4", Port: 22, PublicKey: pubA},
			{Alias: "h5", Host: "10.0.0.5", User: "u5", Port: 22, PublicKey: pubA},
		},
	}

	nonTTY := terminal.NewProber(func(int) bool { return false }, func(uintptr) bool { return false }, nil, nil)
	tty := terminal.NewProber(func(fd int) bool { return fd == 700 }, func(uintptr) bool { return false }, nil, nil)

	// 1. Dry-run never invokes RunSession.
	dryRes, err := ExecuteRevoke(context.Background(), plan, RevokeExecRequest{
		DryRun: true,
		RunSession: func(context.Context, []string, RevokeTarget, bool) RevokeSessionResult {
			t.Fatal("RunSession must not be called in dry-run")
			return RevokeSessionResult{}
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRevoke dry-run failed: %v", err)
	}
	if !dryRes.DryRun || dryRes.Changed || dryRes.Summary.Total != 5 || dryRes.Summary.DryRun != 5 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}

	// 2. Partial failures continue through all hosts and aggregate summary + args.
	var capturedArgs [][]string
	res, err := ExecuteRevoke(context.Background(), plan, RevokeExecRequest{
		ConfigPath: "/custom/ssh_config",
		Timeout:    12 * time.Second,
		JSONMode:   true,
		Prober:     nonTTY,
		RunSession: func(_ context.Context, args []string, tgt RevokeTarget, _ bool) RevokeSessionResult {
			capturedArgs = append(capturedArgs, slices.Clone(args))
			switch tgt.Alias {
			case "h1":
				return RevokeSessionResult{ReadyReached: true, Removed: 2}
			case "h2":
				return RevokeSessionResult{ReadyReached: true, AlreadyAbsent: true}
			case "h3":
				return RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Aborted: true}
			case "h4":
				return RevokeSessionResult{ReadyReached: false, Stderr: "ssh: connect to host 10.0.0.4 port 22: Connection refused\n", Err: errors.New("exit 255")}
			case "h5":
				return RevokeSessionResult{ReadyReached: false, Stderr: "Permission denied (publickey).\n", Err: errors.New("exit 255")}
			default:
				return RevokeSessionResult{}
			}
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRevoke failed: %v", err)
	}
	if !res.Changed || res.DryRun {
		t.Fatalf("expected changed=true dry_run=false, got %+v", res)
	}
	wantSum := RevokeSummary{Total: 5, Revoked: 1, AlreadyAbsent: 1, Blocked: 1, Unreachable: 1, Failed: 1}
	if res.Summary != wantSum {
		t.Fatalf("summary = %+v, want %+v", res.Summary, wantSum)
	}
	if res.Results[0].Removed != 2 || !res.Results[0].Changed || res.Results[0].Status != RevokeStatusRevoked {
		t.Fatalf("unexpected h1: %+v", res.Results[0])
	}
	if !res.Results[1].AlreadyAbsent || res.Results[1].Changed || res.Results[1].Status != RevokeStatusAlreadyAbsent {
		t.Fatalf("unexpected h2: %+v", res.Results[1])
	}
	if res.Results[2].Status != RevokeStatusBlocked || !res.Results[2].UsedForConnection || res.Results[2].ErrorCode == nil || *res.Results[2].ErrorCode != "self_lockout" {
		t.Fatalf("unexpected h3: %+v", res.Results[2])
	}
	if res.Results[3].Status != RevokeStatusUnreachable || res.Results[3].ErrorCode == nil || *res.Results[3].ErrorCode != "unreachable" {
		t.Fatalf("unexpected h4: %+v", res.Results[3])
	}
	if res.Results[4].Status != RevokeStatusFailed || res.Results[4].ErrorCode == nil || *res.Results[4].ErrorCode != "key_revoke_failed" {
		t.Fatalf("unexpected h5: %+v", res.Results[4])
	}

	// Verify OpenSSH 8.1+ safety flags.
	for _, wantOpt := range []string{"-F", "/custom/ssh_config", "LogLevel=DEBUG1", "FingerprintHash=sha256", "ControlMaster=no", "ControlPath=none", "ControlPersist=no", "ConnectTimeout=12", "BatchMode=yes"} {
		if !slices.Contains(capturedArgs[0], wantOpt) {
			t.Fatalf("ssh args missing %q: %v", wantOpt, capturedArgs[0])
		}
	}

	// 3. Forced self-lockout emits self_lockout_forced warning; interactive TTY omits BatchMode=yes.
	singlePlan := &RevokePlan{Targets: []RevokeTarget{plan.Targets[0]}}
	var ttyArgs []string
	forceRes, err := ExecuteRevoke(context.Background(), singlePlan, RevokeExecRequest{
		Force:  true,
		Stdin:  &fakeFDReader{Reader: strings.NewReader(""), fd: 700},
		Prober: tty,
		RunSession: func(_ context.Context, args []string, _ RevokeTarget, force bool) RevokeSessionResult {
			ttyArgs = slices.Clone(args)
			if !force {
				t.Fatal("expected force=true")
			}
			return RevokeSessionResult{ReadyReached: true, UsedForConnection: true, Removed: 1}
		},
	})
	if err != nil {
		t.Fatalf("ExecuteRevoke force failed: %v", err)
	}
	if slices.Contains(ttyArgs, "BatchMode=yes") {
		t.Fatalf("interactive TTY must not force BatchMode=yes: %v", ttyArgs)
	}
	if !forceRes.Changed || len(forceRes.Warnings) != 1 || forceRes.Warnings[0].Code != "self_lockout_forced" {
		t.Fatalf("expected self_lockout_forced warning, got res=%+v warnings=%+v", forceRes, forceRes.Warnings)
	}
}

func TestRemoteRevokeScriptLosslessAtomicAndPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX remoteRevokeCmd runs on Unix remotes")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	if _, err := exec.LookPath("awk"); err != nil {
		t.Skip("awk not available")
	}

	targetLine := synthEd25519PubLine(221, "target@orig")
	otherLine := synthEd25519PubLine(222, "keep@other")
	targetInfo, err := ParsePublicKeyBytes("target.pub", []byte(targetLine))
	if err != nil {
		t.Fatal(err)
	}
	otherInfo, err := ParsePublicKeyBytes("other.pub", []byte(otherLine))
	if err != nil {
		t.Fatal(err)
	}

	runRemote := func(home, stdinPayload string) (string, string, error) {
		cmd := exec.Command("sh", "-c", remoteRevokeCmd)
		cmd.Env = append(os.Environ(), "HOME="+home)
		cmd.Stdin = strings.NewReader(stdinPayload)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		return outBuf.String(), errBuf.String(), runErr
	}

	// 1. Missing ~/.ssh/authorized_keys -> SSHC_REVOKE_ABSENT and does NOT create ~/.ssh.
	emptyHome := t.TempDir()
	out, stderr, err := runRemote(emptyHome, fmt.Sprintf("REVOKE\n%s\n%s\n", targetInfo.KeyType, targetInfo.KeyBase64))
	if err != nil {
		t.Fatalf("missing authorized_keys failed: %v stderr=%q", err, stderr)
	}
	if !strings.Contains(out, "SSHC_REVOKE_READY") || !strings.Contains(out, "SSHC_REVOKE_ABSENT") {
		t.Fatalf("unexpected output for missing file: %q", out)
	}
	if _, statErr := os.Stat(filepath.Join(emptyHome, ".ssh")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("missing ~/.ssh must not be created")
	}

	// 2. Lossless filtering: removes exact type+blob (different comment, options with quoted spaces/escapes,
	//    leading whitespace, CRLF, duplicate) while preserving comments (even containing target key!),
	//    blank lines, indentation, other keys, and mismatched key type.
	remoteHome := t.TempDir()
	sshDir := filepath.Join(remoteHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	akPath := filepath.Join(sshDir, "authorized_keys")
	keptLines := []string{
		"# Team authorized keys",
		fmt.Sprintf("# commented target: %s %s old@comment", targetInfo.KeyType, targetInfo.KeyBase64),
		"",
		"  " + strings.TrimSpace(otherLine),
		fmt.Sprintf(`from="10.0.0.0/8",no-pty %s %s restricted@keep`, otherInfo.KeyType, otherInfo.KeyBase64),
		// Different key type with same base64 must NOT be deleted.
		fmt.Sprintf("ssh-rsa %s wrongtype@keep", targetInfo.KeyBase64),
	}
	initialContent := strings.Join([]string{
		keptLines[0],
		keptLines[1],
		keptLines[2],
		// Exact match with different comment:
		fmt.Sprintf("%s %s different@comment", targetInfo.KeyType, targetInfo.KeyBase64),
		keptLines[3],
		// Exact match with options prefix containing spaces and escaped quotes:
		fmt.Sprintf(`command="/bin/echo \"hi there\"",no-port-forwarding %s %s opt@target`, targetInfo.KeyType, targetInfo.KeyBase64),
		keptLines[4],
		// Exact match with leading spaces and CRLF:
		fmt.Sprintf("  \t%s %s\r", targetInfo.KeyType, targetInfo.KeyBase64),
		keptLines[5],
	}, "\n") + "\n"
	if err := os.WriteFile(akPath, []byte(initialContent), 0600); err != nil {
		t.Fatal(err)
	}

	// 2a. ABORT leaves authorized_keys completely untouched.
	out, stderr, err = runRemote(remoteHome, "ABORT\n")
	if err != nil || !strings.Contains(out, "SSHC_REVOKE_ABORTED") {
		t.Fatalf("ABORT failed: out=%q stderr=%q err=%v", out, stderr, err)
	}
	afterAbort, err := os.ReadFile(akPath)
	if err != nil || string(afterAbort) != initialContent {
		t.Fatalf("ABORT modified authorized_keys")
	}

	// 2b. REVOKE removes exactly 3 matching entries, keeps everything else verbatim, keeps 0600, no temp file left.
	out, stderr, err = runRemote(remoteHome, fmt.Sprintf("REVOKE\n%s\n%s\n", targetInfo.KeyType, targetInfo.KeyBase64))
	if err != nil {
		t.Fatalf("REVOKE failed: %v stderr=%q", err, stderr)
	}
	if !strings.Contains(out, "SSHC_REVOKE_REMOVED 3") {
		t.Fatalf("expected SSHC_REVOKE_REMOVED 3, got %q", out)
	}
	afterRevoke, err := os.ReadFile(akPath)
	if err != nil {
		t.Fatal(err)
	}
	wantContent := strings.Join(keptLines, "\n") + "\n"
	if string(afterRevoke) != wantContent {
		t.Fatalf("authorized_keys mismatch after revoke:\ngot:\n%q\nwant:\n%q", string(afterRevoke), wantContent)
	}
	info, err := os.Stat(akPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("authorized_keys mode = %04o, want 0600", info.Mode().Perm())
	}
	entries, err := os.ReadDir(sshDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "authorized_keys" {
		t.Fatalf("unexpected leftover files in remote ~/.ssh: %v", entries)
	}

	// 2c. Second REVOKE is idempotent: SSHC_REVOKE_ABSENT and file bytes untouched.
	out, stderr, err = runRemote(remoteHome, fmt.Sprintf("REVOKE\n%s\n%s\n", targetInfo.KeyType, targetInfo.KeyBase64))
	if err != nil || !strings.Contains(out, "SSHC_REVOKE_ABSENT") {
		t.Fatalf("second REVOKE failed: out=%q stderr=%q err=%v", out, stderr, err)
	}
	afterSecond, err := os.ReadFile(akPath)
	if err != nil || string(afterSecond) != wantContent {
		t.Fatalf("second REVOKE altered file")
	}
}

func TestRunRevokeProcessTwoPhaseHandshake(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake ssh shell script runs on Unix")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	pubA, err := ParsePublicKeyBytes("a.pub", []byte(synthEd25519PubLine(231, "a@test")))
	if err != nil {
		t.Fatal(err)
	}
	target := RevokeTarget{Alias: "demo", Host: "127.0.0.1", User: "u", Port: 22, PublicKey: pubA}

	// Create a disposable fake ssh script that emits OpenSSH debug1 auth lines to stderr,
	// prints SSHC_REVOKE_READY, reads action from stdin, and echoes outcome.
	fakeSSH := filepath.Join(t.TempDir(), "fake_ssh.sh")
	script := fmt.Sprintf(`#!/bin/sh
printf 'debug1: Server accepts key: id_a ED25519 %s explicit\n' >&2
printf 'Authenticated to demo ([127.0.0.1]:22) using "publickey".\n' >&2
printf 'debug1: Sending command: sh -c revoke\n' >&2
printf 'SSHC_REVOKE_READY\n'
IFS= read -r action
if [ "$action" = "ABORT" ]; then
  printf 'SSHC_REVOKE_ABORTED\n'
  exit 0
fi
IFS= read -r kt
IFS= read -r kb
if [ "$kt" = "%s" ] && [ "$kb" = "%s" ]; then
  printf 'SSHC_REVOKE_REMOVED 1\n'
  exit 0
fi
exit 1
`, pubA.FingerprintSHA256, pubA.KeyType, pubA.KeyBase64)
	if err := os.WriteFile(fakeSSH, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}

	// Without force: handshake detects self-lockout and sends ABORT.
	resBlocked := runRevokeProcess(context.Background(), fakeSSH, "", nil, target, false)
	if !resBlocked.ReadyReached || !resBlocked.UsedForConnection || !resBlocked.Aborted || resBlocked.Removed != 0 {
		t.Fatalf("expected self-lockout ABORT, got %+v", resBlocked)
	}

	// With force: handshake sends REVOKE + key type + key base64 and completes removal.
	resForced := runRevokeProcess(context.Background(), fakeSSH, "", nil, target, true)
	if !resForced.ReadyReached || !resForced.UsedForConnection || resForced.Aborted || resForced.Removed != 1 || resForced.Err != nil {
		t.Fatalf("expected forced REVOKE success, got %+v", resForced)
	}
}

func TestExecuteRevokeConfiguredMissingSSHWrapsSource(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(sshDir, "id_ed25519.pub")
	if err := os.WriteFile(pub, []byte(synthEd25519PubLine(92, "u@h")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte("Host web-1\n  HostName 10.0.0.1\n  IdentityFile ~/.ssh/id_ed25519\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tree, err := sc.LoadFile(cfgPath, sc.WithHomeDir(home))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := PlanRevoke(tree, sc.EvalContext{HomeDir: home, LocalUser: "dev"}, RevokePlanRequest{
		Alias:       "web-1",
		UserHomeDir: func() (string, error) { return home, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ExecuteRevoke(context.Background(), plan, RevokeExecRequest{
		SSH:         settings.SSHSpec{Value: filepath.Join(home, "missing-revoke-ssh"), Source: "/cfg/config.toml", SourceType: settings.SourceFile},
		UserHomeDir: func() (string, error) { return home, nil },
	})
	var ke *Error
	var nfe *settings.SSHNotFoundError
	if !errors.As(err, &ke) || ke.Code != "ssh_not_found" || !errors.As(err, &nfe) || !nfe.Spec.FromConfig() {
		t.Fatalf("ExecuteRevoke missing custom ssh: got %v", err)
	}
}
