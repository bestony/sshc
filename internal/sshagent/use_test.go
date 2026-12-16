package sshagent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func setupAgentConfig(t *testing.T, body string) (home, cfgPath, stateDir string) {
	t.Helper()
	home = t.TempDir()
	stateDir = filepath.Join(home, "state")
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_STATE_HOME", stateDir)

	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return home, cfgPath, stateDir
}

func TestUseAcrossAllThreePlatformsLosslessDryRunAndWarnings(t *testing.T) {
	raw := "\xef\xbb\xbf# preserve\r\nHost web-1\r\n    HostName 10.0.0.1 # inline\r\n"
	home, cfgPath, stateDir := setupAgentConfig(t, raw)

	zero := 0
	runningProbe := func(string, time.Duration) ProbeOutcome { return ProbeOutcome{Status: StatusRunning, Keys: &zero} }
	stoppedProbe := func(string, time.Duration) ProbeOutcome { return ProbeOutcome{Status: StatusNotRunning} }

	// 1. macOS 1password --host web-1 (quoted path!) + dry-run zero side effects.
	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	dryRes, err := Use(tree, UseRequest{
		Agent:       "1password",
		Host:        "web-1",
		DryRun:      true,
		ListOptions: ListOptions{TargetOS: "darwin", UserHomeDir: func() (string, error) { return home, nil }, ProbeEndpoint: stoppedProbe},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !dryRes.DryRun || dryRes.Changed || dryRes.Backup != nil || dryRes.IdentityAgent != MacOS1PasswordConfigVal || !strings.Contains(dryRes.Diff, MacOS1PasswordConfigVal) {
		t.Fatalf("unexpected darwin dry-run: %+v", dryRes)
	}
	hasNotRunning := false
	for _, w := range dryRes.Warnings {
		if w.Code == "agent_not_running" {
			hasNotRunning = true
		}
	}
	if !hasNotRunning {
		t.Fatalf("expected agent_not_running warning when agent stopped, got %+v", dryRes.Warnings)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != raw {
		t.Fatal("dry-run modified config")
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Fatalf("dry-run created backup dir: %v", err)
	}

	// Commit macOS 1password on web-1 -> lossless BOM + CRLF + inline comment + backup in XDG_STATE_HOME.
	resMac, err := Use(tree, UseRequest{
		Agent:       "1password",
		Host:        "web-1",
		Verify:      hosts.VerifyOptions{Disabled: true},
		ListOptions: ListOptions{TargetOS: "darwin", UserHomeDir: func() (string, error) { return home, nil }, ProbeEndpoint: runningProbe},
	})
	if err != nil {
		t.Fatal(err)
	}
	wantBackupRoot, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !resMac.Changed || resMac.Backup == nil || !safewrite.Under(wantBackupRoot, *resMac.Backup) {
		t.Fatalf("unexpected mac commit: %+v (want under %q)", resMac, wantBackupRoot)
	}
	afterMac, _ := os.ReadFile(cfgPath)
	wantMac := raw + "    IdentityAgent " + MacOS1PasswordConfigVal + "\r\n"
	if string(afterMac) != wantMac {
		t.Fatalf("mac lossless mismatch:\ngot:  %q\nwant: %q", string(afterMac), wantMac)
	}

	// 2. Windows 1password --global appends Host * with Windows pipe and emits windows_1password_shared_pipe warning.
	tree2, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	resWin, err := Use(tree2, UseRequest{
		Agent:       "1password",
		Global:      true,
		Verify:      hosts.VerifyOptions{Disabled: true},
		ListOptions: ListOptions{TargetOS: "windows", UserHomeDir: func() (string, error) { return home, nil }, ProbeEndpoint: runningProbe, WinSSHAgentRunning: func() (bool, error) { return false, nil }},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resWin.Changed || resWin.Scope != "global" || resWin.Alias != nil || resWin.IdentityAgent != WindowsOpenSSHPipe {
		t.Fatalf("unexpected win global result: %+v", resWin)
	}
	hasPipeWarn := false
	for _, w := range resWin.Warnings {
		if w.Code == "windows_1password_shared_pipe" {
			hasPipeWarn = true
		}
	}
	if !hasPipeWarn {
		t.Fatalf("expected windows_1password_shared_pipe warning, got %+v", resWin.Warnings)
	}

	// 3. Linux system --host web-1 sets IdentityAgent SSH_AUTH_SOCK; repeating is idempotent (changed=false).
	tree3, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	resSys, err := Use(tree3, UseRequest{
		Agent:  "system",
		Host:   "web-1",
		Verify: hosts.VerifyOptions{Disabled: true},
		ListOptions: ListOptions{TargetOS: "linux", Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return "/tmp/a.sock"
			}
			return ""
		}, UserHomeDir: func() (string, error) { return home, nil }, ProbeEndpoint: runningProbe},
	})
	if err != nil || !resSys.Changed || resSys.IdentityAgent != "SSH_AUTH_SOCK" {
		t.Fatalf("unexpected system result: %+v err=%v", resSys, err)
	}
	tree4, _ := sc.LoadDefault()
	resIdem, err := Use(tree4, UseRequest{
		Agent: "system",
		Host:  "web-1",
		ListOptions: ListOptions{TargetOS: "linux", Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return "/tmp/a.sock"
			}
			return ""
		}, UserHomeDir: func() (string, error) { return home, nil }, ProbeEndpoint: runningProbe},
	})
	if err != nil || resIdem.Changed || resIdem.Backup != nil {
		t.Fatalf("expected idempotent changed=false backup=nil, got %+v err=%v", resIdem, err)
	}
}

func TestUseValidationMultiAliasAndConflicts(t *testing.T) {
	raw := "Host a b\n    HostName 10.0.0.1\nHost c c-*\n    HostName 10.0.0.2\nHost dup\n    HostName 1.1.1.1\nHost dup\n    HostName 2.2.2.2\n"
	home, _, _ := setupAgentConfig(t, raw)
	tree, err := sc.LoadDefault()
	if err != nil {
		t.Fatal(err)
	}
	opts := ListOptions{TargetOS: "linux", UserHomeDir: func() (string, error) { return home, nil }}

	cases := []struct {
		name     string
		req      UseRequest
		wantCode string
	}{
		{"invalid_agent", UseRequest{Agent: "gpg", Global: true, ListOptions: opts}, "invalid_value"},
		{"neither_host_nor_global", UseRequest{Agent: "1password", ListOptions: opts}, "invalid_usage"},
		{"both_host_and_global", UseRequest{Agent: "1password", Host: "a", Global: true, ListOptions: opts}, "invalid_usage"},
		{"global_with_split", UseRequest{Agent: "1password", Global: true, Split: true, ListOptions: opts}, "invalid_usage"},
		{"host_not_found", UseRequest{Agent: "1password", Host: "missing", ListOptions: opts}, "host_not_found"},
		{"ambiguous_host", UseRequest{Agent: "1password", Host: "dup", ListOptions: opts}, "ambiguous_host"},
		{"multi_alias_block", UseRequest{Agent: "1password", Host: "a", ListOptions: opts}, "multi_alias_block"},
		{"wildcard_split", UseRequest{Agent: "1password", Host: "c", Split: true, ListOptions: opts}, "invalid_usage"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Use(tree, tc.req)
			var ae *Error
			if !errors.As(err, &ae) || ae.Code != tc.wantCode {
				t.Fatalf("got err=%v, want code=%q", err, tc.wantCode)
			}
		})
	}

	// Syntax error in tree -> read_failed with file and line number.
	t.Run("syntax_error_read_failed", func(t *testing.T) {
		badHome, _, _ := setupAgentConfig(t, "Host \"unterminated\n    HostName 10.0.0.1\n")
		badTree, err := sc.LoadDefault()
		if err != nil {
			t.Fatal(err)
		}
		_, err = Use(badTree, UseRequest{Agent: "1password", Global: true, ListOptions: ListOptions{TargetOS: "linux", UserHomeDir: func() (string, error) { return badHome, nil }}})
		var ae *Error
		if !errors.As(err, &ae) || ae.Code != "read_failed" || !strings.Contains(ae.Detail, ":1:") {
			t.Fatalf("expected read_failed with file:line, got %v", err)
		}
	})

	// Concurrent edit between Capture and Commit -> concurrent_modification and external edit preserved.
	t.Run("concurrent_modification", func(t *testing.T) {
		rawConc := "Host web-1\n    HostName 10.0.0.1\n"
		concHome, concCfg, _ := setupAgentConfig(t, rawConc)
		concTree, err := sc.LoadDefault()
		if err != nil {
			t.Fatal(err)
		}
		external := rawConc + "# external edit\n"
		mutated := false
		_, err = Use(concTree, UseRequest{
			Agent: "1password",
			Host:  "web-1",
			ListOptions: ListOptions{
				TargetOS:    "linux",
				UserHomeDir: func() (string, error) { return concHome, nil },
				ProbeEndpoint: func(string, time.Duration) ProbeOutcome {
					if !mutated {
						mutated = true
						_ = os.WriteFile(concCfg, []byte(external), 0600)
					}
					return ProbeOutcome{Status: StatusNotRunning}
				},
			},
		})
		var ae *Error
		if !errors.As(err, &ae) || ae.Code != "concurrent_modification" {
			t.Fatalf("expected concurrent_modification, got %v", err)
		}
		if got, _ := os.ReadFile(concCfg); string(got) != external {
			t.Fatalf("external edit lost: got=%q want=%q", string(got), external)
		}
	})

	t.Run("post_write_verify_rejected_rolls_back", func(t *testing.T) {
		rawV := "Host web-1\n    HostName 10.0.0.1\n"
		vHome, vCfg, _ := setupAgentConfig(t, rawV)
		vTree, err := sc.LoadDefault()
		if err != nil {
			t.Fatal(err)
		}
		_, err = Use(vTree, UseRequest{
			Agent: "1password",
			Host:  "web-1",
			Verify: hosts.VerifyOptions{
				RunSSH: func(context.Context, string, []string) ([]byte, error) {
					return []byte(vCfg + " line 3: simulated reject\n"), errors.New("exit status 255")
				},
			},
			ListOptions: ListOptions{
				TargetOS:    "linux",
				UserHomeDir: func() (string, error) { return vHome, nil },
				ProbeEndpoint: func(string, time.Duration) ProbeOutcome {
					return ProbeOutcome{Status: StatusRunning}
				},
			},
		})
		var rejected *hosts.ConfigRejectedError
		if !errors.As(err, &rejected) || rejected.Line != 3 {
			t.Fatalf("expected ConfigRejectedError line 3, got %v", err)
		}
		if got, _ := os.ReadFile(vCfg); string(got) != rawV {
			t.Fatalf("agent use rollback mismatch: got=%q want=%q", string(got), rawV)
		}
	})
}
