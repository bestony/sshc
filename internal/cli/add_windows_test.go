//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/schema"
)

func TestAddLikeAndFileWindowsACLAndPaths(t *testing.T) {
	home := isolateCleanEnv(t)
	cleanColorEnv(t)
	t.Setenv("SSHC_CONFIG", "")
	t.Setenv("SSHC_LANG", "en")
	stateDir := filepath.Join(home, "state")
	t.Setenv("XDG_STATE_HOME", stateDir)
	t.Setenv("APPDATA", filepath.Join(home, "AppData", "Roaming"))

	sshDir := filepath.Join(home, ".ssh")
	confDir := filepath.Join(sshDir, "config.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}

	rootPath := filepath.Join(sshDir, "config")
	workPath := filepath.Join(confDir, "work.conf")
	rootOrig := []byte("Include config.d\\*\r\nHost *\r\n    ServerAliveInterval 30\r\n")
	workOrig := []byte("\xef\xbb\xbf# sshc: tags=Prod group=WinTeam\r\nHost win-1\r\n    User winops\r\n    HostName 10.0.5.1\r\n")
	if err := os.WriteFile(rootPath, rootOrig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(workPath, workOrig, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(rootPath); err != nil {
		t.Fatal(err)
	}
	if err := safewrite.PrivateFile(workPath); err != nil {
		t.Fatal(err)
	}
	beforeWorkACL := configPermissions(t, workPath)

	// 1. add --like defaults to work.conf, preserves BOM, CRLF, Windows ACL, emits same_hostname warning when --hostname omitted.
	jOut, jDiag, jCode := invoke("add", "win-2", "--like", "win-1", "--json")
	if jCode != 0 || jDiag != "" {
		t.Fatalf("windows add --like: code=%d out=%q diag=%q", jCode, jOut, jDiag)
	}
	var payload schema.Envelope[schema.EditData]
	if err := json.Unmarshal([]byte(jOut), &payload); err != nil || payload.Schema != "sshc/v1" || payload.Command != "add" || !payload.OK || payload.Data == nil || !payload.Data.Changed || payload.Data.Backup == nil || len(payload.Warnings) != 1 || payload.Warnings[0].Code != "same_hostname" {
		t.Fatalf("windows add --like payload mismatch: %+v raw=%q", payload, jOut)
	}
	if configPermissions(t, workPath) != beforeWorkACL {
		t.Fatalf("windows ACL changed after add --like")
	}
	wantBackupDir, err := safewrite.Canonical(filepath.Join(stateDir, "sshc", "backups"))
	if err != nil {
		t.Fatal(err)
	}
	if !safewrite.Under(wantBackupDir, *payload.Data.Backup) {
		t.Fatalf("windows backup %q outside XDG_STATE_HOME %q", *payload.Data.Backup, wantBackupDir)
	}
	gotWork, _ := os.ReadFile(workPath)
	if !bytes.HasPrefix(gotWork, []byte{0xEF, 0xBB, 0xBF}) || !strings.Contains(string(gotWork), "Host win-2\r\n    User winops\r\n    HostName 10.0.5.1\r\n") {
		t.Fatalf("windows work.conf mismatch: %q", string(gotWork))
	}

	// 2. add --file using Windows ~\ path and case-insensitive match creates new Include file with private DACL.
	newWinFile := filepath.Join(confDir, "extra.conf")
	res := cliOK(t, "add", "win-3", "--like", "win-1", "--hostname", "10.0.5.3", "--file", `~\.ssh\CONFIG.D\extra.conf`)
	if res["changed"] != true {
		t.Fatalf("windows add --file ~\\ failed: %+v", res)
	}
	if _, err := os.Stat(newWinFile); err != nil {
		t.Fatalf("expected new Windows Include file at %q: %v", newWinFile, err)
	}
	if _, err := os.Stat(filepath.Join(home, "AppData")); !os.IsNotExist(err) {
		t.Fatalf("sshc must never create Windows AppData directory")
	}

	// 3. Built-in multiplex template is rejected on native Windows with unsupported_platform (exit 1) and leaves files + Windows ACLs untouched.
	beforeRootBytes, _ := os.ReadFile(rootPath)
	beforeWorkBytes, _ := os.ReadFile(workPath)
	beforeRootACL := configPermissions(t, rootPath)
	beforeWorkACL2 := configPermissions(t, workPath)
	for _, cmdArgs := range [][]string{
		{"add", "mux-win", "--template", "multiplex", "--hostname", "10.0.5.9"},
		{"add", "mux-win", "--template", "multiplex", "--hostname", "10.0.5.9", "--dry-run"},
		{"set", "win-1", "--template", "multiplex"},
		{"set", "win-1", "--template", "multiplex", "--force"},
		{"set", "win-1", "--template", "multiplex", "--dry-run"},
	} {
		jOut, jDiag, jCode := invoke(append(append([]string{}, cmdArgs...), "--json")...)
		if jCode != 1 || jDiag != "" || !strings.Contains(jOut, `"code":"unsupported_platform"`) {
			t.Fatalf("native windows %v: code=%d out=%q diag=%q", cmdArgs, jCode, jOut, jDiag)
		}
	}
	if afterRoot, _ := os.ReadFile(rootPath); !bytes.Equal(afterRoot, beforeRootBytes) {
		t.Fatalf("root ssh_config modified on Windows unsupported_platform")
	}
	if afterWork, _ := os.ReadFile(workPath); !bytes.Equal(afterWork, beforeWorkBytes) {
		t.Fatalf("work.conf modified on Windows unsupported_platform")
	}
	if configPermissions(t, rootPath) != beforeRootACL || configPermissions(t, workPath) != beforeWorkACL2 {
		t.Fatalf("Windows ACL modified on unsupported_platform")
	}
}
