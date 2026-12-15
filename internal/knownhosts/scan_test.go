package knownhosts

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestScanAppendDeduplicateConflictReplaceAndHash(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	stateDir := filepath.Join(home, "state")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}

	kOld := syntheticEd25519Base64(41)
	kNew := syntheticEd25519Base64(42)
	cfgPath := filepath.Join(sshDir, "config")
	cfg := "Host db-main\n    HostName db.internal\n    Port 2222\n" +
		"Host hashed-db\n    HostName hashed.internal\n    Port 2222\n    HashKnownHosts yes\n" +
		"Host no-kh\n    HostName no.internal\n    UserKnownHostsFile none\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(filepath.Join(home, "no-etc"))}
	tree, err := sc.LoadFile(cfgPath, loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home}
	baseOpts := Options{
		LoadOptions: loadOpts,
		Getenv: func(k string) string {
			if k == "XDG_STATE_HOME" {
				return stateDir
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return home, nil },
	}

	// 1. Scan when known_hosts does not yet exist -> creates file with private permissions (0600 on Unix).
	var gotArgs []string
	scanRes, err := Scan(context.Background(), tree, evalCtx, "db-main", ScanOptions{
		Options: baseOpts,
		Timeout: 3 * time.Second,
		RunKeyscan: func(_ context.Context, args []string) ([]byte, []byte, error) {
			gotArgs = slices.Clone(args)
			return []byte("# db.internal:2222 SSH-2.0-OpenSSH_9.6\n[db.internal]:2222 ssh-ed25519 " + kOld + "\n"), nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotArgs, []string{"-T", "3", "-p", "2222", "--", "db.internal"}) {
		t.Fatalf("unexpected ssh-keyscan args: %v", gotArgs)
	}
	plan1, err := PlanScanWrite(scanRes, false)
	if err != nil {
		t.Fatal(err)
	}
	// Dry-run leaves disk untouched.
	if plan1.Diff() == "" {
		t.Fatal("expected non-empty diff")
	}
	userKH := filepath.Join(sshDir, "known_hosts")
	if _, err := os.Stat(userKH); !os.IsNotExist(err) {
		t.Fatalf("dry-run created known_hosts: %v", err)
	}
	if _, err := plan1.Commit(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(userKH)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("expected new known_hosts mode 0600, got %v err=%v", st, err)
		}
	}

	// 2. Re-scanning the exact same key deduplicates (Skipped=1, Changed=false).
	planDup, err := PlanScanWrite(scanRes, false)
	if err != nil {
		t.Fatal(err)
	}
	_, added, skipped, _ := planDup.Totals()
	if added != 0 || skipped != 1 || planDup.Changed() {
		t.Fatalf("expected deduplication (added=0 skipped=1 changed=false), got added=%d skipped=%d changed=%v", added, skipped, planDup.Changed())
	}

	// 3. Scanning a rotated key without --replace appends new key AND emits existing_host_key_mismatch warning.
	scanRotated, err := Scan(context.Background(), tree, evalCtx, "db-main", ScanOptions{
		Options: baseOpts,
		RunKeyscan: func(_ context.Context, _ []string) ([]byte, []byte, error) {
			return []byte("[db.internal]:2222 ssh-ed25519 " + kNew + "\n"), nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	planAppend, err := PlanScanWrite(scanRotated, false)
	if err != nil {
		t.Fatal(err)
	}
	hasMismatch := false
	for _, w := range planAppend.Warnings {
		if w.Code == "existing_host_key_mismatch" {
			hasMismatch = true
		}
	}
	if !hasMismatch {
		t.Fatalf("expected existing_host_key_mismatch warning, got %+v", planAppend.Warnings)
	}

	// 4. With --replace, replaces old key cleanly (and preserves CRLF/BOM/unmatched lines).
	if err := os.WriteFile(userKH, []byte("\xef\xbb\xbf[db.internal]:2222,10.0.1.5 ssh-ed25519 "+kOld+"\r\nkeep.example ssh-ed25519 "+kOld), 0600); err != nil {
		t.Fatal(err)
	}
	planReplace, err := PlanScanWrite(scanRotated, true)
	if err != nil {
		t.Fatal(err)
	}
	_, added, _, replaced := planReplace.Totals()
	if added != 1 || replaced != 1 {
		t.Fatalf("expected added=1 replaced=1, got added=%d replaced=%d", added, replaced)
	}
	if _, err := planReplace.Commit(); err != nil {
		t.Fatal(err)
	}
	gotBytes, _ := os.ReadFile(userKH)
	wantBytes := "\xef\xbb\xbf10.0.1.5 ssh-ed25519 " + kOld + "\r\nkeep.example ssh-ed25519 " + kOld + "\r\n[db.internal]:2222 ssh-ed25519 " + kNew + "\r\n"
	if string(gotBytes) != wantBytes {
		t.Fatalf("replace mismatch:\ngot:  %q\nwant: %q", string(gotBytes), wantBytes)
	}

	// 5. HashKnownHosts yes writes |1| HMAC-SHA1 entry verifiable by parser.
	deterministicSalt := bytes.NewReader(bytes.Repeat([]byte{0x5a}, 64))
	scanHashed, err := Scan(context.Background(), tree, evalCtx, "hashed-db", ScanOptions{
		Options:    baseOpts,
		RandReader: deterministicSalt,
		RunKeyscan: func(_ context.Context, _ []string) ([]byte, []byte, error) {
			return []byte("[hashed.internal]:2222 ssh-ed25519 " + kNew + "\n"), nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	planHash, err := PlanScanWrite(scanHashed, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := planHash.Commit(); err != nil {
		t.Fatal(err)
	}
	afterHash, _ := os.ReadFile(userKH)
	parsedDoc := sc.ParseKnownHostsBytes(userKH, afterHash)
	matches := parsedDoc.MatchHost("hashed.internal", "2222")
	if len(matches) != 1 || !matches[0].IsHashed {
		t.Fatalf("expected 1 hashed match for hashed.internal:2222, got %+v", matches)
	}

	// 6. Error cases: UserKnownHostsFile none, missing ssh-keyscan, empty scan, concurrent edit.
	_, err = Scan(context.Background(), tree, evalCtx, "no-kh", ScanOptions{Options: baseOpts})
	var khErr *Error
	if !errors.As(err, &khErr) || khErr.Code != "invalid_value" {
		t.Fatalf("expected invalid_value for UserKnownHostsFile none, got %v", err)
	}

	_, err = Scan(context.Background(), tree, evalCtx, "db-main", ScanOptions{
		Options: baseOpts,
		RunKeyscan: func(_ context.Context, _ []string) ([]byte, []byte, error) {
			return nil, nil, &Error{Code: "ssh_keyscan_not_found", Detail: "ssh-keyscan"}
		},
	})
	if !errors.As(err, &khErr) || khErr.Code != "ssh_keyscan_not_found" {
		t.Fatalf("expected ssh_keyscan_not_found, got %v", err)
	}

	_, err = Scan(context.Background(), tree, evalCtx, "db-main", ScanOptions{
		Options: baseOpts,
		RunKeyscan: func(_ context.Context, _ []string) ([]byte, []byte, error) {
			return []byte("# comment only\n"), []byte("connection refused"), nil
		},
	})
	if !errors.As(err, &khErr) || khErr.Code != "scan_failed" || !strings.Contains(khErr.Detail, "connection refused") {
		t.Fatalf("expected scan_failed with stderr detail, got %v", err)
	}

	// Concurrent edit before commit -> concurrent_modification.
	planConc, err := PlanScanWrite(scanRotated, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userKH, append(afterHash, []byte("concurrent.host ssh-ed25519 "+kOld+"\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := planConc.Commit(); !errors.As(err, &khErr) || khErr.Code != "concurrent_modification" {
		t.Fatalf("expected concurrent_modification, got %v", err)
	}
}
