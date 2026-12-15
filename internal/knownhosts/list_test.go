package knownhosts

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func syntheticEd25519Base64(seed byte) string {
	keyType := []byte("ssh-ed25519")
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = seed + byte(i)
	}
	buf := make([]byte, 0, 4+len(keyType)+4+len(pub))
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(keyType)))
	buf = append(buf, keyType...)
	buf = binary.BigEndian.AppendUint32(buf, uint32(len(pub)))
	buf = append(buf, pub...)
	return base64.StdEncoding.EncodeToString(buf)
}

func syntheticHashedHost(target string, saltSeed byte) string {
	salt := make([]byte, sha1.Size)
	for i := range salt {
		salt[i] = saltSeed + byte(i)
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(strings.ToLower(target)))
	digest := mac.Sum(nil)
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(digest)
}

func TestListByAliasAndAll(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	sysDir := filepath.Join(home, "etc-ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(sysDir, 0700); err != nil {
		t.Fatal(err)
	}

	k1 := syntheticEd25519Base64(1)
	k2 := syntheticEd25519Base64(2)
	k3 := syntheticEd25519Base64(3)
	hashedDB := syntheticHashedHost("[db.internal]:2222", 10)

	userKH := "[db.internal]:2222 ssh-ed25519 " + k1 + " plain-db\n" +
		hashedDB + " ssh-ed25519 " + k2 + " hashed-db\n" +
		"other.host ssh-ed25519 " + k3 + "\n"
	globalKH := "@cert-authority [db.internal]:2222 ssh-ed25519 " + k3 + " ca-db\n"

	userPath := filepath.Join(sshDir, "known_hosts")
	globalPath := filepath.Join(sysDir, "ssh_known_hosts")
	if err := os.WriteFile(userPath, []byte(userKH), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(globalPath, []byte(globalKH), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := "Host db-main\n    HostName db.internal\n    Port 2222\n" +
		"Host alias-host\n    HostName 10.0.0.5\n    Port 2222\n    HostKeyAlias db-key-alias\n    FingerprintHash md5\n" +
		"Host cmd-host\n    HostName cmd.internal\n    KnownHostsCommand /bin/false %H\n"
	cfgPath := filepath.Join(sshDir, "config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(sysDir)}
	tree, err := sc.LoadFile(cfgPath, loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	evalCtx := sc.EvalContext{HomeDir: home, LocalUser: "dev"}

	// 1. List specific alias db-main: plain + hashed + global @cert-authority.
	res, err := List(tree, evalCtx, "db-main", Options{LoadOptions: loadOpts})
	if err != nil {
		t.Fatal(err)
	}
	if res.Alias == nil || *res.Alias != "db-main" || res.Target == nil || *res.Target != "[db.internal]:2222" {
		t.Fatalf("unexpected header: %+v", res)
	}
	if res.FingerprintHash != "sha256" || res.Incomplete || len(res.Entries) != 3 {
		t.Fatalf("expected 3 entries, got %d (incomplete=%v)", len(res.Entries), res.Incomplete)
	}
	if res.Entries[0].Host != "[db.internal]:2222" || res.Entries[0].Scope != "user" || !strings.HasPrefix(res.Entries[0].Fingerprint, "SHA256:") {
		t.Fatalf("unexpected entry 0: %+v", res.Entries[0])
	}
	if res.Entries[1].Host != "|1|hashed (matches)" || !res.Entries[1].Hashed {
		t.Fatalf("unexpected entry 1: %+v", res.Entries[1])
	}
	if res.Entries[2].Scope != "global" || res.Entries[2].Marker != "@cert-authority" {
		t.Fatalf("unexpected entry 2: %+v", res.Entries[2])
	}

	// 2. List all (no alias): shows all 4 entries across user & global; hashed displays "|1|hashed".
	allRes, err := List(tree, evalCtx, "", Options{LoadOptions: loadOpts})
	if err != nil {
		t.Fatal(err)
	}
	if allRes.Alias != nil || allRes.Target != nil || len(allRes.Entries) != 4 {
		t.Fatalf("expected 4 entries total, got %d", len(allRes.Entries))
	}
	if allRes.Entries[1].Host != "|1|hashed" {
		t.Fatalf("expected '|1|hashed' in full list, got %q", allRes.Entries[1].Host)
	}

	// 3. HostKeyAlias + FingerprintHash md5.
	if err := os.WriteFile(userPath, []byte(userKH+"db-key-alias ssh-ed25519 "+k1+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	aliasRes, err := List(tree, evalCtx, "alias-host", Options{LoadOptions: loadOpts})
	if err != nil {
		t.Fatal(err)
	}
	if aliasRes.Target == nil || *aliasRes.Target != "db-key-alias" || aliasRes.FingerprintHash != "md5" || len(aliasRes.Entries) != 1 || !strings.HasPrefix(aliasRes.Entries[0].Fingerprint, "MD5:") {
		t.Fatalf("unexpected HostKeyAlias/md5 result: %+v", aliasRes)
	}

	// 4. KnownHostsCommand is never executed and sets Incomplete=true with warning.
	cmdRes, err := List(tree, evalCtx, "cmd-host", Options{LoadOptions: loadOpts})
	if err != nil {
		t.Fatal(err)
	}
	if !cmdRes.Incomplete || len(cmdRes.Warnings) == 0 {
		t.Fatalf("expected Incomplete=true and warning for KnownHostsCommand, got %+v", cmdRes)
	}

	// 5. Missing alias -> host_not_found.
	_, err = List(tree, evalCtx, "missing-host", Options{LoadOptions: loadOpts})
	var khErr *Error
	if !errors.As(err, &khErr) || khErr.Code != "host_not_found" {
		t.Fatalf("expected host_not_found, got %v", err)
	}
}

func TestListEmptyHomeDoesNotCreateDirectories(t *testing.T) {
	home := t.TempDir()
	loadOpts := []sc.LoadOption{sc.WithHomeDir(home), sc.WithSystemSSHDir(filepath.Join(home, "no-etc"))}
	tree, err := sc.LoadDefault(loadOpts...)
	if err != nil {
		t.Fatal(err)
	}
	res, err := List(tree, sc.EvalContext{HomeDir: home}, "", Options{LoadOptions: loadOpts})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Entries) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(res.Entries))
	}
	entries, err := os.ReadDir(home)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected zero directories created in home, got %v err=%v", entries, err)
	}
}
