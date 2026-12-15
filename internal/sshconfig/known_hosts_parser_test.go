package sshconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

// Reference OpenSSH 9.6 key vectors verified with `ssh-keygen -lf` (SHA256 & MD5) and `ssh-keygen -H`.
const (
	testED25519Type   = "ssh-ed25519"
	testED25519Key    = "AAAAC3NzaC1lZDI1NTE5AAAAIC75W1xAwqKniGVfpbgAn7HozF4SxfqJVhclDMMbVaFU"
	testED25519SHA256 = "SHA256:ku5Il2I/OaWLLqywvdB1Bm6dlQCib/Dvc4ShWrwyLRs"
	testED25519MD5    = "MD5:68:46:cc:9c:a9:3f:f5:31:3e:01:b8:fe:0c:03:7c:83"

	testECDSA256Type   = "ecdsa-sha2-nistp256"
	testECDSA256Key    = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMKtTJMYjz8NQea8rJSPuxDKNy+/Ssh5e4dRDMDfNCyVysxzMm8ehFb3xyE4hJFut827cZqVq2mxwUPa2UuADuc="
	testECDSA256SHA256 = "SHA256:LhWlgThDPzitmn04JDX29wLEvOv+YxeTI+ue6QfeYt4"
	testECDSA256MD5    = "MD5:29:fa:c4:57:aa:f6:ce:7d:40:20:fb:6c:e8:7c:64:97"

	testECDSA384Type   = "ecdsa-sha2-nistp384"
	testECDSA384Key    = "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBLnG+zqVJ2ukj1d0tT3TS5uh/8LWCdN+StaVdKdkinsG9VajuWwNFK32FhHSe5VPt109cGJbt/pQWo572pAVLTQDJV+4flow5I9ghALZT9gqpMfIaPbPDgK2CNtDKBXJEA=="
	testECDSA384SHA256 = "SHA256:FtPdTjEecwjceeBFOy271gV+x1/f2gQLC3zx3Tf7IyQ"
	testECDSA384MD5    = "MD5:4c:89:8a:52:5c:70:f7:25:fe:b1:01:1a:03:9e:2d:99"

	testECDSA521Type   = "ecdsa-sha2-nistp521"
	testECDSA521Key    = "AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAGmvBPKp+0qESfvi6QY1ikl7oUK6NE6pwRG8TjwFVTWQyDx5FexdPlDJONWf2Hx4i18wsZcvDOv5J61HM3oJcMYfABxJv/vPekGSwb7rbVjadDeZjtf+fjaWEWrG9ANzexix5NR7QruCixyz8mLsOtTLNK7tUfJLC9JWCh5jiE4Dvf8dw=="
	testECDSA521SHA256 = "SHA256:/855mbjq6je3BAbw3Z4iMFMHVh1fyMCxqE3mGustlRg"
	testECDSA521MD5    = "MD5:09:a9:b0:ee:60:44:bb:82:7b:80:a1:72:7a:dd:04:86"

	testRSAType   = "ssh-rsa"
	testRSAKey    = "AAAAB3NzaC1yc2EAAAADAQABAAABAQCoUGxVc89Mbk9ejFdV9ugOw0zdm3aCi3OGUUMYR4RxUyKbEYGWYNJCQqHDizwLSRl1ZS+zTAbQQGgLTsWHc0eLx+6mfqpahzHQsaGzcne9Al1KkxqmpRYY6EQVO3vu6cfxVZ5+37muuqw8xqEYAjYAngqLE/YclRfQXqFRkSm1OB2NqnAyrFNE6uqUViAL9hStgwhwCus82jZAttNU5dRUORkjAyKY9nlNgOnlZ4jAWf2kGyVJyHdyMyzaFyglXXYT3Q6Cgc5nlZXDLdChwXW4ZerQ2G/y3M65v3GzTyM8qOkBHMI7tcqTPQi+RrRUyTn1pD9ao+e6mQmm8LSlNceZ"
	testRSASHA256 = "SHA256:E2CM6ODPxd/AzIK3z9MLuKuvFycYetVsNgN7QroxJg0"
	testRSAMD5    = "MD5:06:24:b5:ce:b8:f7:37:8e:71:ff:26:75:c0:b2:51:12"

	testSKED25519Type   = "sk-ssh-ed25519@openssh.com"
	testSKED25519Key    = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIBERERERERERERERERERERERERERERERERERERERERERAAAABHNzaDo="
	testSKED25519SHA256 = "SHA256:aeRl8AKXleETGs5krpY+C6YyuBB2fNScIvcsic0YgWI"
	testSKED25519MD5    = "MD5:ee:57:3e:1d:b9:45:3c:74:f7:b4:59:dc:67:b1:1d:63"

	testSKECDSAType   = "sk-ecdsa-sha2-nistp256@openssh.com"
	testSKECDSAKey    = "AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBMKtTJMYjz8NQea8rJSPuxDKNy+/Ssh5e4dRDMDfNCyVysxzMm8ehFb3xyE4hJFut827cZqVq2mxwUPa2UuADucAAAAEc3NoOg=="
	testSKECDSASHA256 = "SHA256:2fYeYjVwcBmkJmsG8x/DRwckFZF6SuuSYvGs6q0GJ1Y"
	testSKECDSAMD5    = "MD5:75:29:37:81:8e:3f:b4:f7:a8:b0:1a:a6:d0:bc:08:24"

	testED25519CertType   = "ssh-ed25519-cert-v01@openssh.com"
	testED25519CertKey    = "AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAILWjmSdS0YyZRmNaDou+5DytsUBJdVl8K4EqC15i938yAAAAIC75W1xAwqKniGVfpbgAn7HozF4SxfqJVhclDMMbVaFUAAAAAAAAAAAAAAACAAAAB2RiLWNlcnQAAAAPAAAAC2RiLmludGVybmFsAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAg/QWJ9IHht/mfNjRu6c+tTu/xb6t0VeTeuIL9UscGWfAAAABTAAAAC3NzaC1lZDI1NTE5AAAAQPmtBmZTBRcxnHng6bb538vXt+jDxBzJysNCUIHvwK2O0PlOLuAv3YjtNRke4lCN+PBlSpIYVf6CkLDu+JpdoAs="
	testED25519CertSHA256 = testED25519SHA256
	testED25519CertMD5    = testED25519MD5

	// OpenSSH `ssh-keygen -H` reference vectors.
	testHashedDB2222   = "|1|rrCJQakOKtaAP/aRczRt2Ac1SZk=|KpAGL6dLnjnqNFQsb0bROCZOQsM=" // [db.internal]:2222
	testHashedExample  = "|1|AcnfusyYIBTDyMUc5ffTj0XIVPo=|QNUNpirycByJ2odPmSyMHDlzZBE=" // example.org
	testHashedIPv4     = "|1|dLNFZjlEhvsk4ORzxiiMFcwq/tA=|kfgO6g5O7++lSWLi86EK+poYaOA=" // 192.0.2.10
	testHashedIPv62222 = "|1|1roqDFQSLGja/XLEaJ7QS4uhERM=|6bKafEGrLN33KAbif6iLLWBme6E=" // [2001:db8::1]:2222
)

func buildSyntheticWireKey(keyType string, payload []byte) string {
	tb := []byte(keyType)
	buf := make([]byte, 4+len(tb)+len(payload))
	binary.BigEndian.PutUint32(buf[:4], uint32(len(tb)))
	copy(buf[4:], tb)
	copy(buf[4+len(tb):], payload)
	return base64.StdEncoding.EncodeToString(buf)
}

func TestParseKnownHostsStandardAndKeyscan(t *testing.T) {
	input := strings.Join([]string{
		"# db.internal:2222 SSH-2.0-OpenSSH_9.6",
		"   # indented comment line",
		"",
		"   \t  ",
		"[db.internal]:2222 " + testED25519Type + " " + testED25519Key + " primary db host",
		"cvs.example.net,192.0.2.10\t" + testRSAType + "\t" + testRSAKey + "\ttab separated comment",
		"[2001:db8::1]:2222 " + testECDSA256Type + " " + testECDSA256Key,
		"@cert-authority *.internal " + testED25519Type + " " + testED25519Key + " internal CA",
		"@revoked compromised.example " + testECDSA256Type + " " + testECDSA256Key + " stolen key",
	}, "\n") + "\n"

	doc := ParseKnownHostsString("~/.ssh/known_hosts", input)
	if len(doc.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics, got %+v", doc.Diagnostics)
	}
	if len(doc.Lines) != 9 {
		t.Fatalf("expected 9 lines, got %d", len(doc.Lines))
	}

	if c, ok := doc.Lines[0].(*KnownHostsCommentLine); !ok || c.Position.Line != 1 || c.Text != "# db.internal:2222 SSH-2.0-OpenSSH_9.6" {
		t.Fatalf("line 1 unexpected: %#v", doc.Lines[0])
	}
	if c, ok := doc.Lines[1].(*KnownHostsCommentLine); !ok || c.Position.Line != 2 || c.Format.Indent != "   " || c.Text != "# indented comment line" {
		t.Fatalf("line 2 unexpected: %#v", doc.Lines[1])
	}
	if _, ok := doc.Lines[2].(*KnownHostsBlankLine); !ok {
		t.Fatalf("line 3 expected BlankLine, got %T", doc.Lines[2])
	}
	if b, ok := doc.Lines[3].(*KnownHostsBlankLine); !ok || b.Format.Indent != "   \t  " {
		t.Fatalf("line 4 expected whitespace BlankLine, got %#v", doc.Lines[3])
	}

	entries := doc.Entries()
	if len(entries) != 5 {
		t.Fatalf("expected 5 valid entries, got %d", len(entries))
	}

	// Entry 0: [db.internal]:2222
	e0 := entries[0]
	if e0.Position.File != "~/.ssh/known_hosts" || e0.Position.Line != 5 {
		t.Errorf("entry 0 pos = %+v, want ~/.ssh/known_hosts:5", e0.Position)
	}
	if e0.Marker != MarkerNone || e0.RawHosts != "[db.internal]:2222" || len(e0.Patterns) != 1 || e0.Patterns[0].Pattern != "[db.internal]:2222" {
		t.Errorf("entry 0 host/marker mismatch: %+v", e0)
	}
	if e0.KeyType != testED25519Type || e0.Comment != "primary db host" || len(e0.KeyBlob) == 0 {
		t.Errorf("entry 0 key/comment mismatch: type=%q comment=%q blobLen=%d", e0.KeyType, e0.Comment, len(e0.KeyBlob))
	}
	rawBlob, _ := base64.StdEncoding.DecodeString(testED25519Key)
	if !bytes.Equal(e0.KeyBlob, rawBlob) {
		t.Errorf("entry 0 KeyBlob does not match decoded base64")
	}

	// Entry 1: comma-separated multi-host & tabs
	e1 := entries[1]
	if e1.Position.Line != 6 || len(e1.Patterns) != 2 || e1.Patterns[0].Pattern != "cvs.example.net" || e1.Patterns[1].Pattern != "192.0.2.10" {
		t.Errorf("entry 1 patterns mismatch: %+v", e1.Patterns)
	}
	if e1.Comment != "tab separated comment" {
		t.Errorf("entry 1 comment = %q, want %q", e1.Comment, "tab separated comment")
	}

	// Entry 2: IPv6 + port without comment
	e2 := entries[2]
	if e2.Position.Line != 7 || e2.RawHosts != "[2001:db8::1]:2222" || e2.Comment != "" {
		t.Errorf("entry 2 mismatch: %+v", e2)
	}

	// Entry 3: @cert-authority
	e3 := entries[3]
	if e3.Position.Line != 8 || e3.Marker != MarkerCertAuthority || e3.RawMarker != "@cert-authority" || e3.Comment != "internal CA" {
		t.Errorf("entry 3 CA mismatch: %+v", e3)
	}

	// Entry 4: @revoked
	e4 := entries[4]
	if e4.Position.Line != 9 || e4.Marker != MarkerRevoked || e4.RawMarker != "@revoked" || e4.Comment != "stolen key" {
		t.Errorf("entry 4 revoked mismatch: %+v", e4)
	}
}

func TestParseKnownHostsDiagnosticsAndRecovery(t *testing.T) {
	input := strings.Join([]string{
		"@unknown bad.example " + testED25519Type + " " + testED25519Key,
		"@CERT-AUTHORITY upper.example " + testED25519Type + " " + testED25519Key,
		"only-host-column",
		"host-and-type " + testED25519Type,
		"@revoked",
		"a,,b " + testED25519Type + " " + testED25519Key,
		"badb64.example " + testED25519Type + " !!!not-base64!!!",
		"mismatch.example " + testRSAType + " " + testED25519Key,
		"valid.example " + testED25519Type + " " + testED25519Key + " survives errors",
	}, "\n") + "\n"

	doc := ParseKnownHostsString("/etc/ssh/ssh_known_hosts", input)

	entries := doc.Entries()
	if len(entries) != 1 || entries[0].RawHosts != "valid.example" || entries[0].Position.Line != 9 {
		t.Fatalf("expected 1 valid trailing entry at line 9, got %+v", entries)
	}
	if len(doc.AllEntries()) != 9 {
		t.Fatalf("expected 9 total entry lines retained, got %d", len(doc.AllEntries()))
	}

	wantCodes := []struct {
		line int
		code ErrorCode
	}{
		{1, ErrInvalidKnownHostsMarker},
		{2, ErrInvalidKnownHostsMarker},
		{3, ErrInvalidKnownHostsLine},
		{4, ErrInvalidKnownHostsLine},
		{5, ErrInvalidKnownHostsLine},
		{6, ErrInvalidKnownHostsHost},
		{7, ErrInvalidKnownHostsKey},
		{8, ErrKnownHostsKeyTypeMismatch},
	}

	if len(doc.Diagnostics) != len(wantCodes) {
		t.Fatalf("expected %d diagnostics, got %d: %+v", len(wantCodes), len(doc.Diagnostics), doc.Diagnostics)
	}
	for i, w := range wantCodes {
		d := doc.Diagnostics[i]
		if d.Pos.File != "/etc/ssh/ssh_known_hosts" || d.Pos.Line != w.line || d.Code != w.code || d.Severity != SeverityError {
			t.Errorf("diag[%d] = %+v, want file=/etc/ssh/ssh_known_hosts line=%d code=%s severity=error", i, d, w.line, w.code)
		}
	}

	// Verify invalid lines retain their original raw text and produce no misleading fingerprints.
	for i := range 8 {
		e := doc.AllEntries()[i]
		if !e.Invalid {
			t.Errorf("line %d expected Invalid=true", i+1)
		}
		if e.FingerprintSHA256 != "" || e.FingerprintMD5 != "" {
			t.Errorf("invalid line %d must not produce fingerprints: sha256=%q md5=%q", i+1, e.FingerprintSHA256, e.FingerprintMD5)
		}
	}
}

func TestParseKnownHostsHashedFieldValidation(t *testing.T) {
	input := strings.Join([]string{
		testHashedDB2222 + " " + testECDSA256Type + " " + testECDSA256Key,
		"|2|rrCJQakOKtaAP/aRczRt2Ac1SZk=|KpAGL6dLnjnqNFQsb0bROCZOQsM= " + testED25519Type + " " + testED25519Key,
		"|1||KpAGL6dLnjnqNFQsb0bROCZOQsM= " + testED25519Type + " " + testED25519Key,
		"|1|rrCJQakOKtaAP/aRczRt2Ac1SZk=|short== " + testED25519Type + " " + testED25519Key,
	}, "\n") + "\n"

	doc := ParseKnownHostsString("known_hosts", input)
	entries := doc.Entries()
	if len(entries) != 1 || !entries[0].IsHashed || entries[0].Hashed == nil || len(entries[0].Hashed.Salt) != 20 || len(entries[0].Hashed.Hash) != 20 {
		t.Fatalf("expected 1 valid parsed hashed entry with 20-byte salt/hash, got %+v", entries)
	}
	if len(doc.Diagnostics) != 3 {
		t.Fatalf("expected 3 diagnostics, got %+v", doc.Diagnostics)
	}
	if doc.Diagnostics[0].Code != ErrUnsupportedKnownHostsHash || doc.Diagnostics[1].Code != ErrInvalidKnownHostsHash || doc.Diagnostics[2].Code != ErrInvalidKnownHostsHash {
		t.Fatalf("unexpected diagnostic codes: %+v", doc.Diagnostics)
	}
}

func TestKnownHostsFingerprintsAndKeyTypeNormalization(t *testing.T) {
	tests := []struct {
		name       string
		keyType    string
		keyB64     string
		wantShort  string
		wantSHA256 string
		wantMD5    string
		wantCompat bool
	}{
		{"ed25519", testED25519Type, testED25519Key, "ed25519", testED25519SHA256, testED25519MD5, false},
		{"ecdsa-256", testECDSA256Type, testECDSA256Key, "ecdsa", testECDSA256SHA256, testECDSA256MD5, false},
		{"ecdsa-384", testECDSA384Type, testECDSA384Key, "ecdsa", testECDSA384SHA256, testECDSA384MD5, false},
		{"ecdsa-521", testECDSA521Type, testECDSA521Key, "ecdsa", testECDSA521SHA256, testECDSA521MD5, false},
		{"rsa", testRSAType, testRSAKey, "rsa", testRSASHA256, testRSAMD5, false},
		{"sk-ed25519", testSKED25519Type, testSKED25519Key, "sk-ed25519", testSKED25519SHA256, testSKED25519MD5, true},
		{"sk-ecdsa", testSKECDSAType, testSKECDSAKey, "sk-ecdsa", testSKECDSASHA256, testSKECDSAMD5, true},
		{"ed25519-cert", testED25519CertType, testED25519CertKey, "ed25519-cert", testED25519CertSHA256, testED25519CertMD5, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := ParseKnownHostsString("known_hosts", "example.org "+tc.keyType+" "+tc.keyB64+"\n")
			entries := doc.Entries()
			if len(entries) != 1 {
				t.Fatalf("expected 1 valid entry, got %d (diags=%+v)", len(entries), doc.Diagnostics)
			}
			e := entries[0]
			if e.KeyType != tc.keyType {
				t.Errorf("KeyType = %q, want %q", e.KeyType, tc.keyType)
			}
			if e.ShortKeyType != tc.wantShort {
				t.Errorf("ShortKeyType = %q, want %q", e.ShortKeyType, tc.wantShort)
			}
			if e.FingerprintSHA256 != tc.wantSHA256 {
				t.Errorf("FingerprintSHA256 = %q, want %q", e.FingerprintSHA256, tc.wantSHA256)
			}
			if e.FingerprintMD5 != tc.wantMD5 {
				t.Errorf("FingerprintMD5 = %q, want %q", e.FingerprintMD5, tc.wantMD5)
			}
			if e.Fingerprint("") != tc.wantSHA256 || e.Fingerprint(FingerprintSHA256) != tc.wantSHA256 || e.Fingerprint(FingerprintMD5) != tc.wantMD5 || e.Fingerprint("MD5") != tc.wantMD5 {
				t.Errorf("Fingerprint() selection mismatch for %s", tc.name)
			}

			hasCompat := false
			for _, d := range doc.Diagnostics {
				if d.Severity == SeverityError {
					t.Errorf("unexpected error diagnostic: %+v", d)
				}
				if d.Severity == SeverityCompat && d.Code == ErrCompatOpenSSHVersion && d.MinVersion == "8.2" {
					hasCompat = true
				}
			}
			if hasCompat != tc.wantCompat {
				t.Errorf("OpenSSH 8.2 compat diagnostic = %v, want %v (diags=%+v)", hasCompat, tc.wantCompat, doc.Diagnostics)
			}
		})
	}

	// Verify NormalizeKeyType for additional OpenSSH types and certificates.
	normCases := map[string]string{
		"ssh-dss":                      "dsa",
		"ssh-rsa-cert-v01@openssh.com": "rsa-cert",
		"ecdsa-sha2-nistp256-cert-v01@openssh.com":    "ecdsa-cert",
		"sk-ssh-ed25519-cert-v01@openssh.com":         "sk-ed25519-cert",
		"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": "sk-ecdsa-cert",
		"x-custom-pq@example.com":                     "x-custom-pq@example.com",
	}
	for in, want := range normCases {
		if got := NormalizeKeyType(in); got != want {
			t.Errorf("NormalizeKeyType(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKnownHostsUnknownKeyTypeCompatAndTruncatedBlobs(t *testing.T) {
	// 1. Unknown/custom key type with valid wire header + payload computes fingerprints cleanly.
	customType := "x-custom-pq@example.com"
	customKey := buildSyntheticWireKey(customType, []byte{0x00, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef})
	docCustom := ParseKnownHostsString("known_hosts", "pq.example "+customType+" "+customKey+"\n")
	if len(docCustom.Diagnostics) != 0 {
		t.Fatalf("custom key expected 0 diagnostics, got %+v", docCustom.Diagnostics)
	}
	entries := docCustom.Entries()
	if len(entries) != 1 || entries[0].ShortKeyType != customType || !strings.HasPrefix(entries[0].FingerprintSHA256, "SHA256:") || !strings.HasPrefix(entries[0].FingerprintMD5, "MD5:") {
		t.Fatalf("custom key entry unexpected: %+v", entries)
	}

	// 2. Truncated & malformed wire blobs must be rejected without misleading fingerprints.
	headerOnly := buildSyntheticWireKey("ssh-ed25519", nil)
	tooShort := base64.StdEncoding.EncodeToString([]byte{0x00, 0x00, 0x01})
	zeroLen := base64.StdEncoding.EncodeToString([]byte{0x00, 0x00, 0x00, 0x00, 0xaa})
	oversizedLen := base64.StdEncoding.EncodeToString([]byte{0x7f, 0xff, 0xff, 0xff, 's', 's', 'h'})
	truncatedCert := buildSyntheticWireKey("ssh-ed25519-cert-v01@openssh.com", []byte{0x00, 0x00, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04})

	badInput := strings.Join([]string{
		"h1.example ssh-ed25519 " + headerOnly,
		"h2.example ssh-ed25519 " + tooShort,
		"h3.example ssh-ed25519 " + zeroLen,
		"h4.example ssh-ed25519 " + oversizedLen,
		"h5.example ssh-ed25519-cert-v01@openssh.com " + truncatedCert,
	}, "\n") + "\n"

	docBad := ParseKnownHostsString("known_hosts", badInput)
	if len(docBad.Entries()) != 0 {
		t.Fatalf("expected 0 valid entries for truncated blobs, got %+v", docBad.Entries())
	}
	if len(docBad.Diagnostics) != 5 {
		t.Fatalf("expected 5 diagnostics, got %d: %+v", len(docBad.Diagnostics), docBad.Diagnostics)
	}
	for i, d := range docBad.Diagnostics {
		if d.Code != ErrInvalidKnownHostsKey || d.Pos.Line != i+1 || d.Severity != SeverityError {
			t.Errorf("diag[%d] = %+v, want invalid_known_hosts_key at line %d", i, d, i+1)
		}
		e := docBad.AllEntries()[i]
		if !e.Invalid || e.FingerprintSHA256 != "" || e.FingerprintMD5 != "" || e.Fingerprint(FingerprintSHA256) != "" {
			t.Errorf("truncated entry line %d must not expose fingerprints: %+v", i+1, e)
		}
	}
}
