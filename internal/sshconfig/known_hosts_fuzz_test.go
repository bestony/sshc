package sshconfig

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzParseKnownHostsBytes(f *testing.F) {
	seeds := [][]byte{
		{},
		utf8BOM,
		[]byte("\n\r\n  \t \n# comment\r\n"),
		[]byte("[db.internal]:2222 " + testED25519Type + " " + testED25519Key + " db primary\n"),
		[]byte(testHashedDB2222 + " " + testECDSA256Type + " " + testECDSA256Key + "\r\n"),
		append(append([]byte(nil), utf8BOM...), []byte("@cert-authority *.internal "+testED25519Type+" "+testED25519Key+"\r\n")...),
		[]byte("@revoked example.org,192.0.2.10 " + testRSAType + " " + testRSAKey + " revoked\n"),
		[]byte("cert.example " + testED25519CertType + " " + testED25519CertKey),
		[]byte("sk.example " + testSKED25519Type + " " + testSKED25519Key + "\n"),
		[]byte("*.internal,!db.internal " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte("@unknown bad.example " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte("@CERT-AUTHORITY bad.example " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte("|2|rrCJQakOKtaAP/aRczRt2Ac1SZk=|KpAGL6dLnjnqNFQsb0bROCZOQsM= " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte("|1|short|short " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte(testHashedDB2222 + ",plain.example " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte("!" + testHashedDB2222 + ",* " + testED25519Type + " " + testED25519Key + "\n"),
		[]byte("trunc.example ssh-ed25519 f////3NzaA==\n"),
		[]byte("mismatch.example ssh-rsa " + testED25519Key + "\n"),
		[]byte("# 127.0.0.1:2222 SSH-2.0-OpenSSH_9.6\n[127.0.0.1]:2222 " + testED25519Type + " " + testED25519Key + "\n"),
		{0x00, 0xff, 0xfe, '|', '1', '|', ' ', '@', '\r', '\n', 'a', ' ', 'b', ' ', 'c'},
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		doc := ParseKnownHostsBytes("fuzz_known_hosts", data)

		// Invariant 1: lossless byte-for-byte round-trip for every arbitrary byte input.
		if got := doc.Bytes(); !bytes.Equal(got, data) {
			t.Fatalf("lossless round-trip violated:\ninput: %x\ngot:   %x", data, got)
		}

		// Invariant 2: sequential 1-based line numbers and entry structural invariants.
		for idx, line := range doc.Lines {
			if line.Pos().Line != idx+1 {
				t.Fatalf("line %d reported 1-based line %d", idx+1, line.Pos().Line)
			}
			entry, ok := line.(*KnownHostsEntry)
			if !ok {
				continue
			}
			if entry.Invalid {
				if entry.FingerprintSHA256 != "" || entry.FingerprintMD5 != "" || entry.Fingerprint(FingerprintSHA256) != "" || entry.Fingerprint(FingerprintMD5) != "" {
					t.Fatalf("invalid entry produced non-empty fingerprint: %+v", entry)
				}
				if _, hit := entry.MatchTarget("example.org"); hit {
					t.Fatalf("invalid entry must never match: %+v", entry)
				}
				continue
			}

			if !strings.HasPrefix(entry.FingerprintSHA256, "SHA256:") || !strings.HasPrefix(entry.FingerprintMD5, "MD5:") {
				t.Fatalf("valid entry missing formatted fingerprints: %+v", entry)
			}
			if entry.KeyType == "" || entry.ShortKeyType == "" || len(entry.KeyBlob) == 0 {
				t.Fatalf("valid entry missing key metadata: %+v", entry)
			}
			if entry.IsHashed {
				if entry.Hashed == nil || entry.Hashed.Version != "1" || len(entry.Hashed.Salt) != 20 || len(entry.Hashed.Hash) != 20 {
					t.Fatalf("valid hashed entry has incomplete HashedHost: %+v", entry.Hashed)
				}
			} else if len(entry.Patterns) == 0 {
				t.Fatalf("valid non-hashed entry has empty Patterns: %+v", entry)
			}
		}

		// Invariant 3: matching arbitrary parsed documents never panics.
		_ = doc.MatchHost("db.internal", "2222")
		_ = doc.MatchHost("example.org", "22", KnownHostsMatchOptions{Addresses: []string{"192.0.2.10", "2001:db8::1"}})
	})
}
