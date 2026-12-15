package sshconfig

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

func makeTestHashedHost(saltSeed byte, target string) string {
	salt := make([]byte, sha1.Size)
	for i := range salt {
		salt[i] = saltSeed + byte(i*7+3)
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(strings.ToLower(target)))
	digest := mac.Sum(nil)
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(digest)
}

func TestKnownHostsLargeScaleRegression(t *testing.T) {
	var buf bytes.Buffer
	buf.Write(utf8BOM)

	lineNum := 0
	writeLine := func(text, ending string) int {
		lineNum++
		buf.WriteString(text)
		buf.WriteString(ending)
		return lineNum
	}

	// Header comments and blank lines with mixed line endings.
	writeLine("# Large-scale synthetic known_hosts regression corpus", "\r\n")
	writeLine("   # indented comment", "\n")
	writeLine("", "\r\n")
	writeLine(" \t ", "\n")

	expectedValid := 0
	var targetPlainLine, targetHashedLine, targetIPv6HashedLine, targetCALine, targetRevokedLine int

	// 1. 400 plain/multi-host/port/IPv4/IPv6 entries cycling through all key types and line endings.
	keyRing := []struct {
		keyType string
		keyB64  string
	}{
		{testED25519Type, testED25519Key},
		{testECDSA256Type, testECDSA256Key},
		{testECDSA384Type, testECDSA384Key},
		{testECDSA521Type, testECDSA521Key},
		{testRSAType, testRSAKey},
		{testSKED25519Type, testSKED25519Key},
		{testSKECDSAType, testSKECDSAKey},
		{testED25519CertType, testED25519CertKey},
	}

	for i := range 400 {
		kr := keyRing[i%len(keyRing)]
		ending := "\n"
		sep := " "
		if i%2 == 0 {
			ending = "\r\n"
		}
		if i%3 == 0 {
			sep = "\t"
		}
		hostField := fmt.Sprintf("App-%03d.Internal,10.20.%d.%d", i, i/256, i%256)
		if i == 137 {
			hostField = "[DB-Main.Internal]:2222,10.20.0.137"
		}
		ln := writeLine(fmt.Sprintf("%s%s%s%s%s entry #%d", hostField, sep, kr.keyType, sep, kr.keyB64, i), ending)
		if i == 137 {
			targetPlainLine = ln
		}
		expectedValid++
	}

	// 2. 450 synthetic |1| HMAC-SHA1 hashed entries (plain hosts, non-22 ports, IPv4, IPv6).
	for i := range 450 {
		kr := keyRing[i%5]
		ending := "\n"
		if i%5 == 0 {
			ending = "\r\n"
		}
		var target string
		switch i % 4 {
		case 0:
			target = fmt.Sprintf("hashed-%03d.example.net", i)
		case 1:
			target = fmt.Sprintf("[db-%03d.internal]:2222", i)
		case 2:
			target = fmt.Sprintf("198.51.100.%d", i%255)
		default:
			target = fmt.Sprintf("[2001:db8::%x]:2222", i+1)
		}
		if i == 201 {
			target = "[db-main.internal]:2222"
		}
		if i == 303 {
			target = "[2001:db8::cafe]:2222"
		}
		hashed := makeTestHashedHost(byte(i%251), target)
		ln := writeLine(hashed+" "+kr.keyType+" "+kr.keyB64, ending)
		if i == 201 {
			targetHashedLine = ln
		}
		if i == 303 {
			targetIPv6HashedLine = ln
		}
		expectedValid++
	}

	// 3. Wildcard, negation, CA, revoked, and custom valid key entries.
	targetCALine = writeLine("@cert-authority *.internal,[*.internal]:2222 "+testED25519Type+" "+testED25519Key+" org CA", "\n")
	expectedValid++
	targetRevokedLine = writeLine("@revoked [db-main.internal]:2222 "+testECDSA256Type+" "+testECDSA256Key+" rotated key", "\r\n")
	expectedValid++
	writeLine("*.deny.internal,!blocked.deny.internal "+testED25519Type+" "+testED25519Key, "\n")
	expectedValid++
	writeLine("!negated-only.internal "+testED25519Type+" "+testED25519Key, "\n")
	expectedValid++
	customKey := buildSyntheticWireKey("x-custom-mlkem@example.test", []byte{0x01, 0x02, 0x03, 0x04})
	writeLine("pq.internal x-custom-mlkem@example.test "+customKey, "\n")
	expectedValid++

	// 4. Deliberate malformed lines interspersed at the tail (plus final line with NO trailing newline).
	writeLine("@unknown bad-marker.internal "+testED25519Type+" "+testED25519Key, "\n")
	writeLine("missing-key-column "+testED25519Type, "\r\n")
	writeLine("|2|rrCJQakOKtaAP/aRczRt2Ac1SZk=|KpAGL6dLnjnqNFQsb0bROCZOQsM= "+testED25519Type+" "+testED25519Key, "\n")
	writeLine(testHashedDB2222+",db-main.internal "+testED25519Type+" "+testED25519Key, "\n")
	writeLine("bad-b64.internal "+testED25519Type+" not@valid@base64", "\r\n")
	writeLine("mismatch.internal "+testRSAType+" "+testED25519Key, "\n")
	// Final valid line with NO trailing newline (EOF without LF/CRLF).
	finalLine := writeLine("eof-host.internal "+testED25519Type+" "+testED25519Key+" last line no newline", "")
	expectedValid++

	raw := buf.Bytes()
	doc := ParseKnownHostsBytes("~/.ssh/known_hosts", raw)

	// 1. Exact byte-for-byte lossless round-trip across >860 lines with BOM + mixed CRLF/LF + EOF without newline.
	if !bytes.Equal(doc.Bytes(), raw) {
		t.Fatalf("large-scale round-trip bytes mismatch (len got=%d want=%d)", len(doc.Bytes()), len(raw))
	}
	if !doc.HasBOM {
		t.Fatalf("expected HasBOM = true")
	}
	if len(doc.Lines) != finalLine {
		t.Fatalf("len(doc.Lines) = %d, want %d", len(doc.Lines), finalLine)
	}
	if got := len(doc.Entries()); got != expectedValid {
		t.Fatalf("valid entry count = %d, want %d", got, expectedValid)
	}

	// 2. Verify error diagnostics count (exactly 6 malformed lines) + BOM compat + sk-* OpenSSH 8.2 compat warnings.
	errCount := 0
	bomCount := 0
	compat82Count := 0
	for _, d := range doc.Diagnostics {
		switch {
		case d.Severity == SeverityError:
			errCount++
		case d.Code == ErrCompatUTF8BOM:
			bomCount++
		case d.Code == ErrCompatOpenSSHVersion && d.MinVersion == "8.2":
			compat82Count++
		}
	}
	if errCount != 6 || bomCount != 1 || compat82Count != 100 {
		t.Fatalf("diagnostic counts unexpected: errors=%d (want 6), bom=%d (want 1), compat82=%d (want 100)", errCount, bomCount, compat82Count)
	}

	// 3. Query [DB-Main.Internal]:2222 (mixed case) -> hits plain, hashed, CA, and revoked at exact line numbers.
	matches := doc.MatchHost("db-main.internal", "2222")
	if len(matches) != 4 {
		t.Fatalf("db-main.internal:2222 matches = %d (%+v), want 4", len(matches), matches)
	}
	if matches[0].Line != targetPlainLine || matches[0].IsHashed {
		t.Errorf("match[0] = %+v, want plain line %d", matches[0], targetPlainLine)
	}
	if matches[1].Line != targetHashedLine || !matches[1].IsHashed {
		t.Errorf("match[1] = %+v, want hashed line %d", matches[1], targetHashedLine)
	}
	if matches[2].Line != targetCALine || matches[2].Marker != MarkerCertAuthority {
		t.Errorf("match[2] = %+v, want CA line %d", matches[2], targetCALine)
	}
	if matches[3].Line != targetRevokedLine || matches[3].Marker != MarkerRevoked {
		t.Errorf("match[3] = %+v, want revoked line %d", matches[3], targetRevokedLine)
	}

	// 4. Query hashed IPv6 non-22 port.
	mIPv6 := doc.MatchHost("2001:DB8::CAFE", "2222")
	if len(mIPv6) != 1 || mIPv6[0].Line != targetIPv6HashedLine || !mIPv6[0].IsHashed {
		t.Fatalf("hashed IPv6 match = %+v, want line %d", mIPv6, targetIPv6HashedLine)
	}

	// 5. Verify negation veto excludes blocked.deny.internal while allowing ok.deny.internal (both also match *.internal CA).
	mBlocked := doc.MatchHost("blocked.deny.internal", "22")
	if len(mBlocked) != 1 || mBlocked[0].Line != targetCALine {
		t.Fatalf("blocked.deny.internal should match only CA line %d, got %+v", targetCALine, mBlocked)
	}
	mAllowed := doc.MatchHost("ok.deny.internal", "22")
	if len(mAllowed) != 2 {
		t.Fatalf("ok.deny.internal should match CA + wildcard line, got %+v", mAllowed)
	}

	// 6. Verify final EOF-without-newline line parses and matches cleanly.
	mEOF := doc.MatchHost("eof-host.internal", "22")
	if len(mEOF) != 2 || mEOF[1].Line != finalLine || mEOF[1].Entry.Comment != "last line no newline" {
		t.Fatalf("eof-host.internal matches = %+v, want line %d", mEOF, finalLine)
	}
}
