package sshconfig

import (
	"strings"
	"testing"
)

func TestFormatKnownHostTarget(t *testing.T) {
	tests := []struct {
		host string
		port string
		want string
	}{
		{"example.org", "", "example.org"},
		{"Example.ORG", "22", "example.org"},
		{"DB.Internal", "2222", "[db.internal]:2222"},
		{"192.0.2.10", "22", "192.0.2.10"},
		{"192.0.2.10", "2222", "[192.0.2.10]:2222"},
		{"2001:DB8::1", "22", "2001:db8::1"},
		{"2001:DB8::1", "2222", "[2001:db8::1]:2222"},
		{"[2001:db8::1]", "2222", "[2001:db8::1]:2222"},
		{"[2001:db8::1]", "22", "2001:db8::1"},
		{"", "2222", ""},
	}
	for _, tc := range tests {
		if got := FormatKnownHostTarget(tc.host, tc.port); got != tc.want {
			t.Errorf("FormatKnownHostTarget(%q, %q) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}
}

func TestKnownHostsMatchPlainPortIPv6AndWildcards(t *testing.T) {
	input := strings.Join([]string{
		"[DB.Internal]:2222 " + testED25519Type + " " + testED25519Key,
		"Example.ORG,192.0.2.10 " + testRSAType + " " + testRSAKey,
		"[2001:DB8::1]:2222 " + testECDSA256Type + " " + testECDSA256Key,
		"@cert-authority *.internal,[db-?.internal]:2222 " + testED25519Type + " " + testED25519Key,
		"@revoked [db.internal]:2222 " + testECDSA256Type + " " + testECDSA256Key,
	}, "\n") + "\n"

	doc := ParseKnownHostsString("~/.ssh/known_hosts", input)

	// 1. db.internal:2222 matches line 1 (plain case-insensitive) and line 5 (@revoked)
	m1 := doc.MatchHost("db.internal", "2222")
	if len(m1) != 2 {
		t.Fatalf("db.internal:2222 matches = %d (%+v), want 2", len(m1), m1)
	}
	if m1[0].Line != 1 || m1[0].File != "~/.ssh/known_hosts" || m1[0].MatchedTarget != "[db.internal]:2222" || m1[0].MatchedPattern != "[DB.Internal]:2222" || m1[0].Marker != MarkerNone || m1[0].IsHashed {
		t.Errorf("match[0] unexpected: %+v", m1[0])
	}
	if m1[1].Line != 5 || m1[1].Marker != MarkerRevoked {
		t.Errorf("match[1] unexpected: %+v", m1[1])
	}

	// 2. db-1.internal:2222 matches wildcard [db-?.internal]:2222 on line 4 (@cert-authority)
	m2 := doc.MatchHost("DB-1.Internal", "2222")
	if len(m2) != 1 || m2[0].Line != 4 || m2[0].Marker != MarkerCertAuthority || m2[0].MatchedPattern != "[db-?.internal]:2222" {
		t.Fatalf("DB-1.Internal:2222 matches unexpected: %+v", m2)
	}

	// 3. example.org port 22 matches line 2 (comma-separated, case-insensitive)
	m3 := doc.MatchHost("example.org", "22")
	if len(m3) != 1 || m3[0].Line != 2 || m3[0].MatchedPattern != "Example.ORG" {
		t.Fatalf("example.org:22 matches unexpected: %+v", m3)
	}

	// 4. IPv6 2001:db8::1 port 2222 matches line 3
	m4 := doc.MatchHost("2001:db8::1", "2222")
	if len(m4) != 1 || m4[0].Line != 3 || m4[0].MatchedTarget != "[2001:db8::1]:2222" {
		t.Fatalf("2001:db8::1:2222 matches unexpected: %+v", m4)
	}

	// 5. Optional caller-supplied IP address matches alongside hostname without duplicating same line
	m5 := doc.MatchHost("unlisted.example", "22", KnownHostsMatchOptions{Addresses: []string{"192.0.2.10"}})
	if len(m5) != 1 || m5[0].Line != 2 || m5[0].MatchedTarget != "192.0.2.10" || m5[0].MatchedPattern != "192.0.2.10" {
		t.Fatalf("IP fallback match unexpected: %+v", m5)
	}
	m5Dedup := doc.MatchHost("example.org", "22", KnownHostsMatchOptions{Addresses: []string{"192.0.2.10"}})
	if len(m5Dedup) != 1 || m5Dedup[0].Line != 2 {
		t.Fatalf("expected deduplicated single match for line 2, got %+v", m5Dedup)
	}
}

func TestKnownHostsMatchNegationAndPortStrictness(t *testing.T) {
	input := strings.Join([]string{
		"*.internal,!db.internal " + testED25519Type + " " + testED25519Key,
		"!db.internal " + testED25519Type + " " + testED25519Key,
		"[db.internal]:22 " + testED25519Type + " " + testED25519Key,
		"db.internal " + testED25519Type + " " + testED25519Key,
	}, "\n") + "\n"

	doc := ParseKnownHostsString("known_hosts", input)

	// 1. Negated veto: *.internal,!db.internal excludes db.internal (port 22),
	//    negated-only !db.internal never matches,
	//    [db.internal]:22 does NOT match port 22 target "db.internal",
	//    only line 4 ("db.internal") matches.
	mDB22 := doc.MatchHost("db.internal", "22")
	if len(mDB22) != 1 || mDB22[0].Line != 4 {
		t.Fatalf("db.internal:22 matches = %+v, want only line 4", mDB22)
	}

	// 2. api.internal port 22 matches line 1 (*.internal,!db.internal), NOT negated-only line 2.
	mAPI22 := doc.MatchHost("api.internal", "22")
	if len(mAPI22) != 1 || mAPI22[0].Line != 1 {
		t.Fatalf("api.internal:22 matches = %+v, want only line 1", mAPI22)
	}

	// 3. Case-insensitive negation: DB.INTERNAL is also excluded by !db.internal.
	mDBUpper := doc.MatchHost("DB.INTERNAL", "22")
	if len(mDBUpper) != 1 || mDBUpper[0].Line != 4 {
		t.Fatalf("DB.INTERNAL:22 matches = %+v, want only line 4", mDBUpper)
	}

	// 4. Non-22 port db.internal:2222 does NOT match bare db.internal or [db.internal]:22.
	mDB2222 := doc.MatchHost("db.internal", "2222")
	if len(mDB2222) != 0 {
		t.Fatalf("db.internal:2222 expected 0 matches, got %+v", mDB2222)
	}
}

func TestKnownHostsMatchHashedHMACSHA1(t *testing.T) {
	input := strings.Join([]string{
		"[db.internal]:2222 " + testED25519Type + " " + testED25519Key,
		testHashedDB2222 + " " + testECDSA256Type + " " + testECDSA256Key,
		testHashedExample + " " + testED25519Type + " " + testED25519Key,
		testHashedIPv4 + " " + testED25519Type + " " + testED25519Key,
		testHashedIPv62222 + " " + testED25519Type + " " + testED25519Key,
	}, "\n") + "\n"

	doc := ParseKnownHostsString("~/.ssh/known_hosts", input)
	if len(doc.Diagnostics) != 0 {
		t.Fatalf("expected 0 diagnostics for valid hashed entries, got %+v", doc.Diagnostics)
	}

	// Uppercase query DB.Internal:2222 matches both line 1 (plain) and line 2 (hashed).
	mDB := doc.MatchHost("DB.Internal", "2222")
	if len(mDB) != 2 {
		t.Fatalf("DB.Internal:2222 matches = %d (%+v), want 2", len(mDB), mDB)
	}
	if mDB[0].Line != 1 || mDB[0].IsHashed {
		t.Errorf("match[0] expected plain line 1, got %+v", mDB[0])
	}
	if mDB[1].Line != 2 || !mDB[1].IsHashed || mDB[1].MatchedPattern != "" || mDB[1].MatchedTarget != "[db.internal]:2222" {
		t.Errorf("match[1] expected hashed line 2, got %+v", mDB[1])
	}

	// Plain hostname hashed (uppercase query)
	mEx := doc.MatchHost("EXAMPLE.ORG", "22")
	if len(mEx) != 1 || mEx[0].Line != 3 || !mEx[0].IsHashed {
		t.Fatalf("EXAMPLE.ORG:22 expected hashed line 3, got %+v", mEx)
	}

	// IPv4 hashed
	mIPv4 := doc.MatchHost("192.0.2.10", "22")
	if len(mIPv4) != 1 || mIPv4[0].Line != 4 || !mIPv4[0].IsHashed {
		t.Fatalf("192.0.2.10:22 expected hashed line 4, got %+v", mIPv4)
	}

	// IPv6 non-22 port hashed
	mIPv6 := doc.MatchHost("2001:DB8::1", "2222")
	if len(mIPv6) != 1 || mIPv6[0].Line != 5 || !mIPv6[0].IsHashed {
		t.Fatalf("2001:DB8::1:2222 expected hashed line 5, got %+v", mIPv6)
	}

	// Non-matching host & wrong port must not match
	if got := doc.MatchHost("db.internal", "22"); len(got) != 0 {
		t.Errorf("db.internal:22 expected 0 matches, got %+v", got)
	}
	if got := doc.MatchHost("other.example", "22"); len(got) != 0 {
		t.Errorf("other.example:22 expected 0 matches, got %+v", got)
	}
}

func TestKnownHostsInvalidHashedEntriesNeverMatch(t *testing.T) {
	input := strings.Join([]string{
		"|2|rrCJQakOKtaAP/aRczRt2Ac1SZk=|KpAGL6dLnjnqNFQsb0bROCZOQsM= " + testED25519Type + " " + testED25519Key,
		"|1|rrCJQakOKtaAP/aRczRt2Ac1SZk= " + testED25519Type + " " + testED25519Key,
		"|1|not-valid-b64!|KpAGL6dLnjnqNFQsb0bROCZOQsM= " + testED25519Type + " " + testED25519Key,
		"|1|AAAA|BBBB " + testED25519Type + " " + testED25519Key,
		testHashedDB2222 + ",db.internal " + testED25519Type + " " + testED25519Key,
		"!" + testHashedDB2222 + ",* " + testED25519Type + " " + testED25519Key,
		"db.internal," + testHashedDB2222 + " " + testED25519Type + " " + testED25519Key,
		testHashedDB2222 + "* " + testED25519Type + " " + testED25519Key,
		"survivor.example " + testED25519Type + " " + testED25519Key,
	}, "\n") + "\n"

	doc := ParseKnownHostsString("known_hosts", input)

	if got := doc.MatchHost("db.internal", "2222"); len(got) != 0 {
		t.Fatalf("invalid hashed entries must not match db.internal:2222, got %+v", got)
	}
	if got := doc.MatchHost("db.internal", "22"); len(got) != 0 {
		t.Fatalf("invalid mixed hashed entries must not match db.internal:22, got %+v", got)
	}

	// Trailing valid line must still parse and match.
	mSurv := doc.MatchHost("survivor.example", "22")
	if len(mSurv) != 1 || mSurv[0].Line != 9 {
		t.Fatalf("expected survivor.example at line 9 to match, got %+v", mSurv)
	}

	wantCodes := []struct {
		line int
		code ErrorCode
	}{
		{1, ErrUnsupportedKnownHostsHash},
		{2, ErrInvalidKnownHostsHash},
		{3, ErrInvalidKnownHostsHash},
		{4, ErrInvalidKnownHostsHash},
		{5, ErrInvalidKnownHostsHash},
		{6, ErrInvalidKnownHostsHash},
		{7, ErrInvalidKnownHostsHash},
		{8, ErrInvalidKnownHostsHash},
	}
	if len(doc.Diagnostics) != len(wantCodes) {
		t.Fatalf("expected %d diagnostics, got %d: %+v", len(wantCodes), len(doc.Diagnostics), doc.Diagnostics)
	}
	for i, w := range wantCodes {
		d := doc.Diagnostics[i]
		if d.Pos.Line != w.line || d.Code != w.code || d.Severity != SeverityError {
			t.Errorf("diag[%d] = %+v, want line=%d code=%s", i, d, w.line, w.code)
		}
	}
}
