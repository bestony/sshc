package sshconfig

import (
	"bytes"
	"testing"
)

func TestKnownHostsRoundTripLossless(t *testing.T) {
	// Mix UTF-8 BOM, CRLF & LF line endings, missing EOF newline, mixed spaces & tabs,
	// indented comments, blank lines, valid entries (plain, multi-host, CA, revoked, hashed),
	// trailing whitespace, and syntactically invalid lines.
	input := append([]byte(nil), utf8BOM...)
	input = append(input, []byte(
		"[db.internal]:2222 "+testED25519Type+" "+testED25519Key+" db primary\r\n"+
			"  \t # indented comment with LF\n"+
			"\r\n"+
			"   \t \n"+
			"h1.example,h2.example\t \t"+testECDSA256Type+"\t"+testECDSA256Key+"   \r\n"+
			testHashedDB2222+" "+testECDSA256Type+" "+testECDSA256Key+"\n"+
			"@unknown broken line without enough fields\r\n"+
			"@revoked revoked.example "+testRSAType+" "+testRSAKey+" no trailing newline")...)

	doc := ParseKnownHostsBytes(`C:\Users\alice\.ssh\known_hosts`, input)
	if !doc.HasBOM {
		t.Fatalf("expected HasBOM = true")
	}

	got := doc.Bytes()
	if !bytes.Equal(got, input) {
		t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", got, input)
	}
}

func TestKnownHostsUTF8BOMDetectionAndCompatDiagnostic(t *testing.T) {
	tests := []struct {
		name      string
		input     []byte
		wantBOM   bool
		wantFirst string
	}{
		{
			name:      "with BOM and CRLF",
			input:     append(append([]byte(nil), utf8BOM...), []byte("[db.internal]:2222 "+testED25519Type+" "+testED25519Key+"\r\n")...),
			wantBOM:   true,
			wantFirst: "[db.internal]:2222",
		},
		{
			name:      "with BOM and LF",
			input:     append(append([]byte(nil), utf8BOM...), []byte("example.org "+testED25519Type+" "+testED25519Key+"\n")...),
			wantBOM:   true,
			wantFirst: "example.org",
		},
		{
			name:      "without BOM",
			input:     []byte("example.org " + testED25519Type + " " + testED25519Key + "\n"),
			wantBOM:   false,
			wantFirst: "example.org",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := ParseKnownHostsBytes("known_hosts", tc.input)
			if doc.HasBOM != tc.wantBOM {
				t.Fatalf("HasBOM = %v, want %v", doc.HasBOM, tc.wantBOM)
			}
			if !bytes.Equal(doc.Bytes(), tc.input) {
				t.Fatalf("Bytes() mismatch:\ngot:  %q\nwant: %q", doc.Bytes(), tc.input)
			}

			entries := doc.Entries()
			if len(entries) != 1 || entries[0].RawHosts != tc.wantFirst || entries[0].Position.Line != 1 {
				t.Fatalf("first entry = %+v, want RawHosts=%q at line 1", entries, tc.wantFirst)
			}

			hasBOMDiag := false
			for _, d := range doc.Diagnostics {
				if d.Code == ErrCompatUTF8BOM && d.Severity == SeverityCompat && d.Pos.Line == 1 {
					hasBOMDiag = true
				}
			}
			if hasBOMDiag != tc.wantBOM {
				t.Fatalf("hasBOMDiag = %v, want %v (diagnostics=%+v)", hasBOMDiag, tc.wantBOM, doc.Diagnostics)
			}
		})
	}
}
