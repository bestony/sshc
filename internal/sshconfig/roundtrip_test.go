package sshconfig

import (
	"bytes"
	"testing"
)

func TestLosslessRoundTripBytes(t *testing.T) {
	cases := []struct {
		name  string
		input []byte
	}{
		{
			name:  "empty file",
			input: []byte{},
		},
		{
			name:  "bom only",
			input: []byte{0xEF, 0xBB, 0xBF},
		},
		{
			name: "bom mixed crlf lf no trailing newline tabs equals quotes comments unknown and errors",
			input: append([]byte{0xEF, 0xBB, 0xBF}, []byte(
				"# top comment with trailing spaces   \r\n"+
					"  \t  \n"+
					"User   =   globaluser   # inline comment\r\n"+
					"Host usdevbox\n"+
					"\tUser root\r\n"+
					"        HostName\t170.106.116.76  \n"+
					"  CustomUnknownOpt = \"value with spaces\"  # keep unknown\r\n"+
					"  IdentityFile \"~/.ssh/unterminated\n"+
					"Host gitea-lan   # inline on host\r\n"+
					"\tPort=2222\n"+
					"  ProxyCommand ssh -W %h:%p homelab # keep hash\r\n"+
					"  HostKeyAlias gitea-lan")...), // intentionally no trailing newline
		},
		{
			name: "pure crlf windows config",
			input: []byte("Host winbox\r\n" +
				"    HostName 192.168.1.50\r\n" +
				"    IdentityFile C:\\Users\\alice\\.ssh\\id_ed25519\r\n"),
		},
		{
			name:  "trailing blank lines preserved",
			input: []byte("Host foo\n  User bar\n\n  \t\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := ParseBytes("config", tc.input)
			got := doc.Bytes()
			if !bytes.Equal(got, tc.input) {
				t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", got, tc.input)
			}
		})
	}
}

func TestUTF8BOMDetectionAndCompatWarning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		input  []byte
		hasBOM bool
	}{
		{
			name:   "with bom lf",
			input:  append([]byte{0xEF, 0xBB, 0xBF}, []byte("Host usdevbox\n  User root\n")...),
			hasBOM: true,
		},
		{
			name:   "with bom crlf",
			input:  append([]byte{0xEF, 0xBB, 0xBF}, []byte("Host usdevbox\r\n  User root\r\n")...),
			hasBOM: true,
		},
		{
			name:   "without bom",
			input:  []byte("Host usdevbox\n  User root\n"),
			hasBOM: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := ParseBytes("~/.ssh/config", tc.input)
			if doc.HasBOM != tc.hasBOM {
				t.Fatalf("HasBOM = %v, want %v", doc.HasBOM, tc.hasBOM)
			}
			if !bytes.Equal(doc.Bytes(), tc.input) {
				t.Fatalf("Bytes() mismatch for %s", tc.name)
			}
			if len(doc.Sections) != 1 || doc.Sections[0].Kind != SectionHost || doc.Sections[0].Header.CanonicalKey != "Host" {
				t.Fatalf("first line Host was not parsed cleanly: %+v", doc.Sections)
			}
			if doc.Sections[0].Patterns[0].Pattern != "usdevbox" {
				t.Fatalf("Host pattern = %q, want usdevbox", doc.Sections[0].Patterns[0].Pattern)
			}

			foundBOMDiag := false
			for _, d := range doc.Diagnostics {
				if d.Code == ErrCompatUTF8BOM && d.Severity == SeverityCompat && d.Pos.Line == 1 && d.Pos.Column == 1 {
					foundBOMDiag = true
				}
			}
			if foundBOMDiag != tc.hasBOM {
				t.Errorf("found compat_utf8_bom = %v, want %v (diags: %+v)", foundBOMDiag, tc.hasBOM, doc.Diagnostics)
			}
		})
	}
}
