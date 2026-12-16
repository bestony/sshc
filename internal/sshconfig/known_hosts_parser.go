package sshconfig

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const knownHostsCertSuffix = "-cert-v01@openssh.com"

// ParseKnownHostsString parses an OpenSSH known_hosts (or ssh-keyscan) document from a string.
func ParseKnownHostsString(path, content string) *KnownHostsDocument {
	return ParseKnownHostsBytes(path, []byte(content))
}

// ParseKnownHostsBytes parses an OpenSSH known_hosts (or ssh-keyscan) document from raw bytes,
// preserving full formatting metadata for byte-for-byte round-trip reconstruction.
func ParseKnownHostsBytes(path string, data []byte) *KnownHostsDocument {
	hasBOM, rawLines := splitLines(data)
	doc := &KnownHostsDocument{
		Path:   path,
		HasBOM: hasBOM,
	}

	if hasBOM {
		doc.Diagnostics = append(doc.Diagnostics, Diagnostic{
			Severity: SeverityCompat,
			Code:     ErrCompatUTF8BOM,
			Pos:      SourcePos{File: path, Line: 1, Column: 1},
			Message:  "known_hosts file starts with UTF-8 BOM, which causes OpenSSH (including Windows OpenSSH 8.1) to fail matching the first line",
		})
	}

	for _, rl := range rawLines {
		line, diags := parseKnownHostsLine(path, rl)
		doc.Lines = append(doc.Lines, line)
		doc.Diagnostics = append(doc.Diagnostics, diags...)
	}

	return doc
}

func parseKnownHostsLine(path string, rl rawLine) (KnownHostsLine, []Diagnostic) {
	s := rl.text
	n := len(s)
	pos := SourcePos{File: path, Line: rl.lineNum}

	i := 0
	for i < n && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	indent := s[:i]
	format := RawFormat{
		Indent:     indent,
		LineEnding: rl.lineEnding,
		RawText:    rl.text,
	}

	if i == n {
		return &KnownHostsBlankLine{
			Position: pos,
			Format:   format,
		}, nil
	}

	if s[i] == '#' {
		return &KnownHostsCommentLine{
			Position: pos,
			Text:     s[i:],
			Format:   format,
		}, nil
	}

	entry := &KnownHostsEntry{
		Position: pos,
		Format:   format,
	}
	var diags []Diagnostic

	tok1, col1, idx, ok := nextKnownHostsField(s, i)
	if !ok {
		return &KnownHostsBlankLine{Position: pos, Format: format}, nil
	}

	var rawHosts string
	var hostsCol int

	if strings.HasPrefix(tok1, "@") {
		entry.RawMarker = tok1
		switch tok1 {
		case string(MarkerCertAuthority):
			entry.Marker = MarkerCertAuthority
		case string(MarkerRevoked):
			entry.Marker = MarkerRevoked
		default:
			entry.Invalid = true
			diags = append(diags, Diagnostic{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsMarker,
				Pos:      SourcePos{File: path, Line: rl.lineNum, Column: col1},
				Message:  fmt.Sprintf("invalid or unknown known_hosts marker %q (only lowercase @cert-authority and @revoked are allowed)", tok1),
			})
			return entry, diags
		}
		rawHosts, hostsCol, idx, ok = nextKnownHostsField(s, idx)
		if !ok {
			entry.Invalid = true
			diags = append(diags, Diagnostic{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsLine,
				Pos:      SourcePos{File: path, Line: rl.lineNum, Column: col1},
				Message:  "known_hosts entry missing hostnames, key type, and base64 public key",
			})
			return entry, diags
		}
	} else {
		rawHosts, hostsCol = tok1, col1
	}
	entry.RawHosts = rawHosts

	keyType, keyTypeCol, idx, ok := nextKnownHostsField(s, idx)
	if !ok {
		entry.Invalid = true
		diags = append(diags, Diagnostic{
			Severity: SeverityError,
			Code:     ErrInvalidKnownHostsLine,
			Pos:      SourcePos{File: path, Line: rl.lineNum, Column: hostsCol},
			Message:  "known_hosts entry missing key type and base64 public key",
		})
		return entry, diags
	}
	entry.KeyType = keyType

	keyBase64, keyCol, idx, ok := nextKnownHostsField(s, idx)
	if !ok {
		entry.Invalid = true
		diags = append(diags, Diagnostic{
			Severity: SeverityError,
			Code:     ErrInvalidKnownHostsLine,
			Pos:      SourcePos{File: path, Line: rl.lineNum, Column: keyTypeCol},
			Message:  "known_hosts entry missing base64 public key",
		})
		return entry, diags
	}
	entry.KeyBase64 = keyBase64

	// Preserve optional trailing comment after the base64 key column.
	for idx < n && (s[idx] == ' ' || s[idx] == '\t') {
		idx++
	}
	if idx < n {
		entry.Comment = s[idx:]
	}

	// Parse and validate host field (either single |1| hashed host or comma-separated plain patterns).
	if hostDiags := parseKnownHostsHostField(entry, path, rl.lineNum, hostsCol); len(hostDiags) > 0 {
		entry.Invalid = true
		diags = append(diags, hostDiags...)
		return entry, diags
	}

	// Decode and validate base64 SSH wire-format public key and compute fingerprints.
	keyDiags := parseKnownHostsKeyField(entry, path, rl.lineNum, keyTypeCol, keyCol)
	diags = append(diags, keyDiags...)
	return entry, diags
}

func nextKnownHostsField(s string, idx int) (field string, col int, nextIdx int, ok bool) {
	n := len(s)
	for idx < n && (s[idx] == ' ' || s[idx] == '\t') {
		idx++
	}
	if idx >= n {
		return "", 0, idx, false
	}
	start := idx
	for idx < n && s[idx] != ' ' && s[idx] != '\t' {
		idx++
	}
	return s[start:idx], start + 1, idx, true
}

func parseKnownHostsHostField(entry *KnownHostsEntry, path string, lineNum, col int) []Diagnostic {
	raw := entry.RawHosts
	pos := SourcePos{File: path, Line: lineNum, Column: col}

	if strings.HasPrefix(raw, "|") {
		entry.IsHashed = true
		parts := strings.Split(raw, "|")
		if len(parts) != 4 {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("malformed hashed known_hosts field %q (expected |1|<salt>|<hash>)", raw),
			}}
		}
		if strings.ContainsAny(raw, ",*?!") {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("hashed known_hosts field %q cannot be combined with lists, wildcards, or negation", raw),
			}}
		}
		version, rawSalt, rawHash := parts[1], parts[2], parts[3]
		if version == "" {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("malformed hashed known_hosts field %q (missing hash version)", raw),
			}}
		}
		if version != "1" {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrUnsupportedKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("unsupported known_hosts hash version %q (only |1| HMAC-SHA1 is supported)", version),
			}}
		}
		if rawSalt == "" || rawHash == "" {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("malformed hashed known_hosts field %q (empty salt or digest)", raw),
			}}
		}
		salt, err := base64.StdEncoding.DecodeString(rawSalt)
		if err != nil || len(salt) != sha1.Size {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("invalid hashed known_hosts salt in %q (must decode to %d bytes)", raw, sha1.Size),
			}}
		}
		digest, err := base64.StdEncoding.DecodeString(rawHash)
		if err != nil || len(digest) != sha1.Size {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("invalid hashed known_hosts digest in %q (must decode to %d bytes)", raw, sha1.Size),
			}}
		}
		entry.Hashed = &HashedHost{
			Version: version,
			RawSalt: rawSalt,
			RawHash: rawHash,
			Salt:    salt,
			Hash:    digest,
		}
		return nil
	}

	rawPatterns := strings.Split(raw, ",")
	patterns := make([]HostPattern, 0, len(rawPatterns))
	for _, rp := range rawPatterns {
		if rp == "" || rp == "!" {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHost,
				Pos:      pos,
				Message:  fmt.Sprintf("empty host pattern in known_hosts field %q", raw),
			}}
		}
		if strings.HasPrefix(rp, "|") || strings.HasPrefix(rp, "!|") {
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsHash,
				Pos:      pos,
				Message:  fmt.Sprintf("hashed hostname in %q cannot be combined with pattern lists or negation", raw),
			}}
		}
		patterns = append(patterns, ParseHostPattern(rp))
	}
	entry.Patterns = patterns
	return nil
}

func parseKnownHostsKeyField(entry *KnownHostsEntry, path string, lineNum, keyTypeCol, keyCol int) []Diagnostic {
	keyPos := SourcePos{File: path, Line: lineNum, Column: keyCol}
	typePos := SourcePos{File: path, Line: lineNum, Column: keyTypeCol}

	blob, err := base64.StdEncoding.DecodeString(entry.KeyBase64)
	if err != nil || len(blob) < 4 {
		entry.Invalid = true
		return []Diagnostic{{
			Severity: SeverityError,
			Code:     ErrInvalidKnownHostsKey,
			Pos:      keyPos,
			Message:  fmt.Sprintf("invalid base64 public key in known_hosts: %v", err),
		}}
	}

	wireLen := binary.BigEndian.Uint32(blob[:4])
	if wireLen == 0 || uint64(4)+uint64(wireLen) >= uint64(len(blob)) {
		entry.Invalid = true
		return []Diagnostic{{
			Severity: SeverityError,
			Code:     ErrInvalidKnownHostsKey,
			Pos:      keyPos,
			Message:  "truncated or malformed SSH wire-format public key blob",
		}}
	}

	wireType := string(blob[4 : 4+wireLen])
	if wireType != entry.KeyType {
		entry.Invalid = true
		return []Diagnostic{{
			Severity: SeverityError,
			Code:     ErrKnownHostsKeyTypeMismatch,
			Pos:      keyPos,
			Message:  fmt.Sprintf("key type mismatch: column declares %q but key blob header contains %q", entry.KeyType, wireType),
		}}
	}

	fpBlob := blob
	if plainBlob, isKnownCert, ok := extractCertPlainKeyBlob(entry.KeyType, blob); isKnownCert {
		if !ok {
			entry.Invalid = true
			return []Diagnostic{{
				Severity: SeverityError,
				Code:     ErrInvalidKnownHostsKey,
				Pos:      keyPos,
				Message:  fmt.Sprintf("truncated OpenSSH certificate blob for key type %q", entry.KeyType),
			}}
		}
		fpBlob = plainBlob
	}

	entry.KeyBlob = blob
	entry.ShortKeyType = NormalizeKeyType(entry.KeyType)

	shaSum := sha256.Sum256(fpBlob)
	entry.FingerprintSHA256 = "SHA256:" + base64.RawStdEncoding.EncodeToString(shaSum[:])

	md5Sum := md5.Sum(fpBlob)
	entry.FingerprintMD5 = formatMD5Fingerprint(md5Sum[:])

	var diags []Diagnostic
	if strings.HasPrefix(entry.KeyType, "sk-") {
		diags = append(diags, Diagnostic{
			Severity:   SeverityCompat,
			Code:       ErrCompatOpenSSHVersion,
			Pos:        typePos,
			Message:    fmt.Sprintf("FIDO security key type %q requires OpenSSH 8.2+ (not supported by Windows OpenSSH 8.1)", entry.KeyType),
			MinVersion: "8.2",
		})
	}
	return diags
}

type certKeyLayout struct {
	plainType  string
	fieldCount int
}

var certLayouts = map[string]certKeyLayout{
	"ssh-ed25519-cert-v01@openssh.com":            {plainType: "ssh-ed25519", fieldCount: 1},
	"ssh-rsa-cert-v01@openssh.com":                {plainType: "ssh-rsa", fieldCount: 2},
	"ssh-dss-cert-v01@openssh.com":                {plainType: "ssh-dss", fieldCount: 4},
	"ecdsa-sha2-nistp256-cert-v01@openssh.com":    {plainType: "ecdsa-sha2-nistp256", fieldCount: 2},
	"ecdsa-sha2-nistp384-cert-v01@openssh.com":    {plainType: "ecdsa-sha2-nistp384", fieldCount: 2},
	"ecdsa-sha2-nistp521-cert-v01@openssh.com":    {plainType: "ecdsa-sha2-nistp521", fieldCount: 2},
	"sk-ssh-ed25519-cert-v01@openssh.com":         {plainType: "sk-ssh-ed25519@openssh.com", fieldCount: 2},
	"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": {plainType: "sk-ecdsa-sha2-nistp256@openssh.com", fieldCount: 3},
}

// ExtractCertPlainKeyBlob extracts the underlying plain public key wire blob from a standard
// OpenSSH *-cert-v01@openssh.com certificate blob, matching OpenSSH sshkey_fingerprint_raw.
func ExtractCertPlainKeyBlob(keyType string, blob []byte) (plain []byte, isKnownCert bool, ok bool) {
	return extractCertPlainKeyBlob(keyType, blob)
}

// extractCertPlainKeyBlob extracts the underlying plain public key wire blob from a standard
// OpenSSH *-cert-v01@openssh.com certificate blob, matching OpenSSH sshkey_fingerprint_raw.
func extractCertPlainKeyBlob(keyType string, blob []byte) (plain []byte, isKnownCert bool, ok bool) {
	layout, exists := certLayouts[keyType]
	if !exists {
		return nil, false, false
	}

	// Field 0: cert key type string.
	_, off, valid := readSSHWireString(blob, 0)
	if !valid {
		return nil, true, false
	}
	// Field 1: nonce string.
	_, off, valid = readSSHWireString(blob, off)
	if !valid {
		return nil, true, false
	}

	ptBytes := []byte(layout.plainType)
	out := make([]byte, 4+len(ptBytes), len(blob))
	binary.BigEndian.PutUint32(out[:4], uint32(len(ptBytes)))
	copy(out[4:], ptBytes)

	for range layout.fieldCount {
		rawField, nextOff, valid := readSSHWireString(blob, off)
		if !valid {
			return nil, true, false
		}
		out = append(out, rawField...)
		off = nextOff
	}

	// A valid OpenSSH certificate must still have trailing metadata & signature bytes.
	if off >= len(blob) {
		return nil, true, false
	}
	return out, true, true
}

func readSSHWireString(buf []byte, off int) (rawField []byte, nextOff int, ok bool) {
	if off < 0 || uint64(off)+4 > uint64(len(buf)) {
		return nil, 0, false
	}
	fieldLen := binary.BigEndian.Uint32(buf[off : off+4])
	end := uint64(off) + 4 + uint64(fieldLen)
	if end > uint64(len(buf)) {
		return nil, 0, false
	}
	return buf[off:int(end)], int(end), true
}

func formatMD5Fingerprint(sum []byte) string {
	var b strings.Builder
	b.Grow(4 + len(sum)*3 - 1)
	b.WriteString("MD5:")
	hexBuf := make([]byte, 2)
	for i, v := range sum {
		if i > 0 {
			b.WriteByte(':')
		}
		hex.Encode(hexBuf, []byte{v})
		b.Write(hexBuf)
	}
	return b.String()
}

// NormalizeKeyType returns a concise display label for well-known OpenSSH key and certificate types,
// falling back to keyType verbatim for unknown or custom algorithms.
func NormalizeKeyType(keyType string) string {
	if strings.HasSuffix(keyType, knownHostsCertSuffix) {
		base := strings.TrimSuffix(keyType, knownHostsCertSuffix)
		if short, ok := shortBaseKeyType(base); ok {
			return short + "-cert"
		}
		return keyType
	}
	if short, ok := shortBaseKeyType(keyType); ok {
		return short
	}
	return keyType
}

func shortBaseKeyType(base string) (string, bool) {
	switch base {
	case "ssh-ed25519":
		return "ed25519", true
	case "ssh-rsa":
		return "rsa", true
	case "ssh-dss":
		return "dsa", true
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		return "ecdsa", true
	case "sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519":
		return "sk-ed25519", true
	case "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256":
		return "sk-ecdsa", true
	default:
		return "", false
	}
}
