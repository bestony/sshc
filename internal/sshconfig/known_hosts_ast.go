package sshconfig

import (
	"bytes"
	"strings"
)

// KnownHostsMarker represents an optional leading '@' marker on a known_hosts line.
type KnownHostsMarker string

const (
	MarkerNone          KnownHostsMarker = ""
	MarkerCertAuthority KnownHostsMarker = "@cert-authority"
	MarkerRevoked       KnownHostsMarker = "@revoked"
)

// FingerprintAlg selects the OpenSSH host key fingerprint hash algorithm.
type FingerprintAlg string

const (
	FingerprintSHA256 FingerprintAlg = "sha256"
	FingerprintMD5    FingerprintAlg = "md5"
)

// KnownHostsScope distinguishes user-level and global system known_hosts files.
type KnownHostsScope string

const (
	KnownHostsScopeUser   KnownHostsScope = "user"
	KnownHostsScopeGlobal KnownHostsScope = "global"
)

// KnownHostsDocument represents a single parsed OpenSSH known_hosts file as a lossless CST.
type KnownHostsDocument struct {
	Path        string
	Canonical   string
	HasBOM      bool
	Lines       []KnownHostsLine
	Diagnostics []Diagnostic
}

// Bytes reconstructs the exact original byte sequence of the unmodified known_hosts document,
// preserving UTF-8 BOM, line endings (LF/CRLF/mixed/missing EOF newline), indentation,
// field separators, comments, blank lines, and malformed lines.
func (d *KnownHostsDocument) Bytes() []byte {
	if d == nil {
		return nil
	}
	var buf bytes.Buffer
	if d.HasBOM {
		buf.Write(utf8BOM)
	}
	for _, line := range d.Lines {
		buf.WriteString(line.RawLine())
	}
	return buf.Bytes()
}

// Entries returns all valid host key entries in document order (excluding blank, comment, and invalid lines).
func (d *KnownHostsDocument) Entries() []*KnownHostsEntry {
	if d == nil {
		return nil
	}
	var out []*KnownHostsEntry
	for _, line := range d.Lines {
		if entry, ok := line.(*KnownHostsEntry); ok && !entry.Invalid {
			out = append(out, entry)
		}
	}
	return out
}

// AllEntries returns all host key entry lines in document order, including syntactically invalid lines.
func (d *KnownHostsDocument) AllEntries() []*KnownHostsEntry {
	if d == nil {
		return nil
	}
	var out []*KnownHostsEntry
	for _, line := range d.Lines {
		if entry, ok := line.(*KnownHostsEntry); ok {
			out = append(out, entry)
		}
	}
	return out
}

// KnownHostsLine is a single line node inside a KnownHostsDocument.
type KnownHostsLine interface {
	Pos() SourcePos
	RawFormat() RawFormat
	RawLine() string
	isKnownHostsLine()
}

// KnownHostsBlankLine represents an empty or whitespace-only line in known_hosts.
type KnownHostsBlankLine struct {
	Position SourcePos
	Format   RawFormat
}

func (b *KnownHostsBlankLine) Pos() SourcePos       { return b.Position }
func (b *KnownHostsBlankLine) RawFormat() RawFormat { return b.Format }
func (b *KnownHostsBlankLine) RawLine() string      { return b.Format.RawLine() }
func (*KnownHostsBlankLine) isKnownHostsLine()      {}

// KnownHostsCommentLine represents a comment line beginning with optional whitespace and '#'.
type KnownHostsCommentLine struct {
	Position SourcePos
	Text     string // Comment body starting with '#'
	Format   RawFormat
}

func (c *KnownHostsCommentLine) Pos() SourcePos       { return c.Position }
func (c *KnownHostsCommentLine) RawFormat() RawFormat { return c.Format }
func (c *KnownHostsCommentLine) RawLine() string      { return c.Format.RawLine() }
func (*KnownHostsCommentLine) isKnownHostsLine()      {}

// HashedHost stores the raw and decoded fields of an OpenSSH |1|<salt>|<hash> hostname entry.
type HashedHost struct {
	Version string // "1" for HMAC-SHA1
	RawSalt string // Base64 salt text
	RawHash string // Base64 hash text
	Salt    []byte // Decoded 20-byte salt
	Hash    []byte // Decoded 20-byte HMAC-SHA1 digest
}

// KnownHostsEntry represents a single host key record (or a malformed non-blank, non-comment line).
type KnownHostsEntry struct {
	Position          SourcePos
	Marker            KnownHostsMarker
	RawMarker         string
	RawHosts          string
	IsHashed          bool
	Hashed            *HashedHost
	Patterns          []HostPattern
	KeyType           string
	ShortKeyType      string
	KeyBase64         string
	KeyBlob           []byte
	FingerprintSHA256 string
	FingerprintMD5    string
	Comment           string
	Invalid           bool
	Format            RawFormat
}

func (e *KnownHostsEntry) Pos() SourcePos       { return e.Position }
func (e *KnownHostsEntry) RawFormat() RawFormat { return e.Format }
func (e *KnownHostsEntry) RawLine() string      { return e.Format.RawLine() }
func (*KnownHostsEntry) isKnownHostsLine()      {}

// Fingerprint returns the formatted host key fingerprint for the requested algorithm (defaults to SHA256).
func (e *KnownHostsEntry) Fingerprint(alg FingerprintAlg) string {
	if e == nil || e.Invalid {
		return ""
	}
	if strings.EqualFold(string(alg), string(FingerprintMD5)) {
		return e.FingerprintMD5
	}
	return e.FingerprintSHA256
}
