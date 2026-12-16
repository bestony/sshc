package sshkey

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// PublicKeyInfo holds a validated single-line OpenSSH public key and its fingerprints.
type PublicKeyInfo struct {
	Path              string
	Line              string
	KeyType           string
	ShortKeyType      string
	Bits              int
	KeyBase64         string
	KeyBlob           []byte
	FingerprintSHA256 string
	FingerprintMD5    string
	Comment           string
}

// ParsePublicKeyFile reads and validates a single OpenSSH public key (.pub) file,
// rejecting private keys, empty/multi-key files, and malformed wire blobs.
func ParsePublicKeyFile(path string) (*PublicKeyInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &Error{Code: "key_not_found", Detail: path, Err: err}
		}
		if errors.Is(err, fs.ErrPermission) {
			return nil, &Error{Code: "read_failed", Detail: path, Err: err}
		}
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("%s: %v", path, err), Err: err}
	}
	info, err := ParsePublicKeyBytes(path, data)
	if err != nil {
		return nil, err
	}
	info.Path = path
	return info, nil
}

// ParsePublicKeyBytes parses and validates a single-line OpenSSH public key payload.
func ParsePublicKeyBytes(path string, data []byte) (*PublicKeyInfo, error) {
	cleaned := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if bytes.ContainsRune(cleaned, 0) {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s: binary data is not a valid OpenSSH public key", path)}
	}
	rawStr := strings.ReplaceAll(string(cleaned), "\r\n", "\n")
	rawStr = strings.ReplaceAll(rawStr, "\r", "\n")

	var lines []string
	for _, line := range strings.Split(rawStr, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "-----BEGIN ") {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s: expected a public key (.pub), got a private key", path)}
		}
		lines = append(lines, trimmed)
	}
	if len(lines) == 0 {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s: empty public key file", path)}
	}
	if len(lines) > 1 {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s: expected a single OpenSSH public key line", path)}
	}

	// Reuse sshconfig's OpenSSH wire-format public key validator & fingerprint engine.
	doc := sc.ParseKnownHostsString(path, "placeholder "+lines[0]+"\n")
	entries := doc.Entries()
	if len(entries) != 1 {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("%s: invalid OpenSSH public key format", path)}
	}
	entry := entries[0]
	canonicalLine := entry.KeyType + " " + entry.KeyBase64
	if entry.Comment != "" {
		canonicalLine += " " + entry.Comment
	}
	bits := 0
	if meta, err := ParseWirePublicKey(entry.KeyBlob, entry.Comment); err == nil {
		bits = meta.Bits
	}
	return &PublicKeyInfo{
		Path:              path,
		Line:              canonicalLine,
		KeyType:           entry.KeyType,
		ShortKeyType:      entry.ShortKeyType,
		Bits:              bits,
		KeyBase64:         entry.KeyBase64,
		KeyBlob:           entry.KeyBlob,
		FingerprintSHA256: entry.FingerprintSHA256,
		FingerprintMD5:    entry.FingerprintMD5,
		Comment:           entry.Comment,
	}, nil
}
