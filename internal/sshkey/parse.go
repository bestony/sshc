package sshkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

const openSSHKeyV1Magic = "openssh-key-v1\x00"

// ParsedKeyMeta holds algorithm metadata, bit size, SHA256 fingerprint, and optional comment
// extracted from an OpenSSH wire public key blob or unencrypted/openssh-v1 private key.
type ParsedKeyMeta struct {
	KeyType           string
	ShortType         string
	Bits              int
	FingerprintSHA256 string
	Comment           string
}

// PrivateKeyProbeResult describes the outcome of inspecting a private key file without prompting
// for any passphrase.
type PrivateKeyProbeResult struct {
	Recognized         bool
	PassphraseRequired bool
	DetectedType       string
	Meta               *ParsedKeyMeta
	Err                error
}

var recognizedPrivateKeyHeaders = []string{
	"-----BEGIN OPENSSH PRIVATE KEY-----",
	"-----BEGIN RSA PRIVATE KEY-----",
	"-----BEGIN EC PRIVATE KEY-----",
	"-----BEGIN DSA PRIVATE KEY-----",
	"-----BEGIN PRIVATE KEY-----",
	"-----BEGIN ENCRYPTED PRIVATE KEY-----",
}

// HasPrivateKeyHeader reports whether data starts with a recognized OpenSSH or PEM private key header
// (allowing an optional UTF-8 BOM and leading whitespace/CRLF).
func HasPrivateKeyHeader(data []byte) bool {
	cleaned := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if bytes.ContainsRune(cleaned, 0) {
		return false
	}
	trimmed := strings.TrimLeft(string(cleaned), " \t\r\n")
	for _, hdr := range recognizedPrivateKeyHeaders {
		if strings.HasPrefix(trimmed, hdr) {
			return true
		}
	}
	return false
}

// ParseWirePublicKey parses a raw SSH wire-format public key (or OpenSSH certificate) blob and
// computes its normalized short type, bit size, and SHA256 fingerprint matching `ssh-keygen -lf`.
func ParseWirePublicKey(blob []byte, comment string) (*ParsedKeyMeta, error) {
	if len(blob) < 4 {
		return nil, errors.New("truncated SSH public key blob")
	}
	typeBytes, off, ok := readWireString(blob, 0)
	if !ok || len(typeBytes) == 0 || off >= len(blob) {
		return nil, errors.New("malformed SSH public key blob header")
	}
	wireType := string(typeBytes)

	fpBlob := blob
	if plainBlob, isKnownCert, ok := sc.ExtractCertPlainKeyBlob(wireType, blob); isKnownCert {
		if !ok {
			return nil, fmt.Errorf("truncated OpenSSH certificate blob for %q", wireType)
		}
		fpBlob = plainBlob
	}

	bits, err := wirePublicKeyBits(fpBlob)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(fpBlob)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])

	return &ParsedKeyMeta{
		KeyType:           wireType,
		ShortType:         sc.NormalizeKeyType(wireType),
		Bits:              bits,
		FingerprintSHA256: fp,
		Comment:           comment,
	}, nil
}

func wirePublicKeyBits(blob []byte) (int, error) {
	typeBytes, off, ok := readWireString(blob, 0)
	if !ok || len(typeBytes) == 0 {
		return 0, errors.New("missing key type in SSH wire blob")
	}
	switch string(typeBytes) {
	case "ssh-ed25519":
		pub, _, ok := readWireString(blob, off)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return 0, errors.New("invalid ssh-ed25519 public key length")
		}
		return 256, nil

	case "sk-ssh-ed25519@openssh.com":
		pub, nextOff, ok := readWireString(blob, off)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return 0, errors.New("invalid sk-ssh-ed25519 public key length")
		}
		if _, _, ok := readWireString(blob, nextOff); !ok {
			return 0, errors.New("truncated sk-ssh-ed25519 application field")
		}
		return 256, nil

	case "ssh-rsa":
		eBytes, nextOff, ok := readWireString(blob, off)
		if !ok || len(eBytes) == 0 {
			return 0, errors.New("truncated ssh-rsa exponent")
		}
		nBytes, _, ok := readWireString(blob, nextOff)
		if !ok || len(nBytes) == 0 {
			return 0, errors.New("truncated ssh-rsa modulus")
		}
		bits := new(big.Int).SetBytes(nBytes).BitLen()
		if bits == 0 {
			return 0, errors.New("zero ssh-rsa modulus")
		}
		return bits, nil

	case "ecdsa-sha2-nistp256":
		return validateECDSAWireBlob(blob, off, "nistp256", 256, false)
	case "ecdsa-sha2-nistp384":
		return validateECDSAWireBlob(blob, off, "nistp384", 384, false)
	case "ecdsa-sha2-nistp521":
		return validateECDSAWireBlob(blob, off, "nistp521", 521, false)
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		return validateECDSAWireBlob(blob, off, "nistp256", 256, true)

	case "ssh-dss":
		pBytes, nextOff, ok := readWireString(blob, off)
		if !ok || len(pBytes) == 0 {
			return 0, errors.New("truncated ssh-dss p parameter")
		}
		// Ensure q, g, y are present.
		for range 3 {
			var field []byte
			field, nextOff, ok = readWireString(blob, nextOff)
			if !ok || len(field) == 0 {
				return 0, errors.New("truncated ssh-dss parameters")
			}
		}
		bits := new(big.Int).SetBytes(pBytes).BitLen()
		if bits == 0 {
			return 0, errors.New("zero ssh-dss p parameter")
		}
		return bits, nil

	default:
		// Preserve compatibility with unknown/custom SSH public key algorithms.
		if off >= len(blob) {
			return 0, errors.New("truncated SSH public key payload")
		}
		return 0, nil
	}
}

func validateECDSAWireBlob(blob []byte, off int, wantCurve string, bits int, hasApp bool) (int, error) {
	curveBytes, nextOff, ok := readWireString(blob, off)
	if !ok || string(curveBytes) != wantCurve {
		return 0, fmt.Errorf("invalid ECDSA curve %q (want %q)", string(curveBytes), wantCurve)
	}
	pointBytes, nextOff, ok := readWireString(blob, nextOff)
	if !ok || len(pointBytes) == 0 {
		return 0, errors.New("truncated ECDSA public point")
	}
	if hasApp {
		if _, _, ok := readWireString(blob, nextOff); !ok {
			return 0, errors.New("truncated SK ECDSA application field")
		}
	}
	return bits, nil
}

// ProbePrivateKeyBytes inspects a private key file without ever prompting for a passphrase.
//   - openssh-key-v1 (encrypted or unencrypted): extracts plaintext public key blob from header,
//     matching `ssh-keygen -lf` without a passphrase.
//   - unencrypted PEM (PKCS#1 RSA, SEC1 EC, DSA) and unencrypted PKCS#8: derives SSH wire public key.
//   - encrypted legacy PEM (`Proc-Type: 4,ENCRYPTED` / `DEK-Info:`) and encrypted PKCS#8
//     (`BEGIN ENCRYPTED PRIVATE KEY`): reports PassphraseRequired=true with no passphrase prompt.
func ProbePrivateKeyBytes(data []byte) PrivateKeyProbeResult {
	cleaned := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if bytes.ContainsRune(cleaned, 0) {
		return PrivateKeyProbeResult{}
	}
	hasHdr := HasPrivateKeyHeader(cleaned)
	norm := strings.ReplaceAll(string(cleaned), "\r\n", "\n")
	norm = strings.ReplaceAll(norm, "\r", "\n")

	block, _ := pem.Decode([]byte(norm))
	if block == nil {
		if hasHdr {
			return PrivateKeyProbeResult{
				Recognized: true,
				Err:        errors.New("malformed PEM private key block"),
			}
		}
		return PrivateKeyProbeResult{}
	}

	switch block.Type {
	case "OPENSSH PRIVATE KEY":
		meta, err := parseOpenSSHPrivateKeyV1(block.Bytes)
		return PrivateKeyProbeResult{
			Recognized: true,
			Meta:       meta,
			Err:        err,
		}

	case "ENCRYPTED PRIVATE KEY":
		return PrivateKeyProbeResult{
			Recognized:         true,
			PassphraseRequired: true,
		}

	case "RSA PRIVATE KEY":
		if isEncryptedPEMBlock(block) {
			return PrivateKeyProbeResult{
				Recognized:         true,
				PassphraseRequired: true,
				DetectedType:       "rsa",
			}
		}
		priv, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return PrivateKeyProbeResult{Recognized: true, DetectedType: "rsa", Err: err}
		}
		blob := encodeRSAPublicKeyBlob(&priv.PublicKey)
		meta, err := ParseWirePublicKey(blob, "")
		return PrivateKeyProbeResult{Recognized: true, DetectedType: "rsa", Meta: meta, Err: err}

	case "EC PRIVATE KEY":
		if isEncryptedPEMBlock(block) {
			return PrivateKeyProbeResult{
				Recognized:         true,
				PassphraseRequired: true,
				DetectedType:       "ecdsa",
			}
		}
		priv, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return PrivateKeyProbeResult{Recognized: true, DetectedType: "ecdsa", Err: err}
		}
		blob, err := encodeECDSAPublicKeyBlob(&priv.PublicKey)
		if err != nil {
			return PrivateKeyProbeResult{Recognized: true, DetectedType: "ecdsa", Err: err}
		}
		meta, err := ParseWirePublicKey(blob, "")
		return PrivateKeyProbeResult{Recognized: true, DetectedType: "ecdsa", Meta: meta, Err: err}

	case "DSA PRIVATE KEY":
		if isEncryptedPEMBlock(block) {
			return PrivateKeyProbeResult{
				Recognized:         true,
				PassphraseRequired: true,
				DetectedType:       "dsa",
			}
		}
		blob, err := parseUnencryptedDSAPEM(block.Bytes)
		if err != nil {
			return PrivateKeyProbeResult{Recognized: true, DetectedType: "dsa", Err: err}
		}
		meta, err := ParseWirePublicKey(blob, "")
		return PrivateKeyProbeResult{Recognized: true, DetectedType: "dsa", Meta: meta, Err: err}

	case "PRIVATE KEY":
		raw, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return PrivateKeyProbeResult{Recognized: true, Err: err}
		}
		blob, err := encodeGoPublicKeyBlob(raw)
		if err != nil {
			return PrivateKeyProbeResult{Recognized: true, Err: err}
		}
		meta, err := ParseWirePublicKey(blob, "")
		return PrivateKeyProbeResult{Recognized: true, Meta: meta, Err: err}

	default:
		if hasHdr {
			return PrivateKeyProbeResult{
				Recognized: true,
				Err:        fmt.Errorf("unsupported private key block %q", block.Type),
			}
		}
		return PrivateKeyProbeResult{}
	}
}

func isEncryptedPEMBlock(block *pem.Block) bool {
	if block == nil {
		return false
	}
	if strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED") {
		return true
	}
	return strings.TrimSpace(block.Headers["DEK-Info"]) != ""
}

func parseOpenSSHPrivateKeyV1(der []byte) (*ParsedKeyMeta, error) {
	if !bytes.HasPrefix(der, []byte(openSSHKeyV1Magic)) {
		return nil, errors.New("invalid openssh-key-v1 magic")
	}
	off := len(openSSHKeyV1Magic)

	cipherBytes, off, ok := readWireString(der, off)
	if !ok {
		return nil, errors.New("truncated openssh-key-v1 ciphername")
	}
	// kdfname
	_, off, ok = readWireString(der, off)
	if !ok {
		return nil, errors.New("truncated openssh-key-v1 kdfname")
	}
	// kdfoptions
	_, off, ok = readWireString(der, off)
	if !ok {
		return nil, errors.New("truncated openssh-key-v1 kdfoptions")
	}
	if uint64(off)+4 > uint64(len(der)) {
		return nil, errors.New("truncated openssh-key-v1 key count")
	}
	nkeys := binary.BigEndian.Uint32(der[off : off+4])
	off += 4
	if nkeys == 0 || nkeys > 64 {
		return nil, fmt.Errorf("invalid openssh-key-v1 key count: %d", nkeys)
	}

	var firstPub []byte
	for i := uint32(0); i < nkeys; i++ {
		pubBlob, nextOff, ok := readWireString(der, off)
		if !ok || len(pubBlob) == 0 {
			return nil, errors.New("truncated openssh-key-v1 public key")
		}
		if i == 0 {
			firstPub = pubBlob
		}
		off = nextOff
	}

	comment := ""
	if string(cipherBytes) == "none" {
		if privSection, _, ok := readWireString(der, off); ok {
			comment = extractOpenSSHUnencryptedComment(privSection)
		}
	}

	return ParseWirePublicKey(firstPub, comment)
}

func extractOpenSSHUnencryptedComment(privSection []byte) string {
	if len(privSection) < 8 {
		return ""
	}
	check1 := binary.BigEndian.Uint32(privSection[0:4])
	check2 := binary.BigEndian.Uint32(privSection[4:8])
	if check1 != check2 {
		return ""
	}
	keyTypeBytes, off, ok := readWireString(privSection, 8)
	if !ok {
		return ""
	}
	skipStrings := func(n int) bool {
		for range n {
			_, off, ok = readWireString(privSection, off)
			if !ok {
				return false
			}
		}
		return true
	}

	switch string(keyTypeBytes) {
	case "ssh-ed25519":
		// pubkey, privkey (64 bytes)
		if !skipStrings(2) {
			return ""
		}
	case "ssh-rsa":
		// n, e, d, iqmp, p, q
		if !skipStrings(6) {
			return ""
		}
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		// curve, Q, d
		if !skipStrings(3) {
			return ""
		}
	case "ssh-dss":
		// p, q, g, y, x
		if !skipStrings(5) {
			return ""
		}
	case "sk-ssh-ed25519@openssh.com":
		// pubkey, application, byte flags, string key_handle, string reserved
		if !skipStrings(2) || off >= len(privSection) {
			return ""
		}
		off++ // flags byte
		if !skipStrings(2) {
			return ""
		}
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		// curve, Q, application, byte flags, string key_handle, string reserved
		if !skipStrings(3) || off >= len(privSection) {
			return ""
		}
		off++ // flags byte
		if !skipStrings(2) {
			return ""
		}
	default:
		return ""
	}

	commentBytes, _, ok := readWireString(privSection, off)
	if !ok {
		return ""
	}
	return string(commentBytes)
}

func encodeGoPublicKeyBlob(priv any) ([]byte, error) {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return encodeRSAPublicKeyBlob(&k.PublicKey), nil
	case *ecdsa.PrivateKey:
		return encodeECDSAPublicKeyBlob(&k.PublicKey)
	case ed25519.PrivateKey:
		pub, ok := k.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("unexpected ed25519 public key type")
		}
		return encodeEd25519PublicKeyBlob(pub), nil
	default:
		return nil, fmt.Errorf("unsupported PKCS#8 private key type %T", priv)
	}
}

func encodeEd25519PublicKeyBlob(pub ed25519.PublicKey) []byte {
	var buf []byte
	buf = appendWireString(buf, []byte("ssh-ed25519"))
	buf = appendWireString(buf, pub)
	return buf
}

func encodeRSAPublicKeyBlob(pub *rsa.PublicKey) []byte {
	var buf []byte
	buf = appendWireString(buf, []byte("ssh-rsa"))
	buf = appendWireMPInt(buf, big.NewInt(int64(pub.E)))
	buf = appendWireMPInt(buf, pub.N)
	return buf
}

func encodeECDSAPublicKeyBlob(pub *ecdsa.PublicKey) ([]byte, error) {
	var keyType, curveName string
	var coordLen int
	switch pub.Curve {
	case elliptic.P256():
		keyType, curveName, coordLen = "ecdsa-sha2-nistp256", "nistp256", 32
	case elliptic.P384():
		keyType, curveName, coordLen = "ecdsa-sha2-nistp384", "nistp384", 48
	case elliptic.P521():
		keyType, curveName, coordLen = "ecdsa-sha2-nistp521", "nistp521", 66
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve %v", pub.Curve)
	}
	if pub.X == nil || pub.Y == nil {
		return nil, errors.New("missing ECDSA public coordinates")
	}
	point := make([]byte, 1+2*coordLen)
	point[0] = 0x04
	pub.X.FillBytes(point[1 : 1+coordLen])
	pub.Y.FillBytes(point[1+coordLen:])

	var buf []byte
	buf = appendWireString(buf, []byte(keyType))
	buf = appendWireString(buf, []byte(curveName))
	buf = appendWireString(buf, point)
	return buf, nil
}

func parseUnencryptedDSAPEM(der []byte) ([]byte, error) {
	var dsaKey struct {
		Version int
		P       *big.Int
		Q       *big.Int
		G       *big.Int
		Y       *big.Int
		X       *big.Int
	}
	if _, err := asn1.Unmarshal(der, &dsaKey); err != nil {
		return nil, err
	}
	if dsaKey.P == nil || dsaKey.Q == nil || dsaKey.G == nil || dsaKey.Y == nil {
		return nil, errors.New("incomplete DSA key parameters")
	}
	var buf []byte
	buf = appendWireString(buf, []byte("ssh-dss"))
	buf = appendWireMPInt(buf, dsaKey.P)
	buf = appendWireMPInt(buf, dsaKey.Q)
	buf = appendWireMPInt(buf, dsaKey.G)
	buf = appendWireMPInt(buf, dsaKey.Y)
	return buf, nil
}

func readWireString(buf []byte, off int) ([]byte, int, bool) {
	if off < 0 || uint64(off)+4 > uint64(len(buf)) {
		return nil, 0, false
	}
	n := binary.BigEndian.Uint32(buf[off : off+4])
	end := uint64(off) + 4 + uint64(n)
	if end > uint64(len(buf)) {
		return nil, 0, false
	}
	return buf[off+4 : int(end)], int(end), true
}

func appendWireString(dst, data []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)))
	return append(dst, data...)
}

func appendWireMPInt(dst []byte, v *big.Int) []byte {
	if v == nil || v.Sign() == 0 {
		return binary.BigEndian.AppendUint32(dst, 0)
	}
	raw := v.Bytes()
	if raw[0]&0x80 != 0 {
		dst = binary.BigEndian.AppendUint32(dst, uint32(len(raw)+1))
		dst = append(dst, 0x00)
		return append(dst, raw...)
	}
	return appendWireString(dst, raw)
}
