package sshkey

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
)

func buildSynthOpenSSHKeyV1(pubBlob []byte, cipherName, comment string) []byte {
	var body []byte
	body = append(body, []byte(openSSHKeyV1Magic)...)
	body = appendWireString(body, []byte(cipherName))
	if cipherName == "none" {
		body = appendWireString(body, []byte("none"))
		body = appendWireString(body, nil)
	} else {
		body = appendWireString(body, []byte("bcrypt"))
		body = appendWireString(body, []byte("salt-and-rounds"))
	}
	body = binary.BigEndian.AppendUint32(body, 1)
	body = appendWireString(body, pubBlob)

	var priv []byte
	if cipherName == "none" {
		priv = binary.BigEndian.AppendUint32(priv, 0x11223344)
		priv = binary.BigEndian.AppendUint32(priv, 0x11223344)
		// Parse pubBlob type to construct minimal matching unencrypted private section.
		kt, off, _ := readWireString(pubBlob, 0)
		priv = appendWireString(priv, kt)
		if string(kt) == "ssh-ed25519" {
			pub, _, _ := readWireString(pubBlob, off)
			priv = appendWireString(priv, pub)
			priv = appendWireString(priv, make([]byte, 64))
		}
		priv = appendWireString(priv, []byte(comment))
		priv = append(priv, 1, 2, 3, 4)
	} else {
		priv = []byte("opaque-encrypted-ciphertext-block")
	}
	body = appendWireString(body, priv)

	return pem.EncodeToMemory(&pem.Block{
		Type:  "OPENSSH PRIVATE KEY",
		Bytes: body,
	})
}

func buildSynthEd25519CertBlob(pub ed25519.PublicKey) []byte {
	var blob []byte
	blob = appendWireString(blob, []byte("ssh-ed25519-cert-v01@openssh.com"))
	blob = appendWireString(blob, []byte("0123456789abcdef0123456789abcdef")) // nonce
	blob = appendWireString(blob, pub)
	blob = append(blob, []byte("trailing-cert-metadata-and-signature")...)
	return blob
}

func TestParseWirePublicKeyAllTypesAndCertificates(t *testing.T) {
	// 1. Ed25519 + certificate parity.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edBlob := encodeEd25519PublicKeyBlob(edPub)
	edMeta, err := ParseWirePublicKey(edBlob, "alice@dev")
	if err != nil {
		t.Fatalf("ParseWirePublicKey(ed25519): %v", err)
	}
	if edMeta.ShortType != "ed25519" || edMeta.Bits != 256 || edMeta.Comment != "alice@dev" || !strings.HasPrefix(edMeta.FingerprintSHA256, "SHA256:") {
		t.Fatalf("unexpected ed25519 meta: %+v", edMeta)
	}
	certMeta, err := ParseWirePublicKey(buildSynthEd25519CertBlob(edPub), "cert-user")
	if err != nil {
		t.Fatalf("ParseWirePublicKey(ed25519-cert): %v", err)
	}
	if certMeta.ShortType != "ed25519-cert" || certMeta.Bits != 256 || certMeta.FingerprintSHA256 != edMeta.FingerprintSHA256 {
		t.Fatalf("cert meta mismatch: got %+v, plain=%+v", certMeta, edMeta)
	}

	// 2. RSA 2048.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaBlob := encodeRSAPublicKeyBlob(&rsaPriv.PublicKey)
	rsaMeta, err := ParseWirePublicKey(rsaBlob, "rsa@host")
	if err != nil {
		t.Fatalf("ParseWirePublicKey(rsa): %v", err)
	}
	if rsaMeta.ShortType != "rsa" || rsaMeta.Bits != 2048 {
		t.Fatalf("unexpected rsa meta: %+v", rsaMeta)
	}

	// 3. ECDSA P-256 / P-384 / P-521.
	for _, tc := range []struct {
		curve elliptic.Curve
		bits  int
	}{
		{elliptic.P256(), 256},
		{elliptic.P384(), 384},
		{elliptic.P521(), 521},
	} {
		ecPriv, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ecBlob, err := encodeECDSAPublicKeyBlob(&ecPriv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		ecMeta, err := ParseWirePublicKey(ecBlob, "")
		if err != nil {
			t.Fatalf("ParseWirePublicKey(ecdsa %d): %v", tc.bits, err)
		}
		if ecMeta.ShortType != "ecdsa" || ecMeta.Bits != tc.bits {
			t.Fatalf("ecdsa %d meta mismatch: %+v", tc.bits, ecMeta)
		}
	}

	// 4. DSA 1024.
	p := new(big.Int).Lsh(big.NewInt(1), 1023)
	p.Or(p, big.NewInt(1))
	var dsaBlob []byte
	dsaBlob = appendWireString(dsaBlob, []byte("ssh-dss"))
	dsaBlob = appendWireMPInt(dsaBlob, p)
	dsaBlob = appendWireMPInt(dsaBlob, big.NewInt(17))
	dsaBlob = appendWireMPInt(dsaBlob, big.NewInt(2))
	dsaBlob = appendWireMPInt(dsaBlob, big.NewInt(3))
	dsaMeta, err := ParseWirePublicKey(dsaBlob, "")
	if err != nil || dsaMeta.ShortType != "dsa" || dsaMeta.Bits != 1024 {
		t.Fatalf("unexpected dsa meta: %+v err=%v", dsaMeta, err)
	}

	// 5. FIDO SK keys (sk-ed25519 & sk-ecdsa).
	var skEdBlob []byte
	skEdBlob = appendWireString(skEdBlob, []byte("sk-ssh-ed25519@openssh.com"))
	skEdBlob = appendWireString(skEdBlob, edPub)
	skEdBlob = appendWireString(skEdBlob, []byte("ssh:"))
	skEdMeta, err := ParseWirePublicKey(skEdBlob, "yubikey")
	if err != nil || skEdMeta.ShortType != "sk-ed25519" || skEdMeta.Bits != 256 {
		t.Fatalf("unexpected sk-ed25519 meta: %+v err=%v", skEdMeta, err)
	}

	ec256Priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec256Blob, _ := encodeECDSAPublicKeyBlob(&ec256Priv.PublicKey)
	_, off1, _ := readWireString(ec256Blob, 0)
	var skECBlob []byte
	skECBlob = appendWireString(skECBlob, []byte("sk-ecdsa-sha2-nistp256@openssh.com"))
	skECBlob = append(skECBlob, ec256Blob[off1:]...)
	skECBlob = appendWireString(skECBlob, []byte("ssh:"))
	skECMeta, err := ParseWirePublicKey(skECBlob, "fido")
	if err != nil || skECMeta.ShortType != "sk-ecdsa" || skECMeta.Bits != 256 {
		t.Fatalf("unexpected sk-ecdsa meta: %+v err=%v", skECMeta, err)
	}

	// 6. .pub with UTF-8 BOM & CRLF preserves exact Bits and SHA256.
	pubLine := "\xEF\xBB\xBFssh-rsa " + base64.StdEncoding.EncodeToString(rsaBlob) + " bom-crlf@win\r\n"
	pubInfo, err := ParsePublicKeyBytes("id_rsa.pub", []byte(pubLine))
	if err != nil {
		t.Fatalf("ParsePublicKeyBytes(BOM+CRLF): %v", err)
	}
	wantSum := sha256.Sum256(rsaBlob)
	wantFP := "SHA256:" + base64.RawStdEncoding.EncodeToString(wantSum[:])
	if pubInfo.Bits != 2048 || pubInfo.FingerprintSHA256 != wantFP || pubInfo.Comment != "bom-crlf@win" {
		t.Fatalf("unexpected ParsePublicKeyBytes result: %+v", pubInfo)
	}

	// 7. Malformed blobs must error cleanly.
	for _, bad := range [][]byte{
		nil,
		{0, 0, 0},
		{0, 0, 0, 11, 's', 's', 'h'},
		appendWireString(nil, []byte("ssh-ed25519")), // missing pubkey field
	} {
		if _, err := ParseWirePublicKey(bad, ""); err == nil {
			t.Fatalf("expected error for malformed blob %x", bad)
		}
	}
}

func TestProbePrivateKeyBytesFormatsAndNoPassphrasePrompt(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edBlob := encodeEd25519PublicKeyBlob(edPub)
	wantEdMeta, err := ParseWirePublicKey(edBlob, "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unencrypted openssh-key-v1 with comment + BOM + CRLF.
	plainOpenSSH := buildSynthOpenSSHKeyV1(edBlob, "none", "plain-ed@dev")
	bomCRLF := append([]byte{0xEF, 0xBB, 0xBF}, []byte(strings.ReplaceAll(string(plainOpenSSH), "\n", "\r\n"))...)
	resPlain := ProbePrivateKeyBytes(bomCRLF)
	if !resPlain.Recognized || resPlain.PassphraseRequired || resPlain.Err != nil || resPlain.Meta == nil {
		t.Fatalf("plain openssh-key-v1 failed: %+v", resPlain)
	}
	if resPlain.Meta.FingerprintSHA256 != wantEdMeta.FingerprintSHA256 || resPlain.Meta.Bits != 256 || resPlain.Meta.Comment != "plain-ed@dev" {
		t.Fatalf("plain openssh-key-v1 meta mismatch: %+v", resPlain.Meta)
	}

	// 2. Encrypted openssh-key-v1 still yields plaintext public key fingerprint & bits without passphrase.
	encOpenSSH := buildSynthOpenSSHKeyV1(edBlob, "aes256-ctr", "ignored")
	resEncOpenSSH := ProbePrivateKeyBytes(encOpenSSH)
	if !resEncOpenSSH.Recognized || resEncOpenSSH.PassphraseRequired || resEncOpenSSH.Err != nil || resEncOpenSSH.Meta == nil {
		t.Fatalf("encrypted openssh-key-v1 failed: %+v", resEncOpenSSH)
	}
	if resEncOpenSSH.Meta.FingerprintSHA256 != wantEdMeta.FingerprintSHA256 || resEncOpenSSH.Meta.Bits != 256 {
		t.Fatalf("encrypted openssh-key-v1 meta mismatch: %+v", resEncOpenSSH.Meta)
	}

	// 3. Unencrypted PKCS#1 RSA PEM.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wantRSAMeta, _ := ParseWirePublicKey(encodeRSAPublicKeyBlob(&rsaPriv.PublicKey), "")
	rsaPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaPriv),
	})
	resRSA := ProbePrivateKeyBytes(rsaPEM)
	if !resRSA.Recognized || resRSA.PassphraseRequired || resRSA.Err != nil || resRSA.Meta == nil ||
		resRSA.Meta.FingerprintSHA256 != wantRSAMeta.FingerprintSHA256 || resRSA.Meta.Bits != 2048 {
		t.Fatalf("unencrypted PKCS#1 RSA failed: %+v", resRSA)
	}

	// 4. Unencrypted SEC1 ECDSA PEM.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecBlob, _ := encodeECDSAPublicKeyBlob(&ecPriv.PublicKey)
	wantECMeta, _ := ParseWirePublicKey(ecBlob, "")
	ecDER, err := x509.MarshalECPrivateKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	resEC := ProbePrivateKeyBytes(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}))
	if !resEC.Recognized || resEC.PassphraseRequired || resEC.Err != nil || resEC.Meta == nil ||
		resEC.Meta.FingerprintSHA256 != wantECMeta.FingerprintSHA256 || resEC.Meta.Bits != 384 {
		t.Fatalf("unencrypted EC PEM failed: %+v", resEC)
	}

	// 4b. Unencrypted SEC1 ECDSA PEM with explicit ECParameters (LibreSSL / legacy OpenSSL) and preceding EC PARAMETERS block.
	ec256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec256Blob, _ := encodeECDSAPublicKeyBlob(&ec256Priv.PublicKey)
	wantEC256Meta, _ := ParseWirePublicKey(ec256Blob, "")
	p256 := elliptic.P256().Params()
	explicitDomainDER, err := asn1.Marshal(struct {
		Version int
		FieldID struct {
			FieldType asn1.ObjectIdentifier
			Prime     *big.Int
		}
		Curve struct {
			A []byte
			B []byte
		}
		Base     []byte
		Order    *big.Int
		Cofactor *big.Int
	}{
		Version: 1,
		FieldID: struct {
			FieldType asn1.ObjectIdentifier
			Prime     *big.Int
		}{
			FieldType: asn1.ObjectIdentifier{1, 2, 840, 10045, 1, 1},
			Prime:     p256.P,
		},
		Curve: struct {
			A []byte
			B []byte
		}{A: []byte{1}, B: p256.B.Bytes()},
		Base:     []byte{0x04},
		Order:    p256.N,
		Cofactor: big.NewInt(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	rawPrivBytes, err := ec256Priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	explicitSec1DER, err := asn1.Marshal(struct {
		Version    int
		PrivateKey []byte
		Parameters asn1.RawValue `asn1:"explicit,tag:0"`
	}{
		Version:    1,
		PrivateKey: rawPrivBytes,
		Parameters: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: explicitDomainDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	explicitECPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: explicitDomainDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: explicitSec1DER})...,
	)
	if !HasPrivateKeyHeader(explicitECPEM) {
		t.Fatalf("HasPrivateKeyHeader rejected EC PARAMETERS + EC PRIVATE KEY")
	}
	resExplicitEC := ProbePrivateKeyBytes(explicitECPEM)
	if !resExplicitEC.Recognized || resExplicitEC.PassphraseRequired || resExplicitEC.Err != nil || resExplicitEC.Meta == nil ||
		resExplicitEC.Meta.FingerprintSHA256 != wantEC256Meta.FingerprintSHA256 || resExplicitEC.Meta.Bits != 256 {
		t.Fatalf("explicit ECParameters PEM failed: %+v", resExplicitEC)
	}

	// 5. Unencrypted DSA PEM.
	dsaP := new(big.Int).Lsh(big.NewInt(1), 1023)
	dsaP.Or(dsaP, big.NewInt(1))
	dsaDER, err := asn1.Marshal(struct {
		Version       int
		P, Q, G, Y, X *big.Int
	}{0, dsaP, big.NewInt(17), big.NewInt(2), big.NewInt(3), big.NewInt(4)})
	if err != nil {
		t.Fatal(err)
	}
	resDSA := ProbePrivateKeyBytes(pem.EncodeToMemory(&pem.Block{Type: "DSA PRIVATE KEY", Bytes: dsaDER}))
	if !resDSA.Recognized || resDSA.PassphraseRequired || resDSA.Err != nil || resDSA.Meta == nil ||
		resDSA.Meta.ShortType != "dsa" || resDSA.Meta.Bits != 1024 {
		t.Fatalf("unencrypted DSA PEM failed: %+v", resDSA)
	}

	// 6. Unencrypted PKCS#8 Ed25519 PEM.
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	resPKCS8 := ProbePrivateKeyBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8DER}))
	if !resPKCS8.Recognized || resPKCS8.PassphraseRequired || resPKCS8.Err != nil || resPKCS8.Meta == nil ||
		resPKCS8.Meta.FingerprintSHA256 != wantEdMeta.FingerprintSHA256 || resPKCS8.Meta.Bits != 256 {
		t.Fatalf("unencrypted PKCS#8 failed: %+v", resPKCS8)
	}

	// 7. Encrypted legacy PEM (RSA/EC/DSA) & encrypted PKCS#8 -> PassphraseRequired=true, Meta=nil.
	for _, tc := range []struct {
		blockType string
		wantType  string
	}{
		{"RSA PRIVATE KEY", "rsa"},
		{"EC PRIVATE KEY", "ecdsa"},
		{"DSA PRIVATE KEY", "dsa"},
	} {
		encPEM := pem.EncodeToMemory(&pem.Block{
			Type: tc.blockType,
			Headers: map[string]string{
				"Proc-Type": "4,ENCRYPTED",
				"DEK-Info":  "AES-128-CBC,0123456789ABCDEF0123456789ABCDEF",
			},
			Bytes: []byte("synthetic-encrypted-body"),
		})
		res := ProbePrivateKeyBytes(encPEM)
		if !res.Recognized || !res.PassphraseRequired || res.DetectedType != tc.wantType || res.Meta != nil || res.Err != nil {
			t.Fatalf("encrypted legacy %s failed: %+v", tc.blockType, res)
		}
	}

	encPKCS8 := pem.EncodeToMemory(&pem.Block{
		Type:  "ENCRYPTED PRIVATE KEY",
		Bytes: []byte("synthetic-pkcs8-encrypted"),
	})
	resEncPKCS8 := ProbePrivateKeyBytes(encPKCS8)
	if !resEncPKCS8.Recognized || !resEncPKCS8.PassphraseRequired || resEncPKCS8.Meta != nil || resEncPKCS8.Err != nil {
		t.Fatalf("encrypted PKCS#8 failed: %+v", resEncPKCS8)
	}

	// 8. Non-key files and corrupted private key.
	if res := ProbePrivateKeyBytes([]byte("Host web-1\n    HostName 10.0.0.1\n")); res.Recognized {
		t.Fatalf("ssh_config falsely recognized as private key: %+v", res)
	}
	if res := ProbePrivateKeyBytes([]byte{0x00, 0x01, 0x02, 0x03}); res.Recognized {
		t.Fatalf("binary data falsely recognized as private key: %+v", res)
	}
	corrupt := []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot-valid-openssh-key\n-----END OPENSSH PRIVATE KEY-----\n")
	if res := ProbePrivateKeyBytes(corrupt); !res.Recognized || res.Err == nil || res.Meta != nil {
		t.Fatalf("expected corrupt private key error, got %+v", res)
	}
}
