package knownhosts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// DefaultScanTimeout is the default ssh-keyscan timeout.
const DefaultScanTimeout = 5 * time.Second

// ScannedKey represents one validated host public key fetched from ssh-keyscan.
type ScannedKey struct {
	KeyType           string `json:"key_type"`
	ShortKeyType      string `json:"short_key_type"`
	KeyBase64         string `json:"key_base64"`
	KeyBlob           []byte `json:"-"`
	Fingerprint       string `json:"fingerprint"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	FingerprintMD5    string `json:"fingerprint_md5"`
}

// ScanOptions configures ssh-keyscan execution and host resolution.
type ScanOptions struct {
	Options
	Timeout    time.Duration
	RunKeyscan func(ctx context.Context, args []string) (stdout []byte, stderr []byte, err error)
	RandReader io.Reader
}

// ScanResult holds the parsed keys and resolved metadata returned by Scan.
type ScanResult struct {
	Alias           string
	EffectiveHost   string
	Port            string
	Target          string
	TargetFile      string
	HashKnownHosts  bool
	FingerprintHash sc.FingerprintAlg
	Fetched         []ScannedKey
	Warnings        []Warning
	Tree            *sc.ConfigTree
	Opts            ScanOptions
}

// HashKnownHost computes an OpenSSH-compatible |1|<base64-salt>|<base64-hmac-sha1>
// hashed hostname field for target using 20 cryptographically random salt bytes.
func HashKnownHost(target string, randReader io.Reader) (string, error) {
	norm := strings.ToLower(strings.TrimSpace(target))
	if norm == "" {
		return "", fmt.Errorf("empty target for known_hosts hashing")
	}
	if randReader == nil {
		randReader = rand.Reader
	}
	salt := make([]byte, sha1.Size)
	if _, err := io.ReadFull(randReader, salt); err != nil {
		return "", err
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(norm))
	digest := mac.Sum(nil)
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(digest), nil
}

// Scan invokes system ssh-keyscan for alias using static ssh_config host/port resolution
// and parses returned host public keys without modifying any files.
func Scan(ctx context.Context, tree *sc.ConfigTree, evalCtx sc.EvalContext, alias string, opts ScanOptions) (*ScanResult, error) {
	if _, err := findHostBlock(tree, alias); err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout == 0 {
		timeout = DefaultScanTimeout
	}
	if timeout < 0 {
		return nil, &Error{Code: "invalid_value", Detail: "--timeout"}
	}

	resolved := tree.Resolve(alias, evalCtx)
	khPlan := sc.PlanKnownHosts(resolved, opts.LoadOptions...)

	var targetFile string
	for _, spec := range khPlan.Files {
		if spec.Scope == sc.KnownHostsScopeUser && strings.TrimSpace(spec.Path) != "" {
			targetFile = spec.Path
			break
		}
	}
	if targetFile == "" {
		return nil, &Error{Code: "invalid_value", Detail: "UserKnownHostsFile none"}
	}

	host := strings.TrimSpace(khPlan.EffectiveHost)
	if host == "" || strings.HasPrefix(host, "-") || strings.IndexFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return nil, &Error{Code: "invalid_value", Detail: "HostName " + khPlan.EffectiveHost}
	}

	portNum, err := strconv.Atoi(khPlan.Port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, &Error{Code: "invalid_value", Detail: "Port " + khPlan.Port}
	}

	secs := int(math.Ceil(timeout.Seconds()))
	if secs < 1 {
		secs = 1
	}
	args := []string{"-T", strconv.Itoa(secs)}
	if portNum != 22 {
		args = append(args, "-p", strconv.Itoa(portNum))
	}
	args = append(args, "--", host)

	runner := opts.RunKeyscan
	if runner == nil {
		runner = defaultRunKeyscan
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
	defer cancel()

	stdout, stderr, runErr := runner(runCtx, args)
	if runErr != nil {
		var khErr *Error
		if errors.As(runErr, &khErr) {
			return nil, khErr
		}
		if errors.Is(runErr, exec.ErrNotFound) {
			return nil, &Error{Code: "ssh_keyscan_not_found", Detail: "ssh-keyscan", Err: runErr}
		}
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = runErr.Error()
		}
		return nil, &Error{Code: "scan_failed", Detail: detail, Err: runErr}
	}

	parsed := sc.ParseKnownHostsBytes("<ssh-keyscan>", stdout)
	seenBlobs := make(map[string]bool)
	fetched := make([]ScannedKey, 0)
	for _, entry := range parsed.Entries() {
		blobKey := string(entry.KeyBlob)
		if seenBlobs[blobKey] {
			continue
		}
		seenBlobs[blobKey] = true
		fetched = append(fetched, ScannedKey{
			KeyType:           entry.KeyType,
			ShortKeyType:      entry.ShortKeyType,
			KeyBase64:         entry.KeyBase64,
			KeyBlob:           append([]byte(nil), entry.KeyBlob...),
			Fingerprint:       entry.Fingerprint(khPlan.FingerprintHash),
			FingerprintSHA256: entry.FingerprintSHA256,
			FingerprintMD5:    entry.FingerprintMD5,
		})
	}
	if len(fetched) == 0 {
		detail := strings.TrimSpace(string(stderr))
		if detail == "" {
			detail = fmt.Sprintf("no host keys returned for %s", khPlan.PrimaryTarget)
		}
		return nil, &Error{Code: "scan_failed", Detail: detail}
	}

	var warns []Warning
	for _, d := range khPlan.Diagnostics {
		warns = append(warns, Warning{Code: string(d.Code), File: d.Pos.File, Line: d.Pos.Line, Detail: d.Message})
	}

	return &ScanResult{
		Alias:           alias,
		EffectiveHost:   host,
		Port:            khPlan.Port,
		Target:          khPlan.PrimaryTarget,
		TargetFile:      targetFile,
		HashKnownHosts:  khPlan.HashKnownHosts,
		FingerprintHash: khPlan.FingerprintHash,
		Fetched:         fetched,
		Warnings:        warns,
		Tree:            tree,
		Opts:            opts,
	}, nil
}

func defaultRunKeyscan(ctx context.Context, args []string) ([]byte, []byte, error) {
	bin, err := exec.LookPath("ssh-keyscan")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return nil, nil, &Error{Code: "ssh_keyscan_not_found", Detail: "ssh-keyscan", Err: err}
		}
		return nil, nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return outBuf.Bytes(), errBuf.Bytes(), err
}

// PlanScanWrite constructs a lossless EditPlan to append (deduplicating identical keys and
// warning on existing differing keys) or replace existing entries for scanRes.Target in
// the target UserKnownHostsFile.
func PlanScanWrite(scanRes *ScanResult, replace bool) (*EditPlan, error) {
	if scanRes == nil || len(scanRes.Fetched) == 0 {
		return nil, &Error{Code: "scan_failed", Detail: "no scanned keys"}
	}

	before, existed, err := readFileMaybe(scanRes.TargetFile)
	if err != nil {
		return nil, classifyReadErr(scanRes.TargetFile, err)
	}

	var doc *sc.KnownHostsDocument
	if existed {
		doc = sc.ParseKnownHostsBytes(scanRes.TargetFile, before)
	} else {
		doc = sc.ParseKnownHostsBytes(scanRes.TargetFile, nil)
	}

	eol := dominantKnownHostsEOL(doc)
	warns := append([]Warning(nil), scanRes.Warnings...)
	for _, d := range doc.Diagnostics {
		if d.Code == sc.ErrCompatUTF8BOM {
			warns = append(warns, Warning{Code: string(d.Code), File: d.Pos.File, Line: d.Pos.Line, Detail: d.Message})
		}
	}

	fetchedSet := make(map[string]bool, len(scanRes.Fetched))
	for _, k := range scanRes.Fetched {
		fetchedSet[string(k.KeyBlob)] = true
	}

	existingMatches := doc.MatchTargets([]string{scanRes.Target}, sc.KnownHostsScopeUser)
	existingBlobSet := make(map[string]bool, len(existingMatches))
	hasDifferingOld := false
	for _, m := range existingMatches {
		bk := string(m.Entry.KeyBlob)
		existingBlobSet[bk] = true
		if !fetchedSet[bk] {
			hasDifferingOld = true
		}
	}

	var baseBytes []byte
	replacedCount := 0
	var toAppend []ScannedKey
	skippedCount := 0

	if replace {
		var rmWarns []Warning
		baseBytes, replacedCount, rmWarns = removeTargetFromDocument(doc, scanRes.Target)
		warns = append(warns, rmWarns...)
		toAppend = append(toAppend, scanRes.Fetched...)
	} else {
		baseBytes = before
		if hasDifferingOld {
			warns = append(warns, Warning{
				Code:   "existing_host_key_mismatch",
				File:   scanRes.TargetFile,
				Detail: scanRes.Target,
			})
		}
		for _, k := range scanRes.Fetched {
			if existingBlobSet[string(k.KeyBlob)] {
				skippedCount++
				continue
			}
			toAppend = append(toAppend, k)
		}
	}

	var afterBuf bytes.Buffer
	afterBuf.Write(baseBytes)
	if len(toAppend) > 0 {
		// Ensure existing non-empty content (beyond a bare BOM) ends with a newline before appending.
		contentLen := len(baseBytes)
		if doc.HasBOM && contentLen == len(utf8BOM) {
			contentLen = 0
		}
		if contentLen > 0 && !bytes.HasSuffix(baseBytes, []byte("\n")) && !bytes.HasSuffix(baseBytes, []byte("\r")) {
			afterBuf.WriteString(eol)
		}
		for _, k := range toAppend {
			hostCol := scanRes.Target
			if scanRes.HashKnownHosts {
				hashed, err := HashKnownHost(scanRes.Target, scanRes.Opts.RandReader)
				if err != nil {
					return nil, &Error{Code: "internal_error", Detail: err.Error(), Err: err}
				}
				hostCol = hashed
			}
			afterBuf.WriteString(hostCol)
			afterBuf.WriteByte(' ')
			afterBuf.WriteString(k.KeyType)
			afterBuf.WriteByte(' ')
			afterBuf.WriteString(k.KeyBase64)
			afterBuf.WriteString(eol)
		}
	}

	edit := &FileEdit{
		File:     scanRes.TargetFile,
		Before:   before,
		After:    afterBuf.Bytes(),
		Existed:  existed,
		Added:    len(toAppend),
		Skipped:  skippedCount,
		Replaced: replacedCount,
	}

	plan := &EditPlan{
		Command:     "known scan",
		Alias:       scanRes.Alias,
		Target:      scanRes.Target,
		Hashed:      scanRes.HashKnownHosts,
		Edits:       []*FileEdit{edit},
		Warnings:    warns,
		Tree:        scanRes.Tree,
		Getenv:      scanRes.Opts.Getenv,
		UserHomeDir: scanRes.Opts.UserHomeDir,
	}
	if err := plan.Capture(); err != nil {
		return nil, err
	}
	return plan, nil
}

func dominantKnownHostsEOL(doc *sc.KnownHostsDocument) string {
	if doc != nil {
		for _, line := range doc.Lines {
			if eol := line.RawFormat().LineEnding; eol != "" {
				return eol
			}
		}
	}
	return "\n"
}
