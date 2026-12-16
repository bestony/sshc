package sshkey

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/sshagent"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

const (
	// CodeMissingIdentityFile is intentionally shared with `sshc doctor`.
	CodeMissingIdentityFile = "missing_identity_file"

	maxKeyFileBytes = 1 << 20 // 1 MiB safety cap for key inspection
)

// KeyStatus classifies the existence and usage status of a discovered SSH key.
type KeyStatus string

const (
	KeyStatusInUse   KeyStatus = "in_use"
	KeyStatusUnused  KeyStatus = "unused"
	KeyStatusMissing KeyStatus = "missing"
	KeyStatusAgent   KeyStatus = "agent"
)

// KeyEntry represents a single merged SSH key across ~/.ssh, ssh_config IdentityFile directives,
// and reachable SSH agents (system and 1Password).
type KeyEntry struct {
	Path               *string   `json:"path"`
	Type               *string   `json:"type"`
	Bits               *int      `json:"bits"`
	Fingerprint        *string   `json:"fingerprint"`
	Comment            string    `json:"comment"`
	HasPrivate         bool      `json:"has_private"`
	HasPublic          bool      `json:"has_public"`
	UsedBy             []string  `json:"used_by"`
	InAgent            bool      `json:"in_agent"`
	PassphraseRequired bool      `json:"passphrase_required"`
	Status             KeyStatus `json:"status"`
	Code               *string   `json:"code"`

	AgentNames    []string `json:"-"`
	Unreadable    bool     `json:"-"`
	UnreadableErr string   `json:"-"`
}

// ListWarning represents a non-fatal warning emitted by sshkey.List.
type ListWarning struct {
	Code   string
	Target string
	Detail string
}

// ListResult is the presentation-independent result of sshc key ls shared by CLI and future GUI.
type ListResult struct {
	Keys     []KeyEntry           `json:"keys"`
	Agents   []sshagent.AgentInfo `json:"agents"`
	Warnings []ListWarning        `json:"-"`
}

// ListOptions configures cross-platform read-only discovery and test hooks for sshkey.List.
type ListOptions struct {
	HomeDir      string
	SSHDir       string
	TargetOS     string
	EvalCtx      sc.EvalContext
	HasEvalCtx   bool
	AgentOptions sshagent.ListOptions
	ReadDir      func(string) ([]fs.DirEntry, error)
	Stat         func(string) (fs.FileInfo, error)
	ReadFile     func(string) ([]byte, error)
	EvalSymlinks func(string) (string, error)
}

type keyRecord struct {
	path               string
	pubPath            string
	meta               *ParsedKeyMeta
	detectedType       string
	privBytes          []byte
	hasPrivate         bool
	hasPublic          bool
	missing            bool
	passphraseRequired bool
	unreadable         bool
	unreadableErr      string
	usedBy             []string
	inAgent            bool
	agentNames         []string
	inSSHDir           bool
}

// List merges local ~/.ssh keys, statically matched ssh_config IdentityFile references,
// and identities loaded in discovered SSH agents (system + 1Password).
// Strictly read-only: never modifies files, never invokes ssh -G or ssh-keygen,
// never executes Match exec, and never prompts for passphrases.
func List(tree *sc.ConfigTree, opts ListOptions) (*ListResult, error) {
	targetOS := opts.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	homeDir := opts.HomeDir
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	sshDir := opts.SSHDir
	if sshDir == "" && homeDir != "" {
		sshDir = filepath.Join(homeDir, ".ssh")
	}
	evalCtx := opts.EvalCtx
	if !opts.HasEvalCtx {
		evalCtx = hosts.Context()
		if homeDir != "" {
			evalCtx.HomeDir = homeDir
		}
	} else if evalCtx.HomeDir == "" && homeDir != "" {
		evalCtx.HomeDir = homeDir
	}

	readDirFn := opts.ReadDir
	if readDirFn == nil {
		readDirFn = os.ReadDir
	}
	statFn := opts.Stat
	if statFn == nil {
		statFn = os.Stat
	}
	readFileFn := opts.ReadFile
	if readFileFn == nil {
		readFileFn = os.ReadFile
	}
	evalSymlinksFn := opts.EvalSymlinks
	if evalSymlinksFn == nil {
		evalSymlinksFn = filepath.EvalSymlinks
	}

	agentOpts := opts.AgentOptions
	if agentOpts.TargetOS == "" {
		agentOpts.TargetOS = targetOS
	}
	if agentOpts.UserHomeDir == nil && homeDir != "" {
		h := homeDir
		agentOpts.UserHomeDir = func() (string, error) { return h, nil }
	}

	var (
		records    []*keyRecord
		byPathKey  = make(map[string]*keyRecord)
		byRealKey  = make(map[string]*keyRecord)
		warnings   []ListWarning
		warnedFile = make(map[string]bool)
	)

	addUnreadableWarning := func(path, detail string) {
		pk := normalizePathKey(path, targetOS)
		if warnedFile[pk] {
			return
		}
		warnedFile[pk] = true
		warnings = append(warnings, ListWarning{
			Code:   "key_unreadable",
			Target: path,
			Detail: detail,
		})
	}

	realKeyFor := func(p string) string {
		if p == "" {
			return ""
		}
		resolved, err := evalSymlinksFn(p)
		if err != nil || resolved == "" {
			return ""
		}
		return normalizePathKey(absCleanForOS(resolved, targetOS), targetOS)
	}

	registerRecord := func(rec *keyRecord, paths ...string) {
		for _, p := range paths {
			if p == "" {
				continue
			}
			byPathKey[normalizePathKey(p, targetOS)] = rec
			if rk := realKeyFor(p); rk != "" {
				if _, exists := byRealKey[rk]; !exists {
					byRealKey[rk] = rec
				}
			}
		}
	}

	lookupRecord := func(p string) *keyRecord {
		pk := normalizePathKey(p, targetOS)
		if rec, ok := byPathKey[pk]; ok {
			return rec
		}
		if rk := realKeyFor(p); rk != "" {
			if rec, ok := byRealKey[rk]; ok {
				return rec
			}
		}
		return nil
	}

	sshDirAbs := ""
	if sshDir != "" {
		sshDirAbs = absCleanForOS(sshDir, targetOS)
	}
	sshDirKey := normalizePathKey(sshDirAbs, targetOS)
	isInSSHDir := func(absPath string) bool {
		if sshDirKey == "" || absPath == "" {
			return false
		}
		parent := normalizePathKey(dirForOS(absPath, targetOS), targetOS)
		return parent == sshDirKey
	}

	// --- Source 1: Scan direct key files in ~/.ssh ---
	if sshDirAbs != "" {
		entries, err := readDirFn(sshDirAbs)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				addUnreadableWarning(sshDirAbs, err.Error())
			}
		} else {
			type fileCandidate struct {
				name    string
				absPath string
				isPub   bool
			}
			var privCands, pubCands []fileCandidate
			for _, ent := range entries {
				name := ent.Name()
				if name == "" || strings.HasPrefix(name, ".") {
					continue
				}
				fullPath := absCleanForOS(filepath.Join(sshDirAbs, name), targetOS)
				info, serr := statFn(fullPath)
				if serr != nil || info.IsDir() || info.Size() > maxKeyFileBytes {
					continue
				}
				if hasPubSuffix(name, targetOS) {
					pubCands = append(pubCands, fileCandidate{name: name, absPath: fullPath, isPub: true})
				} else {
					privCands = append(privCands, fileCandidate{name: name, absPath: fullPath})
				}
			}

			unreadablePriv := make(map[string]error)
			// Pass 1a: discover private keys in ~/.ssh by header inspection.
			for _, cand := range privCands {
				data, rerr := readFileFn(cand.absPath)
				if rerr != nil {
					if !isKnownSSHNonKeyName(cand.name) {
						unreadablePriv[normalizePathKey(cand.absPath, targetOS)] = rerr
					}
					continue
				}
				if !HasPrivateKeyHeader(data) {
					continue
				}
				if existing := lookupRecord(cand.absPath); existing != nil {
					existing.hasPrivate = true
					if len(existing.privBytes) == 0 {
						existing.privBytes = data
					}
					registerRecord(existing, cand.absPath)
					continue
				}
				rec := &keyRecord{
					path:       cand.absPath,
					privBytes:  data,
					hasPrivate: true,
					inSSHDir:   true,
				}
				records = append(records, rec)
				registerRecord(rec, cand.absPath)
			}

			// Pass 1b: discover .pub files in ~/.ssh and pair with companion private keys when present.
			for _, cand := range pubCands {
				data, rerr := readFileFn(cand.absPath)
				if rerr != nil {
					addUnreadableWarning(cand.absPath, rerr.Error())
					continue
				}
				pubInfo, perr := ParsePublicKeyBytes(cand.absPath, data)
				if perr != nil {
					continue
				}
				pubMeta := publicKeyInfoToMeta(pubInfo)
				basePath := stripPubSuffix(cand.absPath)

				if baseRec := lookupRecord(basePath); baseRec != nil {
					baseRec.hasPublic = true
					baseRec.pubPath = cand.absPath
					baseRec.meta = pubMeta
					registerRecord(baseRec, cand.absPath)
					continue
				}
				// Companion private key exists on disk but could not be read (e.g. 0000 permissions):
				// still pair it with its readable .pub so .pub takes precedence cleanly.
				baseKey := normalizePathKey(basePath, targetOS)
				if _, existedUnreadable := unreadablePriv[baseKey]; existedUnreadable {
					rec := &keyRecord{
						path:       basePath,
						pubPath:    cand.absPath,
						meta:       pubMeta,
						hasPrivate: true,
						hasPublic:  true,
						inSSHDir:   true,
					}
					records = append(records, rec)
					registerRecord(rec, basePath, cand.absPath)
					continue
				}

				if existing := lookupRecord(cand.absPath); existing != nil {
					existing.hasPublic = true
					existing.pubPath = cand.absPath
					if existing.meta == nil {
						existing.meta = pubMeta
					}
					registerRecord(existing, cand.absPath)
					continue
				}
				rec := &keyRecord{
					path:      cand.absPath,
					pubPath:   cand.absPath,
					meta:      pubMeta,
					hasPublic: true,
					inSSHDir:  true,
				}
				records = append(records, rec)
				registerRecord(rec, cand.absPath)
			}

			// Pass 1c: finalize private-only keys (no companion .pub) without prompting for passphrase.
			for _, rec := range records {
				if rec.hasPublic || rec.meta != nil || len(rec.privBytes) == 0 {
					continue
				}
				probe := ProbePrivateKeyBytes(rec.privBytes)
				rec.privBytes = nil
				switch {
				case probe.Meta != nil:
					rec.meta = probe.Meta
				case probe.PassphraseRequired:
					rec.passphraseRequired = true
					rec.detectedType = probe.DetectedType
				case probe.Err != nil:
					rec.unreadable = true
					rec.unreadableErr = probe.Err.Error()
					rec.detectedType = probe.DetectedType
					addUnreadableWarning(rec.path, probe.Err.Error())
				}
			}
		}
	}

	// --- Source 2: Static IdentityFile references across config tree (no ssh -G, no Match exec) ---
	addConfigUsage := func(expandedPath, hostLabel string) {
		if expandedPath == "" {
			return
		}
		absPath := absCleanForOS(expandedPath, targetOS)
		if rec := lookupRecord(absPath); rec != nil {
			rec.usedBy = appendUniqueString(rec.usedBy, hostLabel)
			return
		}

		// If config references X.pub and companion private key X is already tracked, merge onto X.
		if hasPubSuffix(absPath, targetOS) {
			basePath := stripPubSuffix(absPath)
			if baseRec := lookupRecord(basePath); baseRec != nil {
				baseRec.usedBy = appendUniqueString(baseRec.usedBy, hostLabel)
				registerRecord(baseRec, absPath)
				return
			}
		}

		info, serr := statFn(absPath)
		if errors.Is(serr, fs.ErrNotExist) {
			rec := &keyRecord{
				path:     absPath,
				missing:  true,
				usedBy:   []string{hostLabel},
				inSSHDir: isInSSHDir(absPath),
			}
			records = append(records, rec)
			registerRecord(rec, absPath)
			return
		}
		if serr != nil || info.IsDir() {
			detail := "path is a directory"
			if serr != nil {
				detail = serr.Error()
			}
			rec := &keyRecord{
				path:          absPath,
				unreadable:    true,
				unreadableErr: detail,
				usedBy:        []string{hostLabel},
				inSSHDir:      isInSSHDir(absPath),
			}
			records = append(records, rec)
			registerRecord(rec, absPath)
			addUnreadableWarning(absPath, detail)
			return
		}

		// Regular existing file referenced by config (typically outside ~/.ssh, or unindexed).
		if hasPubSuffix(absPath, targetOS) {
			basePath := stripPubSuffix(absPath)
			pubData, rerr := readFileFn(absPath)
			if rerr != nil {
				rec := &keyRecord{
					path:          absPath,
					hasPublic:     true,
					unreadable:    true,
					unreadableErr: rerr.Error(),
					usedBy:        []string{hostLabel},
					inSSHDir:      isInSSHDir(absPath),
				}
				records = append(records, rec)
				registerRecord(rec, absPath)
				addUnreadableWarning(absPath, rerr.Error())
				return
			}
			pubInfo, perr := ParsePublicKeyBytes(absPath, pubData)
			if perr != nil {
				rec := &keyRecord{
					path:          absPath,
					hasPublic:     true,
					unreadable:    true,
					unreadableErr: perr.Error(),
					usedBy:        []string{hostLabel},
					inSSHDir:      isInSSHDir(absPath),
				}
				records = append(records, rec)
				registerRecord(rec, absPath)
				addUnreadableWarning(absPath, perr.Error())
				return
			}
			pubMeta := publicKeyInfoToMeta(pubInfo)
			// Check whether companion private key exists at basePath.
			if baseInfo, berr := statFn(basePath); berr == nil && !baseInfo.IsDir() && baseInfo.Size() <= maxKeyFileBytes {
				if baseData, brerr := readFileFn(basePath); brerr == nil && HasPrivateKeyHeader(baseData) {
					rec := &keyRecord{
						path:       basePath,
						pubPath:    absPath,
						meta:       pubMeta,
						hasPrivate: true,
						hasPublic:  true,
						usedBy:     []string{hostLabel},
						inSSHDir:   isInSSHDir(basePath),
					}
					records = append(records, rec)
					registerRecord(rec, basePath, absPath)
					return
				}
			}
			rec := &keyRecord{
				path:      absPath,
				pubPath:   absPath,
				meta:      pubMeta,
				hasPublic: true,
				usedBy:    []string{hostLabel},
				inSSHDir:  isInSSHDir(absPath),
			}
			records = append(records, rec)
			registerRecord(rec, absPath)
			return
		}

		// Non-.pub existing path referenced by IdentityFile: prefer companion .pub first.
		pubPath := absPath + ".pub"
		rec := &keyRecord{
			path:       absPath,
			hasPrivate: true,
			usedBy:     []string{hostLabel},
			inSSHDir:   isInSSHDir(absPath),
		}
		if pubInfoStat, perr := statFn(pubPath); perr == nil && !pubInfoStat.IsDir() && pubInfoStat.Size() <= maxKeyFileBytes {
			if pubData, rerr := readFileFn(pubPath); rerr == nil {
				if pubInfo, parseErr := ParsePublicKeyBytes(pubPath, pubData); parseErr == nil {
					rec.hasPublic = true
					rec.pubPath = pubPath
					rec.meta = publicKeyInfoToMeta(pubInfo)
					records = append(records, rec)
					registerRecord(rec, absPath, pubPath)
					return
				}
			}
		}

		if info.Size() > maxKeyFileBytes {
			rec.unreadable = true
			rec.unreadableErr = fmt.Sprintf("key file exceeds %d bytes", maxKeyFileBytes)
			records = append(records, rec)
			registerRecord(rec, absPath)
			addUnreadableWarning(absPath, rec.unreadableErr)
			return
		}
		data, rerr := readFileFn(absPath)
		if rerr != nil {
			rec.unreadable = true
			rec.unreadableErr = rerr.Error()
			records = append(records, rec)
			registerRecord(rec, absPath)
			addUnreadableWarning(absPath, rerr.Error())
			return
		}
		probe := ProbePrivateKeyBytes(data)
		switch {
		case probe.Meta != nil:
			rec.meta = probe.Meta
		case probe.PassphraseRequired:
			rec.passphraseRequired = true
			rec.detectedType = probe.DetectedType
		case probe.Recognized && probe.Err != nil:
			rec.unreadable = true
			rec.unreadableErr = probe.Err.Error()
			rec.detectedType = probe.DetectedType
			addUnreadableWarning(absPath, probe.Err.Error())
		default:
			// Fallback: file might be a public key without .pub suffix.
			if pubInfo, perr := ParsePublicKeyBytes(absPath, data); perr == nil {
				rec.hasPrivate = false
				rec.hasPublic = true
				rec.pubPath = absPath
				rec.meta = publicKeyInfoToMeta(pubInfo)
			} else {
				rec.unreadable = true
				rec.unreadableErr = "unrecognized or invalid SSH key file"
				addUnreadableWarning(absPath, rec.unreadableErr)
			}
		}
		records = append(records, rec)
		registerRecord(rec, absPath)
	}

	if tree != nil && tree.Exists && tree.Root != nil {
		collectConfigIdentityFiles(tree, evalCtx, homeDir, targetOS, addConfigUsage)
	}

	// --- Source 3: Discover SSH agents (reusing sshagent.List) and merge by SHA256 fingerprint ---
	agentRes, err := sshagent.List(agentOpts)
	if err != nil {
		return nil, err
	}
	agents := agentRes.Agents
	if agents == nil {
		agents = []sshagent.AgentInfo{}
	}

	byFingerprint := make(map[string][]*keyRecord, len(records))
	for _, rec := range records {
		if rec.meta != nil && rec.meta.FingerprintSHA256 != "" {
			byFingerprint[rec.meta.FingerprintSHA256] = append(byFingerprint[rec.meta.FingerprintSHA256], rec)
		}
	}

	agentOnlyByFP := make(map[string]*keyRecord)
	anyAgentRunning := false
	warnedAgentIssue := false

	for _, ag := range agents {
		switch ag.Status {
		case sshagent.StatusRunning:
			anyAgentRunning = true
			for _, id := range ag.LoadedIdentities {
				meta, perr := ParseWirePublicKey(id.KeyBlob, id.Comment)
				if perr != nil || meta == nil || meta.FingerprintSHA256 == "" {
					continue
				}
				if matched, ok := byFingerprint[meta.FingerprintSHA256]; ok {
					for _, rec := range matched {
						rec.inAgent = true
						rec.agentNames = appendUniqueString(rec.agentNames, ag.Name)
					}
					continue
				}
				if existing, ok := agentOnlyByFP[meta.FingerprintSHA256]; ok {
					existing.agentNames = appendUniqueString(existing.agentNames, ag.Name)
					if existing.meta.Comment == "" && meta.Comment != "" {
						existing.meta.Comment = meta.Comment
					}
					continue
				}
				rec := &keyRecord{
					meta:       meta,
					inAgent:    true,
					agentNames: []string{ag.Name},
				}
				agentOnlyByFP[meta.FingerprintSHA256] = rec
				records = append(records, rec)
			}

		case sshagent.StatusPermissionDenied:
			warnedAgentIssue = true
			warnings = append(warnings, ListWarning{
				Code:   "agent_permission_denied",
				Target: ag.Name,
				Detail: derefString(ag.Error),
			})

		default:
			if ag.Name == sshagent.AgentSystem && ag.Path != nil && *ag.Path != "" && !ag.SharedPipe {
				warnedAgentIssue = true
				warnings = append(warnings, ListWarning{
					Code:   "agent_unavailable",
					Target: ag.Name,
					Detail: derefString(ag.Error),
				})
			} else if ag.Status == sshagent.StatusUnavailable && ag.Error != nil && *ag.Error != "" {
				warnedAgentIssue = true
				warnings = append(warnings, ListWarning{
					Code:   "agent_unavailable",
					Target: ag.Name,
					Detail: *ag.Error,
				})
			} else if ag.EndpointExists {
				warnedAgentIssue = true
				warnings = append(warnings, ListWarning{
					Code:   "agent_unavailable",
					Target: ag.Name,
					Detail: derefString(ag.Error),
				})
			}
		}
	}

	if !anyAgentRunning && !warnedAgentIssue {
		warnings = append(warnings, ListWarning{
			Code: "agent_unavailable",
		})
	}
	for _, aw := range agentRes.Warnings {
		warnings = append(warnings, ListWarning{
			Code:   aw.Code,
			Detail: aw.Detail,
		})
	}

	// Deterministic sort before assembling final entries and missing warnings.
	sort.SliceStable(records, func(i, j int) bool {
		return compareKeyRecords(records[i], records[j], targetOS) < 0
	})

	keys := make([]KeyEntry, 0, len(records))
	var missingWarnings []ListWarning
	for _, rec := range records {
		entry := KeyEntry{
			HasPrivate:         rec.hasPrivate,
			HasPublic:          rec.hasPublic,
			UsedBy:             append([]string{}, rec.usedBy...),
			InAgent:            rec.inAgent,
			PassphraseRequired: rec.passphraseRequired,
			AgentNames:         append([]string{}, rec.agentNames...),
			Unreadable:         rec.unreadable,
			UnreadableErr:      rec.unreadableErr,
		}
		if entry.UsedBy == nil {
			entry.UsedBy = []string{}
		}
		if rec.path != "" {
			p := rec.path
			entry.Path = &p
		}
		if rec.meta != nil {
			if rec.meta.ShortType != "" {
				t := rec.meta.ShortType
				entry.Type = &t
			}
			if rec.meta.Bits > 0 {
				b := rec.meta.Bits
				entry.Bits = &b
			}
			if rec.meta.FingerprintSHA256 != "" {
				fp := rec.meta.FingerprintSHA256
				entry.Fingerprint = &fp
			}
			entry.Comment = rec.meta.Comment
		} else if rec.detectedType != "" {
			t := rec.detectedType
			entry.Type = &t
		}

		switch {
		case rec.missing:
			entry.Status = KeyStatusMissing
			code := CodeMissingIdentityFile
			entry.Code = &code
			missingWarnings = append(missingWarnings, ListWarning{
				Code:   CodeMissingIdentityFile,
				Target: rec.path,
				Detail: strings.Join(entry.UsedBy, ", "),
			})
		case rec.path == "":
			entry.Status = KeyStatusAgent
		case len(entry.UsedBy) > 0:
			entry.Status = KeyStatusInUse
		default:
			entry.Status = KeyStatusUnused
		}

		keys = append(keys, entry)
	}

	allWarnings := make([]ListWarning, 0, len(missingWarnings)+len(warnings))
	allWarnings = append(allWarnings, missingWarnings...)
	allWarnings = append(allWarnings, warnings...)

	return &ListResult{
		Keys:     keys,
		Agents:   agents,
		Warnings: allWarnings,
	}, nil
}

func collectConfigIdentityFiles(
	tree *sc.ConfigTree,
	evalCtx sc.EvalContext,
	homeDir, targetOS string,
	addUsage func(expandedPath, hostLabel string),
) {
	cat := hosts.Index(tree)
	seenAlias := make(map[string]bool, len(cat.Entries))
	aliases := make([]string, 0, len(cat.Entries))
	for _, entry := range cat.Entries {
		if entry.Alias == "" || seenAlias[entry.Alias] {
			continue
		}
		seenAlias[entry.Alias] = true
		aliases = append(aliases, entry.Alias)
	}

	idSpec, _ := sc.LookupEffectiveDirective("IdentityFile")
	consumedPos := make(map[sc.SourcePos]bool)

	// Step A: Statically resolve every concrete host alias (never invokes ssh -G or Match exec).
	for _, alias := range aliases {
		res := tree.Resolve(alias, evalCtx)
		tokCtx := tokenContextFromResolved(res, evalCtx)
		for _, ov := range res.GetAll("IdentityFile") {
			rawVal := strings.TrimSpace(ov.RawValue)
			if ov.IsNone || rawVal == "" || strings.EqualFold(rawVal, "none") {
				continue
			}
			if hasUnresolvedEnvInRaw(rawVal, evalCtx.Env) {
				continue
			}
			if hasUnresolvedPercentInRaw(rawVal, idSpec.TokenMask, tokCtx, true) {
				continue
			}
			expanded := expandIdentityFilePath(ov.Expanded, homeDir, targetOS)
			if expanded == "" {
				continue
			}
			consumedPos[ov.Source] = true
			addUsage(expanded, alias)
		}
	}

	// Step B: Pick up any static IdentityFile in global preamble or wildcard Host blocks
	// that matched zero concrete hosts (e.g. config with only Host * or Host *.corp).
	hostIndepCtx := sc.TokenContext{
		LocalUser:      evalCtx.LocalUser,
		LocalHost:      evalCtx.LocalHost,
		LocalHostShort: evalCtx.LocalHostShort,
		HomeDir:        evalCtx.HomeDir,
		LocalUID:       evalCtx.LocalUID,
		Env:            evalCtx.Env,
	}
	if hostIndepCtx.HomeDir == "" {
		hostIndepCtx.HomeDir = homeDir
	}

	seenDoc := make(map[string]bool, len(tree.Files))
	for _, doc := range tree.Files {
		if doc == nil {
			continue
		}
		docKey := doc.Canonical
		if docKey == "" {
			docKey = absCleanForOS(doc.Path, targetOS)
		}
		if seenDoc[docKey] {
			continue
		}
		seenDoc[docKey] = true

		for _, sec := range doc.Sections {
			labels := fallbackSectionLabels(sec)
			if len(labels) == 0 {
				continue
			}
			for _, node := range sec.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok || dir.Invalid || dir.Unknown || dir.CanonicalKey != "IdentityFile" || len(dir.Args) == 0 {
					continue
				}
				if consumedPos[dir.Pos()] {
					continue
				}
				rawVal := strings.TrimSpace(dir.Args[0].Value)
				if rawVal == "" || strings.EqualFold(rawVal, "none") {
					continue
				}
				if hasUnresolvedEnvInRaw(rawVal, evalCtx.Env) || usesHostDependentToken(rawVal) {
					continue
				}
				if hasUnresolvedPercentInRaw(rawVal, dir.Spec.TokenMask, hostIndepCtx, false) {
					continue
				}
				expanded := expandIdentityFilePath(sc.ExpandTokens(dir.Spec, rawVal, hostIndepCtx), homeDir, targetOS)
				if expanded == "" {
					continue
				}
				for _, label := range labels {
					addUsage(expanded, label)
				}
			}
		}
	}
}

func fallbackSectionLabels(sec *sc.Section) []string {
	if sec == nil {
		return nil
	}
	switch sec.Kind {
	case sc.SectionGlobal:
		return []string{"*"}
	case sc.SectionHost:
		var labels []string
		for _, p := range sec.Patterns {
			if p.Negated || p.Pattern == "" {
				continue
			}
			labels = appendUniqueString(labels, p.Pattern)
		}
		return labels
	default:
		// Static Match blocks that match concrete hosts are already handled in Step A;
		// dynamic Match blocks (exec/canonical/localnetwork) are intentionally never executed.
		return nil
	}
}

func tokenContextFromResolved(res *sc.ResolvedConfig, evalCtx sc.EvalContext) sc.TokenContext {
	port := "22"
	if v, ok := res.Get("Port"); ok && v.RawValue != "" {
		port = v.RawValue
	}
	remoteUser := evalCtx.User
	if v, ok := res.Get("User"); ok && v.RawValue != "" {
		remoteUser = v.RawValue
	}
	if remoteUser == "" {
		remoteUser = evalCtx.LocalUser
	}
	hostKeyAlias := ""
	if v, ok := res.Get("HostKeyAlias"); ok {
		hostKeyAlias = v.RawValue
	}
	proxyJump := ""
	if v, ok := res.Get("ProxyJump"); ok {
		proxyJump = v.RawValue
	}
	return sc.TokenContext{
		OriginalHost:   res.OriginalHost,
		RemoteHost:     res.EffectiveHost,
		RemotePort:     port,
		RemoteUser:     remoteUser,
		LocalUser:      evalCtx.LocalUser,
		LocalHost:      evalCtx.LocalHost,
		LocalHostShort: evalCtx.LocalHostShort,
		HomeDir:        evalCtx.HomeDir,
		LocalUID:       evalCtx.LocalUID,
		HostKeyAlias:   hostKeyAlias,
		ProxyJump:      proxyJump,
		Env:            evalCtx.Env,
	}
}

func usesHostDependentToken(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' || i+1 >= len(raw) {
			continue
		}
		tok := raw[i+1]
		i++
		switch tok {
		case 'n', 'h', 'p', 'r', 'k', 'j', 'C':
			return true
		}
	}
	return false
}

func hasUnresolvedEnvInRaw(raw string, env func(string) (string, bool)) bool {
	for i := 0; i < len(raw); {
		if i+1 < len(raw) && raw[i] == '$' && raw[i+1] == '{' {
			end := strings.IndexByte(raw[i+2:], '}')
			if end != -1 {
				name := raw[i+2 : i+2+end]
				if env == nil {
					return true
				}
				if _, ok := env(name); !ok {
					return true
				}
				i += 2 + end + 1
				continue
			}
		}
		i++
	}
	return false
}

func hasUnresolvedPercentInRaw(raw string, mask sc.TokenMask, ctx sc.TokenContext, hasHost bool) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '%' || i+1 >= len(raw) {
			continue
		}
		tok := raw[i+1]
		i++
		switch tok {
		case '%':
			continue
		case 'd':
			if mask&sc.Tokend == 0 || ctx.HomeDir == "" {
				return true
			}
		case 'u':
			if mask&sc.Tokenu == 0 || ctx.LocalUser == "" {
				return true
			}
		case 'i':
			if mask&sc.Tokeni == 0 || ctx.LocalUID == "" {
				return true
			}
		case 'l':
			if mask&sc.Tokenl == 0 || ctx.LocalHost == "" {
				return true
			}
		case 'L':
			if mask&sc.TokenL == 0 || (ctx.LocalHostShort == "" && ctx.LocalHost == "") {
				return true
			}
		case 'n':
			if !hasHost || mask&sc.Tokenn == 0 || ctx.OriginalHost == "" {
				return true
			}
		case 'h':
			if !hasHost || mask&sc.Tokenh == 0 || (ctx.RemoteHost == "" && ctx.OriginalHost == "") {
				return true
			}
		case 'p':
			if !hasHost || mask&sc.Tokenp == 0 {
				return true
			}
		case 'r':
			if !hasHost || mask&sc.Tokenr == 0 || (ctx.RemoteUser == "" && ctx.LocalUser == "") {
				return true
			}
		case 'k':
			if !hasHost || mask&sc.Tokenk == 0 || (ctx.HostKeyAlias == "" && ctx.OriginalHost == "") {
				return true
			}
		case 'j':
			if !hasHost || mask&sc.Tokenj == 0 {
				return true
			}
		case 'C':
			if !hasHost || mask&sc.TokenC == 0 || ctx.LocalHost == "" {
				return true
			}
		default:
			return true
		}
	}
	return false
}

func expandIdentityFilePath(val, homeDir, targetOS string) string {
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if homeDir != "" {
		switch {
		case val == "~":
			val = homeDir
		case strings.HasPrefix(val, "~/"):
			val = joinForOS(homeDir, val[2:], targetOS)
		case strings.HasPrefix(val, `~\`):
			val = joinForOS(homeDir, strings.ReplaceAll(val[2:], `\`, "/"), targetOS)
		}
	}
	return val
}

func joinForOS(base, relSlash, targetOS string) string {
	if targetOS == "windows" && runtime.GOOS != "windows" {
		sep := `\`
		if !strings.Contains(base, `\`) {
			sep = "/"
		}
		trimmedBase := strings.TrimRight(base, `/\`)
		rel := strings.TrimLeft(relSlash, `/\`)
		if sep == `\` {
			rel = strings.ReplaceAll(rel, "/", `\`)
		}
		if rel == "" {
			return trimmedBase
		}
		return trimmedBase + sep + rel
	}
	return filepath.Join(base, filepath.FromSlash(relSlash))
}

func absCleanForOS(p, targetOS string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if targetOS == "windows" && runtime.GOOS != "windows" && isWindowsAbsPath(p) {
		// Preserve synthetic Windows paths cleanly during cross-OS tests on Unix.
		return cleanWindowsPath(p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		return filepath.Clean(abs)
	}
	return filepath.Clean(p)
}

func isWindowsAbsPath(p string) bool {
	if len(p) >= 3 && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return strings.HasPrefix(p, `\\`)
}

func cleanWindowsPath(p string) string {
	if strings.HasPrefix(p, `\\`) {
		rest := strings.ReplaceAll(p[2:], "/", `\`)
		return `\\` + strings.TrimPrefix(filepath.Clean(strings.ReplaceAll(rest, `\`, "/")), "/")
	}
	drive := p[:2]
	rest := strings.ReplaceAll(p[2:], `\`, "/")
	cleaned := filepath.Clean("/" + rest)
	return drive + strings.ReplaceAll(cleaned, "/", `\`)
}

func dirForOS(p, targetOS string) string {
	if targetOS == "windows" {
		s := strings.ReplaceAll(p, `\`, "/")
		return filepath.Dir(s)
	}
	return filepath.Dir(p)
}

func normalizePathKey(p, targetOS string) string {
	if p == "" {
		return ""
	}
	if targetOS == "windows" {
		s := strings.ReplaceAll(p, `\`, "/")
		return strings.ToLower(filepath.Clean(s))
	}
	return filepath.Clean(p)
}

func hasPubSuffix(name, targetOS string) bool {
	if targetOS == "windows" {
		return strings.HasSuffix(strings.ToLower(name), ".pub")
	}
	return strings.HasSuffix(name, ".pub")
}

func stripPubSuffix(path string) string {
	if len(path) >= 4 && strings.EqualFold(path[len(path)-4:], ".pub") {
		return path[:len(path)-4]
	}
	return path
}

func isKnownSSHNonKeyName(name string) bool {
	switch strings.ToLower(name) {
	case "config", "known_hosts", "known_hosts.old", "authorized_keys", "authorized_keys2", "environment", "rc":
		return true
	default:
		return false
	}
}

func publicKeyInfoToMeta(info *PublicKeyInfo) *ParsedKeyMeta {
	if info == nil {
		return nil
	}
	return &ParsedKeyMeta{
		KeyType:           info.KeyType,
		ShortType:         info.ShortKeyType,
		Bits:              info.Bits,
		FingerprintSHA256: info.FingerprintSHA256,
		Comment:           info.Comment,
	}
}

func compareKeyRecords(a, b *keyRecord, targetOS string) int {
	aAgentOnly := a.path == ""
	bAgentOnly := b.path == ""
	if aAgentOnly != bAgentOnly {
		if aAgentOnly {
			return 1
		}
		return -1
	}
	if aAgentOnly {
		afp, bfp := "", ""
		ac, bc := "", ""
		if a.meta != nil {
			afp, ac = a.meta.FingerprintSHA256, a.meta.Comment
		}
		if b.meta != nil {
			bfp, bc = b.meta.FingerprintSHA256, b.meta.Comment
		}
		if afp != bfp {
			return strings.Compare(afp, bfp)
		}
		return strings.Compare(ac, bc)
	}
	if a.inSSHDir != b.inSSHDir {
		if a.inSSHDir {
			return -1
		}
		return 1
	}
	ak := normalizePathKey(a.path, targetOS)
	bk := normalizePathKey(b.path, targetOS)
	return strings.Compare(ak, bk)
}

func appendUniqueString(list []string, val string) []string {
	if val == "" {
		return list
	}
	for _, item := range list {
		if item == val {
			return list
		}
	}
	return append(list, val)
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
