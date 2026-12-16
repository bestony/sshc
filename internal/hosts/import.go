package hosts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

var importUTF8BOM = []byte{0xEF, 0xBB, 0xBF}

var metaKeyPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*$`)

// ImportRequest describes a presentation-independent JSON host import request.
type ImportRequest struct {
	RawJSON       []byte
	TargetFile    string
	TargetFileSet bool
	Overwrite     bool
	HomeDir       string
	TargetOS      string
	Getenv        func(string) string
	UserHomeDir   func() (string, error)
	Now           func() time.Time
	LoadOpts      []sc.LoadOption
}

// ImportHostMeta holds parsed # sshc: metadata fields from an imported JSON host record.
type ImportHostMeta struct {
	Tags       []string
	Group      *string
	Desc       *string
	Auth       *string
	Knock      *KnockMeta
	KnockDelay *string
	Tunnels    []TunnelMeta
	Extra      map[string]string
}

// ImportHost represents a single host object decoded from an sshc/v1 envelope or bare array.
type ImportHost struct {
	Alias                string
	HostName             *string
	User                 *string
	Port                 *int
	Options              []Setting
	Meta                 *ImportHostMeta
	HadPlaintextPassword bool
}

// ImportFilePlan holds before/after lossless bytes and pre-commit snapshot state for one file.
type ImportFilePlan struct {
	File        string
	Canonical   string
	Before      []byte
	After       []byte
	Existed     bool
	info        os.FileInfo
	permissions string
}

// Diff returns the unified diff for this single file plan (empty when unchanged).
func (f ImportFilePlan) Diff() string {
	return safewrite.UnifiedDiff(f.File, f.Before, f.After, f.Existed, false)
}

// ImportPlan is a validated, presentation-independent lossless import plan.
type ImportPlan struct {
	Command     string
	TargetFile  string
	Added       []string
	Overwritten []string
	Skipped     []string
	Changed     bool
	Warnings    []PlanWarning
	Files       []ImportFilePlan
	Verify      VerifyOptions
	BackupKeep  int
	tree        *sc.ConfigTree
	loadOpts    []sc.LoadOption
	getenv      func(string) string
	userHomeDir func() (string, error)
	now         func() time.Time
}

// ImportCommitResult reports the outcome and backup paths of a committed ImportPlan.
type ImportCommitResult struct {
	Changed        bool
	Backups        []string
	VerifyWarnings []VerifyWarning
}

// Diff returns the concatenated unified diff across all modified files in the import plan.
func (p *ImportPlan) Diff() string {
	if p == nil || !p.Changed {
		return ""
	}
	var out strings.Builder
	for _, f := range p.Files {
		d := f.Diff()
		if d == "" {
			continue
		}
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
			out.WriteByte('\n')
		}
		out.WriteString(d)
	}
	return out.String()
}

type validatedImportHost struct {
	alias            string
	options          []Setting
	metaLine         string
	passwordStripped bool
}

// ParseImportJSON decodes UTF-8 JSON (with optional UTF-8 BOM) in either sshc/v1 envelope form
// (matching `sshc export` and `sshc ls --json`) or bare JSON array form (`[...]`), rejecting
// trailing tokens, malformed envelopes, or invalid field types with invalid_value.
func ParseImportJSON(raw []byte) ([]ImportHost, error) {
	trimmed := bytes.TrimPrefix(raw, importUTF8BOM)
	trimmed = bytes.TrimSpace(trimmed)
	if len(trimmed) == 0 {
		return nil, &Error{Code: "invalid_value", Detail: "empty JSON input"}
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root json.RawMessage
	if err := dec.Decode(&root); err != nil {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("invalid JSON: %v", err)}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &Error{Code: "invalid_value", Detail: "unexpected trailing content after JSON value"}
	}

	rootTrimmed := bytes.TrimSpace(root)
	if len(rootTrimmed) == 0 {
		return nil, &Error{Code: "invalid_value", Detail: "empty JSON input"}
	}

	var rawHosts []json.RawMessage
	switch rootTrimmed[0] {
	case '[':
		if err := json.Unmarshal(rootTrimmed, &rawHosts); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("invalid host array: %v", err)}
		}
	case '{':
		var env map[string]json.RawMessage
		if err := json.Unmarshal(rootTrimmed, &env); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("invalid JSON object: %v", err)}
		}
		schemaRaw, hasSchema := env["schema"]
		if !hasSchema {
			return nil, &Error{Code: "invalid_value", Detail: `expected sshc/v1 envelope with "schema": "sshc/v1" or JSON array of hosts`}
		}
		schemaVal, err := decodeStrictJSONString(schemaRaw)
		if err != nil || schemaVal != "sshc/v1" {
			return nil, &Error{Code: "invalid_value", Detail: `unsupported or invalid envelope "schema" (expected "sshc/v1")`}
		}
		okRaw, hasOK := env["ok"]
		if !hasOK {
			return nil, &Error{Code: "invalid_value", Detail: `envelope missing "ok" boolean`}
		}
		var okVal bool
		if err := json.Unmarshal(okRaw, &okVal); err != nil || !okVal {
			return nil, &Error{Code: "invalid_value", Detail: `envelope must have "ok": true`}
		}
		dataRaw, hasData := env["data"]
		if !hasData || isJSONNull(dataRaw) {
			return nil, &Error{Code: "invalid_value", Detail: `envelope missing non-null "data" object`}
		}
		dataTrimmed := bytes.TrimSpace(dataRaw)
		if len(dataTrimmed) == 0 || dataTrimmed[0] != '{' {
			return nil, &Error{Code: "invalid_value", Detail: `envelope "data" must be a JSON object`}
		}
		var dataObj map[string]json.RawMessage
		if err := json.Unmarshal(dataTrimmed, &dataObj); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf(`invalid envelope "data": %v`, err)}
		}
		hostsRaw, hasHosts := dataObj["hosts"]
		if !hasHosts || isJSONNull(hostsRaw) {
			return nil, &Error{Code: "invalid_value", Detail: `envelope "data" missing "hosts" array`}
		}
		hostsTrimmed := bytes.TrimSpace(hostsRaw)
		if len(hostsTrimmed) == 0 || hostsTrimmed[0] != '[' {
			return nil, &Error{Code: "invalid_value", Detail: `envelope "data.hosts" must be a JSON array`}
		}
		if err := json.Unmarshal(hostsTrimmed, &rawHosts); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf(`invalid "data.hosts" array: %v`, err)}
		}
	default:
		return nil, &Error{Code: "invalid_value", Detail: "expected sshc/v1 envelope or JSON array of hosts"}
	}

	hosts := make([]ImportHost, 0, len(rawHosts))
	for i, item := range rawHosts {
		h, err := decodeImportHost(i, item)
		if err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func decodeStrictJSONString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", errors.New("expected JSON string")
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", err
	}
	return s, nil
}

func decodeStrictJSONPort(raw json.RawMessage) (int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] == '"' || trimmed[0] == '-' || trimmed[0] == '+' {
		return 0, errors.New("expected integer 1-65535")
	}
	for _, b := range trimmed {
		if b < '0' || b > '9' {
			return 0, errors.New("expected integer 1-65535")
		}
	}
	n, err := strconv.ParseUint(string(trimmed), 10, 16)
	if err != nil || n == 0 {
		return 0, errors.New("port out of range 1-65535")
	}
	return int(n), nil
}

func decodeStrictJSONStringSlice(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("expected JSON string array")
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(elems))
	for _, el := range elems {
		s, err := decodeStrictJSONString(el)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func decodeImportHost(index int, raw json.RawMessage) (ImportHost, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d] must be a JSON object", index)}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d]: %v", index, err)}
	}

	var h ImportHost
	for k, v := range obj {
		if strings.EqualFold(k, "password") && !isJSONNull(v) {
			h.HadPlaintextPassword = true
		}
	}

	aliasRaw, hasAlias := obj["alias"]
	if !hasAlias {
		return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].alias is required", index)}
	}
	alias, err := decodeStrictJSONString(aliasRaw)
	if err != nil {
		return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].alias must be a string", index)}
	}
	h.Alias = alias

	if rawVal, ok := obj["hostname"]; ok && !isJSONNull(rawVal) {
		s, err := decodeStrictJSONString(rawVal)
		if err != nil {
			return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].hostname must be a string", index)}
		}
		h.HostName = &s
	}
	if rawVal, ok := obj["user"]; ok && !isJSONNull(rawVal) {
		s, err := decodeStrictJSONString(rawVal)
		if err != nil {
			return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].user must be a string", index)}
		}
		h.User = &s
	}
	if rawVal, ok := obj["port"]; ok && !isJSONNull(rawVal) {
		p, err := decodeStrictJSONPort(rawVal)
		if err != nil {
			return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].port: %v", index, err)}
		}
		h.Port = &p
	}

	if rawOpts, ok := obj["options"]; ok && !isJSONNull(rawOpts) {
		optsTrimmed := bytes.TrimSpace(rawOpts)
		if len(optsTrimmed) == 0 || optsTrimmed[0] != '[' {
			return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options must be an array", index)}
		}
		var optItems []json.RawMessage
		if err := json.Unmarshal(optsTrimmed, &optItems); err != nil {
			return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options: %v", index, err)}
		}
		h.Options = make([]Setting, 0, len(optItems))
		for j, optRaw := range optItems {
			optTrimmed := bytes.TrimSpace(optRaw)
			if len(optTrimmed) == 0 || optTrimmed[0] != '{' {
				return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] must be an object", index, j)}
			}
			var optObj map[string]json.RawMessage
			if err := json.Unmarshal(optTrimmed, &optObj); err != nil {
				return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d]: %v", index, j, err)}
			}
			keyRaw, hasKey := optObj["key"]
			valRaw, hasVal := optObj["value"]
			if !hasKey || !hasVal {
				return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] requires string key and value", index, j)}
			}
			key, kerr := decodeStrictJSONString(keyRaw)
			val, verr := decodeStrictJSONString(valRaw)
			if kerr != nil || verr != nil {
				return ImportHost{}, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] requires string key and value", index, j)}
			}
			h.Options = append(h.Options, Setting{Key: key, Value: val})
		}
	}

	if rawMeta, ok := obj["meta"]; ok && !isJSONNull(rawMeta) {
		meta, err := decodeImportMeta(index, rawMeta)
		if err != nil {
			return ImportHost{}, err
		}
		h.Meta = meta
	}

	return h, nil
}

func decodeImportMeta(index int, raw json.RawMessage) (*ImportHostMeta, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta must be a JSON object", index)}
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta: %v", index, err)}
	}

	meta := &ImportHostMeta{}
	if v, ok := obj["tags"]; ok && !isJSONNull(v) {
		tags, err := decodeStrictJSONStringSlice(v)
		if err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tags: %v", index, err)}
		}
		meta.Tags = tags
	}
	if v, ok := obj["group"]; ok && !isJSONNull(v) {
		s, err := decodeStrictJSONString(v)
		if err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.group must be a string", index)}
		}
		meta.Group = &s
	}
	if v, ok := obj["desc"]; ok && !isJSONNull(v) {
		s, err := decodeStrictJSONString(v)
		if err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.desc must be a string", index)}
		}
		meta.Desc = &s
	}
	if v, ok := obj["auth"]; ok && !isJSONNull(v) {
		s, err := decodeStrictJSONString(v)
		if err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.auth must be a string", index)}
		}
		meta.Auth = &s
	}
	if v, ok := obj["knock"]; ok && !isJSONNull(v) {
		kt := bytes.TrimSpace(v)
		if len(kt) == 0 || kt[0] != '{' {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock must be a JSON object", index)}
		}
		var kObj map[string]json.RawMessage
		if err := json.Unmarshal(kt, &kObj); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock: %v", index, err)}
		}
		storeRaw, hasStore := kObj["store"]
		if !hasStore {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock.store is required", index)}
		}
		store, err := decodeStrictJSONString(storeRaw)
		if err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock.store must be a string", index)}
		}
		km := &KnockMeta{Store: store}
		if seqRaw, ok := kObj["sequence"]; ok && !isJSONNull(seqRaw) {
			seq, err := decodeStrictJSONStringSlice(seqRaw)
			if err != nil {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock.sequence: %v", index, err)}
			}
			km.Sequence = seq
		}
		meta.Knock = km
	}
	if v, ok := obj["knock_delay"]; ok && !isJSONNull(v) {
		s, err := decodeStrictJSONString(v)
		if err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock_delay must be a string", index)}
		}
		meta.KnockDelay = &s
	}
	if v, ok := obj["tunnels"]; ok && !isJSONNull(v) {
		tt := bytes.TrimSpace(v)
		if len(tt) == 0 || tt[0] != '[' {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels must be an array", index)}
		}
		var rawTunnels []json.RawMessage
		if err := json.Unmarshal(tt, &rawTunnels); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels: %v", index, err)}
		}
		meta.Tunnels = make([]TunnelMeta, 0, len(rawTunnels))
		for j, tr := range rawTunnels {
			trt := bytes.TrimSpace(tr)
			if len(trt) == 0 || trt[0] != '{' {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels[%d] must be an object", index, j)}
			}
			var tObj map[string]json.RawMessage
			if err := json.Unmarshal(trt, &tObj); err != nil {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels[%d]: %v", index, j, err)}
			}
			nameRaw, hasName := tObj["name"]
			typeRaw, hasType := tObj["type"]
			specRaw, hasSpec := tObj["spec"]
			if !hasName || !hasType || !hasSpec {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels[%d] requires name, type, and spec", index, j)}
			}
			name, nerr := decodeStrictJSONString(nameRaw)
			typ, terr := decodeStrictJSONString(typeRaw)
			spec, serr := decodeStrictJSONString(specRaw)
			if nerr != nil || terr != nil || serr != nil {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels[%d] requires string name, type, and spec", index, j)}
			}
			meta.Tunnels = append(meta.Tunnels, TunnelMeta{
				Name: name,
				Type: TunnelType(typ),
				Spec: spec,
			})
		}
	}
	if v, ok := obj["extra"]; ok && !isJSONNull(v) {
		et := bytes.TrimSpace(v)
		if len(et) == 0 || et[0] != '{' {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.extra must be a JSON object", index)}
		}
		var eObj map[string]json.RawMessage
		if err := json.Unmarshal(et, &eObj); err != nil {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.extra: %v", index, err)}
		}
		meta.Extra = make(map[string]string, len(eObj))
		for k, rawVal := range eObj {
			sv, err := decodeStrictJSONString(rawVal)
			if err != nil {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.extra[%q] must be a string", index, k)}
			}
			meta.Extra[k] = sv
		}
	}
	return meta, nil
}

func validateImportOption(index, optIdx int, s Setting) (Setting, *sc.Directive, error) {
	if s.Key == "" ||
		strings.IndexFunc(s.Key, unicode.IsControl) >= 0 ||
		strings.IndexFunc(s.Key, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(s.Key, "=\"'#") {
		return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d].key %q", index, optIdx, s.Key)}
	}
	if !plain(s.Value) || strings.TrimSpace(s.Value) == "" {
		return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d].value for %s", index, optIdx, s.Key)}
	}
	key := s.Key
	if spec, ok := showRegistry.Lookup(s.Key); ok {
		if spec.Kind == sc.ValueControl {
			return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d]: control directive %q is not allowed", index, optIdx, s.Key)}
		}
		key = spec.EffectiveCanonical()
	}
	d := sc.ParseBytes("", []byte(key+" "+s.Value))
	for _, diag := range d.Diagnostics {
		if diag.Severity == sc.SeverityError {
			return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] (%s): %s", index, optIdx, key, diag.Message)}
		}
	}
	parsed := d.AllDirectives()
	if len(parsed) != 1 || parsed[0].Invalid || parsed[0].Spec.Kind == sc.ValueControl || parsed[0].InlineComment != "" {
		return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] (%s)", index, optIdx, key)}
	}
	dir := parsed[0]
	if key == "Port" {
		if len(dir.Args) != 1 {
			return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] Port", index, optIdx)}
		}
		rawPort := dir.Args[0].Value
		if strings.HasPrefix(rawPort, "+") || strings.HasPrefix(rawPort, "-") {
			return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] Port %q", index, optIdx, rawPort)}
		}
		n, err := strconv.ParseUint(rawPort, 10, 16)
		if err != nil || n == 0 {
			return Setting{}, nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].options[%d] Port %q", index, optIdx, rawPort)}
		}
	}
	return Setting{Key: key, Value: s.Value}, dir, nil
}

func validateAllImportHosts(hosts []ImportHost) ([]validatedImportHost, error) {
	seenAliases := make(map[string]bool, len(hosts))
	out := make([]validatedImportHost, 0, len(hosts))

	for i, h := range hosts {
		if !concrete(h.Alias) {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].alias %q", i, h.Alias)}
		}
		if seenAliases[h.Alias] {
			return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("duplicate alias %q in import input", h.Alias)}
		}
		seenAliases[h.Alias] = true

		validatedOpts := make([]Setting, 0, len(h.Options))
		var (
			hasHostName   bool
			firstHostName string
			hasUser       bool
			firstUser     string
			hasPort       bool
			firstPort     uint16
		)
		for j, opt := range h.Options {
			v, dir, err := validateImportOption(i, j, opt)
			if err != nil {
				return nil, err
			}
			validatedOpts = append(validatedOpts, v)
			if !dir.Unknown && len(dir.Args) > 0 {
				switch dir.CanonicalKey {
				case "HostName":
					if !hasHostName {
						hasHostName = true
						firstHostName = dir.Args[0].Value
					}
				case "User":
					if !hasUser {
						hasUser = true
						firstUser = dir.Args[0].Value
					}
				case "Port":
					if !hasPort {
						if n, parseErr := strconv.ParseUint(dir.Args[0].Value, 10, 16); parseErr == nil {
							hasPort = true
							firstPort = uint16(n)
						}
					}
				}
			}
		}

		// Validate top-level hostname/user/port and reconcile with options.
		var synthesized []Setting
		if h.HostName != nil {
			if !plain(*h.HostName) || strings.TrimSpace(*h.HostName) == "" {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].hostname", i)}
			}
			formatted := FormatDirectiveValue(*h.HostName)
			s, dir, err := validateImportOption(i, -1, Setting{Key: "HostName", Value: formatted})
			if err != nil || len(dir.Args) != 1 || dir.Args[0].Value != *h.HostName {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].hostname %q", i, *h.HostName)}
			}
			if hasHostName {
				if firstHostName != *h.HostName {
					return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].hostname conflicts with options HostName", i)}
				}
			} else {
				synthesized = append(synthesized, s)
			}
		}
		if h.User != nil {
			if !plain(*h.User) || strings.TrimSpace(*h.User) == "" {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].user", i)}
			}
			formatted := FormatDirectiveValue(*h.User)
			s, dir, err := validateImportOption(i, -1, Setting{Key: "User", Value: formatted})
			if err != nil || len(dir.Args) != 1 || dir.Args[0].Value != *h.User {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].user %q", i, *h.User)}
			}
			if hasUser {
				if firstUser != *h.User {
					return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].user conflicts with options User", i)}
				}
			} else {
				synthesized = append(synthesized, s)
			}
		}
		if h.Port != nil {
			if *h.Port < 1 || *h.Port > 65535 {
				return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].port %d", i, *h.Port)}
			}
			if hasPort {
				if int(firstPort) != *h.Port {
					return nil, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].port conflicts with options Port", i)}
				}
			} else {
				synthesized = append(synthesized, Setting{Key: "Port", Value: strconv.Itoa(*h.Port)})
			}
		}
		finalOpts := append(synthesized, validatedOpts...)

		metaLine, passwordStripped, err := buildValidatedImportMetaLine(i, h.Meta, h.HadPlaintextPassword)
		if err != nil {
			return nil, err
		}

		out = append(out, validatedImportHost{
			alias:            h.Alias,
			options:          finalOpts,
			metaLine:         metaLine,
			passwordStripped: passwordStripped,
		})
	}
	return out, nil
}

func buildValidatedImportMetaLine(index int, meta *ImportHostMeta, hadPlaintextPassword bool) (string, bool, error) {
	passwordStripped := hadPlaintextPassword
	if meta == nil {
		return "", passwordStripped, nil
	}
	var fields []string

	if len(meta.Tags) > 0 {
		for j, tag := range meta.Tags {
			if strings.TrimSpace(tag) == "" || strings.Contains(tag, ",") || strings.IndexFunc(tag, unicode.IsControl) >= 0 {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tags[%d] %q", index, j, tag)}
			}
		}
		fields = append(fields, encodeField("tags", strings.Join(meta.Tags, ",")))
	}
	if meta.Group != nil {
		if strings.TrimSpace(*meta.Group) == "" || strings.IndexFunc(*meta.Group, unicode.IsControl) >= 0 {
			return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.group %q", index, *meta.Group)}
		}
		fields = append(fields, encodeField("group", *meta.Group))
	}
	if meta.Desc != nil {
		if _, err := ValidateDesc(*meta.Desc); err != nil {
			return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.desc", index)}
		}
		fields = append(fields, encodeField("desc", *meta.Desc))
	}
	if meta.Auth != nil {
		if strings.TrimSpace(*meta.Auth) == "" || strings.IndexFunc(*meta.Auth, unicode.IsControl) >= 0 {
			return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.auth %q", index, *meta.Auth)}
		}
		if *meta.Auth == "password" {
			passwordStripped = true
		} else {
			fields = append(fields, encodeField("auth", *meta.Auth))
		}
	}
	if meta.Knock != nil {
		switch meta.Knock.Store {
		case "config":
			seq, err := ParseKnockSequence(meta.Knock.Sequence)
			if err != nil {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock: %v", index, err)}
			}
			fields = append(fields, encodeField("knock", strings.Join(seq, ",")))
		case "keyring":
			if len(meta.Knock.Sequence) > 0 {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock: keyring store must not include sequence", index)}
			}
			fields = append(fields, "knock=keyring")
		default:
			return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock.store %q", index, meta.Knock.Store)}
		}
	}
	if meta.KnockDelay != nil {
		if strings.TrimSpace(*meta.KnockDelay) == "" || strings.IndexFunc(*meta.KnockDelay, unicode.IsControl) >= 0 {
			return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock_delay %q", index, *meta.KnockDelay)}
		}
		d, err := time.ParseDuration(*meta.KnockDelay)
		if err != nil || d <= 0 {
			return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.knock_delay %q", index, *meta.KnockDelay)}
		}
		fields = append(fields, encodeField("knock-delay", *meta.KnockDelay))
	}
	if len(meta.Tunnels) > 0 {
		seenTunnels := make(map[string]bool, len(meta.Tunnels))
		for j, tm := range meta.Tunnels {
			if err := ValidateTunnelName(tm.Name); err != nil {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels[%d].name %q", index, j, tm.Name)}
			}
			if seenTunnels[tm.Name] {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels: duplicate tunnel name %q", index, tm.Name)}
			}
			seenTunnels[tm.Name] = true
			cleanSpec, err := ParseTunnelSpec(tm.Type, tm.Spec)
			if err != nil {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.tunnels[%d]: %v", index, j, err)}
			}
			fields = append(fields, encodeField(TunnelMetaKey(tm.Name), EncodeTunnelValue(tm.Type, cleanSpec)))
		}
	}
	if len(meta.Extra) > 0 {
		keys := make([]string, 0, len(meta.Extra))
		for k := range meta.Extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !metaKeyPattern.MatchString(k) || isReservedImportMetaKey(k) {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.extra key %q", index, k)}
			}
			v := meta.Extra[k]
			if strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta.extra[%q]", index, k)}
			}
			fields = append(fields, encodeField(k, v))
		}
	}

	if len(fields) == 0 {
		return "", passwordStripped, nil
	}
	line := metaPrefix + " " + strings.Join(fields, " ")
	if _, ok := parseMetadata(line); !ok {
		return "", false, &Error{Code: "invalid_value", Detail: fmt.Sprintf("host[%d].meta cannot be encoded safely", index)}
	}
	return line, passwordStripped, nil
}

func isReservedImportMetaKey(k string) bool {
	switch k {
	case "tags", "group", "desc", "auth", "knock", "knock-delay":
		return true
	default:
		return strings.HasPrefix(k, "tunnel.")
	}
}

func renderImportedHostBlock(vh validatedImportHost, headerIndent, bodyIndent, eol string) string {
	var rows []string
	if vh.metaLine != "" {
		rows = append(rows, headerIndent+vh.metaLine)
	}
	rows = append(rows, headerIndent+"Host "+vh.alias)
	for _, opt := range vh.options {
		rows = append(rows, bodyIndent+opt.Key+" "+opt.Value)
	}
	return strings.Join(rows, eol) + eol
}

// renderOverwrittenHostBlock renders an overwritten single-alias Host block while preserving
// any trailing comment on the Host header, indented body comments, and control directives
// (such as conditional Include) inside the original block in their original relative scope.
func renderOverwrittenHostBlock(vh validatedImportHost, t blockText) string {
	var b strings.Builder
	if vh.metaLine != "" {
		b.WriteString(t.header.Format.Indent + vh.metaLine + t.eol)
	}
	headerSuffix := t.header.Format.TrailingWS + t.header.InlineComment
	b.WriteString(t.header.Format.Indent + "Host " + vh.alias + headerSuffix + t.eol)

	var preNodes, postNodes []sc.Node
	seenOption := false
	for _, n := range t.body {
		if d, ok := n.(*sc.Directive); ok && d.Spec.Kind != sc.ValueControl {
			seenOption = true
			continue
		}
		switch n.(type) {
		case *sc.Directive, *sc.CommentLine:
			if !seenOption {
				preNodes = append(preNodes, n)
			} else {
				postNodes = append(postNodes, n)
			}
		}
	}
	writeNode := func(n sc.Node) {
		raw := n.RawLine()
		b.WriteString(raw)
		if !strings.HasSuffix(raw, "\n") && !strings.HasSuffix(raw, "\r") {
			b.WriteString(t.eol)
		}
	}
	for _, n := range preNodes {
		writeNode(n)
	}
	for _, opt := range vh.options {
		b.WriteString(t.indent + opt.Key + " " + opt.Value + t.eol)
	}
	for _, n := range postNodes {
		writeNode(n)
	}
	return b.String()
}

// PlanImport parses and validates all hosts from r.RawJSON, verifies target file and
// overwrite preconditions, and builds a lossless single- or multi-file ImportPlan without
// modifying any files on disk.
func (c *Catalog) PlanImport(r ImportRequest) (*ImportPlan, error) {
	if err := c.checkTreeErrors(); err != nil {
		return nil, err
	}

	targetOS := r.TargetOS
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	homeDir := r.HomeDir
	if homeDir == "" {
		if r.UserHomeDir != nil {
			if h, err := r.UserHomeDir(); err == nil {
				homeDir = h
			}
		} else if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}

	// Resolve add-target file up front so invalid --file fails even on empty input.
	var (
		addDoc          *sc.Document
		addExisted      bool
		conditionalOnly bool
	)
	if r.TargetFileSet || r.TargetFile != "" {
		var err error
		addDoc, addExisted, conditionalOnly, err = resolveAddTarget(c.Tree, r.TargetFile, homeDir, targetOS)
		if err != nil {
			return nil, err
		}
	} else {
		addDoc = c.Tree.Root
		addExisted = c.Tree.Exists
		if addDoc == nil {
			addDoc = sc.ParseBytes(c.Tree.RootPath, nil)
		}
		if addDoc.Canonical == "" && addDoc.Path != "" {
			if canon, err := canonical(addDoc.Path); err == nil {
				addDoc.Canonical = canon
			}
		}
	}
	addTargetAbs := absCleanPath(addDoc.Path)
	addTargetCanon := canonicalOrFallback(addDoc.Canonical, addTargetAbs)

	// Parse and validate every host before planning any mutations.
	decodedHosts, err := ParseImportJSON(r.RawJSON)
	if err != nil {
		return nil, err
	}
	validatedHosts, err := validateAllImportHosts(decodedHosts)
	if err != nil {
		return nil, err
	}

	loadOpts := slices.Clone(r.LoadOpts)
	if homeDir != "" {
		loadOpts = append(loadOpts, sc.WithHomeDir(homeDir))
	}

	plan := &ImportPlan{
		Command:     "import json",
		TargetFile:  addTargetAbs,
		Added:       []string{},
		Overwritten: []string{},
		Skipped:     []string{},
		Warnings:    []PlanWarning{},
		Files:       []ImportFilePlan{},
		BackupKeep:  c.BackupKeep,
		tree:        c.Tree,
		loadOpts:    loadOpts,
		getenv:      r.Getenv,
		userHomeDir: r.UserHomeDir,
		now:         r.Now,
	}

	type overwriteTask struct {
		host  validatedImportHost
		block *Block
	}
	type fileEditBucket struct {
		file       string
		canon      string
		doc        *sc.Document
		existed    bool
		overwrites []overwriteTask
		adds       []validatedImportHost
	}

	bucketsByKey := make(map[string]*fileEditBucket)
	var bucketOrder []string
	ensureBucket := func(doc *sc.Document, fileAbs, canon string, existed bool) *fileEditBucket {
		key := normalizeCompareKey(canon, targetOS)
		if b, ok := bucketsByKey[key]; ok {
			return b
		}
		b := &fileEditBucket{
			file:    fileAbs,
			canon:   canon,
			doc:     doc,
			existed: existed,
		}
		bucketsByKey[key] = b
		bucketOrder = append(bucketOrder, key)
		return b
	}

	var addedList []validatedImportHost
	outcomeByAlias := make(map[string]string, len(validatedHosts))
	strippedByAlias := make(map[string]bool, len(validatedHosts))

	// Classify every host and enforce --overwrite preconditions before any mutations.
	for _, vh := range validatedHosts {
		strippedByAlias[vh.alias] = vh.passwordStripped
		existing := c.byAlias[vh.alias]
		if len(existing) == 0 {
			addedList = append(addedList, vh)
			outcomeByAlias[vh.alias] = "added"
			continue
		}
		if !r.Overwrite {
			outcomeByAlias[vh.alias] = "skipped"
			continue
		}
		b, findErr := c.Find(vh.alias)
		if findErr != nil {
			return nil, findErr
		}
		if len(b.Section.Patterns) > 1 {
			return nil, &Error{Code: "multi_alias_block", Detail: vh.alias}
		}
		docAbs := absCleanPath(b.Doc.Path)
		docCanon := canonicalOrFallback(b.Doc.Canonical, docAbs)
		bucket := ensureBucket(b.Doc, docAbs, docCanon, true)
		bucket.overwrites = append(bucket.overwrites, overwriteTask{host: vh, block: b})
		outcomeByAlias[vh.alias] = "overwritten"
	}

	if len(addedList) > 0 {
		bucket := ensureBucket(addDoc, addTargetAbs, addTargetCanon, addExisted)
		bucket.adds = addedList
		if conditionalOnly {
			plan.Warnings = append(plan.Warnings, PlanWarning{
				Code: "conditional_include",
				File: addTargetAbs,
			})
		}
	}

	// Apply coalesced lossless edits per physical file.
	for _, key := range bucketOrder {
		bucket := bucketsByKey[key]
		before := bucket.doc.Bytes()
		current := slices.Clone(before)

		if len(bucket.overwrites) > 0 {
			type spanEdit struct {
				start   int
				end     int
				repl    []byte
				alias   string
				changed bool
			}
			spans := make([]spanEdit, 0, len(bucket.overwrites))
			for _, ow := range bucket.overwrites {
				t := shape(ow.block)
				headerStart := lineOffset(ow.block.Doc, t.header.Pos().Line)
				orig, _ := t.render(t.header.RawLine(), nil, false)
				blockEnd := headerStart + len(orig)

				preludeStart := headerStart
				var ordinary strings.Builder
				for _, n := range ow.block.prelude {
					preludeStart -= len(n.RawLine())
					if !isMeta(n) {
						ordinary.WriteString(n.RawLine())
					}
				}

				rendered := renderOverwrittenHostBlock(ow.host, t)
				origSlice := before[preludeStart:blockEnd]
				endsWithNL := bytes.HasSuffix(origSlice, []byte("\n")) || bytes.HasSuffix(origSlice, []byte("\r"))
				if !endsWithNL && blockEnd == len(before) {
					rendered = strings.TrimSuffix(rendered, t.eol)
				}
				replBytes := []byte(ordinary.String() + rendered)
				changed := !bytes.Equal(origSlice, replBytes)
				if !changed {
					outcomeByAlias[ow.host.alias] = "skipped"
				}
				spans = append(spans, spanEdit{
					start:   preludeStart,
					end:     blockEnd,
					repl:    replBytes,
					alias:   ow.host.alias,
					changed: changed,
				})
			}

			sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
			var buf bytes.Buffer
			cursor := 0
			for _, sp := range spans {
				buf.Write(before[cursor:sp.start])
				buf.Write(sp.repl)
				cursor = sp.end
			}
			buf.Write(before[cursor:])
			current = buf.Bytes()
		}

		if len(bucket.adds) > 0 {
			postDoc := sc.ParseBytes(bucket.file, current)
			eol := documentEnding(postDoc)
			var renderedBlocks strings.Builder
			for _, vh := range bucket.adds {
				renderedBlocks.WriteString(renderImportedHostBlock(vh, "", "    ", eol))
			}

			at := len(current)
			for i, s := range postDoc.Sections {
				if s.Kind == sc.SectionHost && len(s.Patterns) == 1 && s.Patterns[0].Raw == "*" {
					line := s.Header.Pos().Line
					if i > 0 {
						line -= len(trailingComments(postDoc.Sections[i-1].Nodes))
					}
					at = lineOffset(postDoc, line)
					break
				}
			}
			left := string(current[:at])
			block := renderedBlocks.String()
			if postDoc.HasBOM && at == 3 {
				left += block
			} else {
				left = joinHost(left, block, eol)
			}
			current = []byte(left + string(current[at:]))
		}

		if bucket.existed && bytes.Equal(before, current) {
			continue
		}
		plan.Files = append(plan.Files, ImportFilePlan{
			File:      bucket.file,
			Canonical: bucket.canon,
			Before:    before,
			After:     current,
			Existed:   bucket.existed,
		})
	}

	// Populate Added/Overwritten/Skipped and password_not_imported warnings in exact input order.
	for _, vh := range validatedHosts {
		switch outcomeByAlias[vh.alias] {
		case "added":
			plan.Added = append(plan.Added, vh.alias)
		case "overwritten":
			plan.Overwritten = append(plan.Overwritten, vh.alias)
		case "skipped":
			plan.Skipped = append(plan.Skipped, vh.alias)
		}
		if strippedByAlias[vh.alias] {
			plan.Warnings = append(plan.Warnings, PlanWarning{
				Code:  "password_not_imported",
				Alias: vh.alias,
			})
		}
	}

	plan.Changed = len(plan.Files) > 0
	return plan, nil
}

// Capture snapshots pre-write file metadata and permissions for all affected files.
func (p *ImportPlan) Capture() error {
	if p == nil || !p.Changed {
		return nil
	}
	for i := range p.Files {
		f := &p.Files[i]
		dest, err := canonical(f.File)
		if err != nil {
			return writeErr(err)
		}
		if f.Canonical != "" && !samePath(dest, f.Canonical) {
			return conflict(f.File)
		}
		f.Canonical = dest
		if f.Existed {
			f.permissions, err = permissions(dest)
			if err != nil {
				return writeErr(err)
			}
			f.info, err = os.Stat(dest)
			if err != nil {
				return writeErr(err)
			}
		}
	}
	return writeErr(p.check())
}

func (p *ImportPlan) check() error {
	for _, f := range p.Files {
		fp := FileMovePlan{
			File:        f.File,
			Canonical:   f.Canonical,
			Before:      f.Before,
			After:       f.After,
			Existed:     f.Existed,
			info:        f.info,
			permissions: f.permissions,
		}
		if err := checkFileMovePlan(fp); err != nil {
			return err
		}
	}
	fallback := p.TargetFile
	if len(p.Files) > 0 {
		fallback = p.Files[0].File
	}
	return checkTreeUnchanged(p.tree, fallback, p.loadOpts...)
}

// Commit atomically writes all modified files: a single modified file uses one atomic write
// and one backup record; multiple modified files share one undoable TxID transaction with
// automatic rollback on step failure.
func (p *ImportPlan) Commit() (ImportCommitResult, error) {
	if p == nil || !p.Changed || len(p.Files) == 0 {
		return ImportCommitResult{Changed: false}, nil
	}
	res, err := p.commit()
	return res, writeErr(err)
}

func (p *ImportPlan) commit() (ImportCommitResult, error) {
	if err := p.check(); err != nil {
		return ImportCommitResult{}, err
	}

	if len(p.Files) == 1 {
		f := p.Files[0]
		single := &Plan{
			Command:     p.Command,
			Alias:       "",
			File:        f.File,
			Canonical:   f.Canonical,
			Before:      f.Before,
			After:       f.After,
			Existed:     f.Existed,
			tree:        p.tree,
			loadOpts:    p.loadOpts,
			Verify:      p.Verify,
			BackupKeep:  p.BackupKeep,
			info:        f.info,
			permissions: f.permissions,
			getenv:      p.getenv,
			userHomeDir: p.userHomeDir,
			now:         p.now,
		}
		backup, err := single.commit()
		if err != nil {
			return ImportCommitResult{}, err
		}
		if backup == "" {
			return ImportCommitResult{Changed: false}, nil
		}
		return ImportCommitResult{
			Changed:        true,
			Backups:        []string{backup},
			VerifyWarnings: single.VerifyWarnings,
		}, nil
	}

	extraForbidden := make([]string, 0, len(p.Files))
	steps := make([]FileMovePlan, 0, len(p.Files))
	for i, f := range p.Files {
		extraForbidden = append(extraForbidden, filepath.Dir(f.Canonical))
		steps = append(steps, FileMovePlan{
			Role:        fmt.Sprintf("file-%d", i),
			File:        f.File,
			Canonical:   f.Canonical,
			Before:      f.Before,
			After:       f.After,
			Existed:     f.Existed,
			info:        f.info,
			permissions: f.permissions,
		})
	}

	dir, err := historyDirWith(p.tree, p.getenv, p.userHomeDir, extraForbidden...)
	if err != nil {
		return ImportCommitResult{}, err
	}
	if err = safewrite.EnsurePrivateDir(dir); err != nil {
		return ImportCommitResult{}, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return ImportCommitResult{}, err
	}
	defer lock.Close()
	if err = safewrite.LockFile(lock); err != nil {
		return ImportCommitResult{}, err
	}
	h, err := openHistory(dir, true)
	if err != nil {
		return ImportCommitResult{}, err
	}
	if err = p.check(); err != nil {
		return ImportCommitResult{}, err
	}

	rootPath := resolveVerifyRootConfig(p.Verify, p.tree, nil, p.userHomeDir)
	vLoadOpts := effectiveVerifyLoadOpts(p.loadOpts, p.Verify, p.userHomeDir)
	backups, verifyWarnings, err := commitMultiFile(dir, h.seq, p.Command, "", "", p.check, steps, p.BackupKeep, rootPath, vLoadOpts, p.Verify)
	if err != nil {
		return ImportCommitResult{}, err
	}
	return ImportCommitResult{
		Changed:        true,
		Backups:        backups,
		VerifyWarnings: verifyWarnings,
	}, nil
}
