package templates

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/bestony/sshc/internal/safewrite"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

type fileDocument struct {
	Version   *int                     `toml:"version"`
	Templates map[string]templateEntry `toml:"templates"`
}

type templateEntry struct {
	Options []Option `toml:"options"`
}

// Load reads templates.toml strictly in read-only mode without creating directories or files.
// When templates.toml does not exist, Load returns an empty Snapshot with Existed=false.
func Load(getenv func(string) string, userHomeDir func() (string, error)) (*Snapshot, error) {
	path, err := StorePath(getenv, userHomeDir)
	if err != nil {
		return nil, err
	}
	return LoadFile(path)
}

// LoadFile reads a specific templates.toml path strictly in read-only mode.
func LoadFile(path string) (*Snapshot, error) {
	abs, err := filepathAbs(path)
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: err.Error()}
	}

	snap := &Snapshot{
		Path:      abs,
		EOL:       "\n",
		Templates: make(map[string][]Option),
	}

	dest, err := safewrite.Canonical(abs)
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to resolve %q: %v", abs, err)}
	}
	snap.Canonical = dest

	info, err := os.Stat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Check for dangling symlink (Lstat succeeds while Stat fails).
			if linfo, lerr := os.Lstat(abs); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("dangling symlink %q", abs)}
			}
			return snap, nil
		}
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to stat %q: %v", abs, err)}
	}
	if info.IsDir() {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("%q is a directory", abs)}
	}

	raw, err := os.ReadFile(dest)
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to read %q: %v", abs, err)}
	}
	perms, err := safewrite.Permissions(dest)
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to read permissions for %q: %v", abs, err)}
	}

	snap.Existed = true
	snap.Raw = raw
	snap.Info = info
	snap.Permissions = perms
	snap.HasBOM = bytes.HasPrefix(raw, utf8BOM)
	snap.EOL = detectEOL(raw)

	parsed, err := parseTOML(raw, abs)
	if err != nil {
		return nil, err
	}
	snap.Templates = parsed
	return snap, nil
}

// List returns all available templates (built-in read-only templates plus user templates
// from templates.toml) sorted ascending by name.
func (s *Snapshot) List() []Template {
	byName := make(map[string]Template, len(builtinDefs)+len(s.userMap()))
	for _, b := range Builtins() {
		byName[b.Name] = b
	}
	for name, rawOpts := range s.userMap() {
		opts := cloneOptions(rawOpts)
		byName[name] = Template{
			Name:        name,
			Builtin:     false,
			OptionCount: len(opts),
			Options:     opts,
		}
	}

	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]Template, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out
}

// ListUserNames returns the sorted names of user-saved templates in templates.toml,
// excluding read-only built-in templates.
func (s *Snapshot) ListUserNames() []string {
	user := s.userMap()
	if len(user) == 0 {
		return []string{}
	}
	names := make([]string, 0, len(user))
	for name := range user {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (s *Snapshot) userMap() map[string][]Option {
	if s == nil {
		return nil
	}
	return s.Templates
}

// Get returns a single named template (built-in or user-saved), or template_not_found if missing.
func (s *Snapshot) Get(name string) (Template, error) {
	if err := ValidateName(name); err != nil {
		return Template{}, err
	}
	if tpl, ok := LookupBuiltin(name); ok {
		return tpl, nil
	}
	if s == nil {
		return Template{}, &Error{Code: "template_not_found", Detail: name}
	}
	rawOpts, ok := s.Templates[name]
	if !ok {
		return Template{}, &Error{Code: "template_not_found", Detail: name}
	}
	opts := cloneOptions(rawOpts)
	return Template{
		Name:        name,
		Builtin:     false,
		OptionCount: len(opts),
		Options:     opts,
	}, nil
}

func parseTOML(raw []byte, path string) (map[string][]Option, error) {
	body := bytes.TrimPrefix(raw, utf8BOM)

	var doc fileDocument
	md, err := toml.Decode(string(body), &doc)
	if err != nil {
		line := 0
		var pe toml.ParseError
		if errors.As(err, &pe) {
			line = pe.Position.Line
			if line == 0 {
				line = pe.Line
			}
		}
		if line > 0 {
			return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("%s:%d: %v", path, line, err)}
		}
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("%s: %v", path, err)}
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unsupported key %q in %q", undecoded[0].String(), path)}
	}
	if doc.Version == nil {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("missing version field in %q", path)}
	}
	if *doc.Version != CurrentVersion {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unsupported templates version %d in %q", *doc.Version, path)}
	}

	out := make(map[string][]Option, len(doc.Templates))
	for name, entry := range doc.Templates {
		if err := ValidateName(name); err != nil {
			return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("invalid template name %q in %q", name, path)}
		}
		if IsBuiltin(name) {
			return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("reserved built-in template name %q is not allowed in %q", name, path)}
		}
		validated := make([]Option, 0, len(entry.Options))
		for _, opt := range entry.Options {
			v, err := ValidateOption(opt)
			if err != nil {
				return nil, err
			}
			validated = append(validated, v)
		}
		out[name] = validated
	}
	return out, nil
}

// encodeTOML deterministically serializes templates sorted ascending by name,
// preserving optional UTF-8 BOM and dominant line ending (LF or CRLF).
func encodeTOML(items map[string][]Option, hasBOM bool, eol string) []byte {
	if eol != "\r\n" {
		eol = "\n"
	}
	var b bytes.Buffer
	if hasBOM {
		b.Write(utf8BOM)
	}
	fmt.Fprintf(&b, "version = %d%s", CurrentVersion, eol)

	names := make([]string, 0, len(items))
	for name := range items {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		opts := items[name]
		b.WriteString(eol)
		b.WriteString("[templates.")
		b.WriteString(formatTOMLKey(name))
		b.WriteByte(']')
		b.WriteString(eol)
		if len(opts) == 0 {
			b.WriteString("options = []")
			b.WriteString(eol)
			continue
		}
		b.WriteString("options = [")
		b.WriteString(eol)
		for _, opt := range opts {
			b.WriteString("  { key = ")
			b.WriteString(formatTOMLString(opt.Key))
			b.WriteString(", value = ")
			b.WriteString(formatTOMLString(opt.Value))
			b.WriteString(" },")
			b.WriteString(eol)
		}
		b.WriteByte(']')
		b.WriteString(eol)
	}
	return b.Bytes()
}

func formatTOMLKey(key string) string {
	bare := len(key) > 0
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			bare = false
			break
		}
	}
	if bare {
		return key
	}
	return formatTOMLString(key)
}

func formatTOMLString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func detectEOL(data []byte) string {
	if idx := bytes.IndexByte(data, '\n'); idx > 0 && data[idx-1] == '\r' {
		return "\r\n"
	}
	return "\n"
}

func cloneOptions(in []Option) []Option {
	if len(in) == 0 {
		return []Option{}
	}
	out := make([]Option, len(in))
	copy(out, in)
	return out
}

func filepathAbs(p string) (string, error) {
	if p == "" {
		return "", errors.New("empty path")
	}
	return filepath.Abs(p)
}
