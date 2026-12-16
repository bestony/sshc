package hosts

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// TunnelType identifies the OpenSSH port forwarding mode for a tunnel preset.
type TunnelType string

const (
	TunnelLocal   TunnelType = "L"
	TunnelRemote  TunnelType = "R"
	TunnelDynamic TunnelType = "D"
)

// TunnelMeta represents a single named port forwarding preset stored on a Host block's # sshc: line.
type TunnelMeta struct {
	Name string     `json:"name"`
	Type TunnelType `json:"type"`
	Spec string     `json:"spec"`
}

// TunnelEntry represents one resolved tunnel preset row for listing across concrete hosts.
type TunnelEntry struct {
	Alias string     `json:"alias"`
	Name  string     `json:"name"`
	Type  TunnelType `json:"type"`
	Spec  string     `json:"spec"`
	File  string     `json:"file"`
}

// TunnelMetaKey returns the canonical # sshc: metadata key for a tunnel preset name.
func TunnelMetaKey(name string) string {
	return "tunnel." + name
}

// EncodeTunnelValue encodes a tunnel preset as "<L|R|D>:<spec>" for # sshc: storage.
func EncodeTunnelValue(typ TunnelType, spec string) string {
	return string(typ) + ":" + spec
}

// ValidateTunnelName validates that a tunnel preset name matches ASCII [A-Za-z0-9][A-Za-z0-9_-]*.
func ValidateTunnelName(name string) error {
	if len(name) == 0 {
		return &Error{Code: "invalid_value", Detail: "tunnel name"}
	}
	first := name[0]
	if !isASCIIAlnum(first) {
		return &Error{Code: "invalid_value", Detail: name}
	}
	for i := 1; i < len(name); i++ {
		b := name[i]
		if !isASCIIAlnum(b) && b != '_' && b != '-' {
			return &Error{Code: "invalid_value", Detail: name}
		}
	}
	return nil
}

// ParseTunnelSpec validates a TCP OpenSSH forwarding specification for -L, -R, or -D.
// Supported forms:
//   - L / R: [bind_address:]port:host:hostport
//   - D:     [bind_address:]port
//
// Ports must be 1..65535. IPv6 literals must be enclosed in square brackets ([::1]).
// Unix domain socket paths and invalid syntax are rejected with invalid_value.
func ParseTunnelSpec(typ TunnelType, raw string) (string, error) {
	if typ != TunnelLocal && typ != TunnelRemote && typ != TunnelDynamic {
		return "", &Error{Code: "invalid_value", Detail: fmt.Sprintf("unsupported tunnel type %q", typ)}
	}
	if raw == "" || strings.IndexFunc(raw, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) >= 0 {
		return "", &Error{Code: "invalid_value", Detail: raw}
	}
	if strings.ContainsAny(raw, "\"'\\/#,") {
		return "", &Error{Code: "invalid_value", Detail: raw}
	}

	parts, err := splitForwardParts(raw)
	if err != nil {
		return "", &Error{Code: "invalid_value", Detail: raw}
	}

	switch typ {
	case TunnelLocal, TunnelRemote:
		switch len(parts) {
		case 3:
			if err := validateForwardPort(parts[0]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
			if err := validateForwardHost(parts[1]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
			if err := validateForwardPort(parts[2]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
		case 4:
			if err := validateForwardBindAddr(parts[0]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
			if err := validateForwardPort(parts[1]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
			if err := validateForwardHost(parts[2]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
			if err := validateForwardPort(parts[3]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
		default:
			return "", &Error{Code: "invalid_value", Detail: raw}
		}
	case TunnelDynamic:
		switch len(parts) {
		case 1:
			if err := validateForwardPort(parts[0]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
		case 2:
			if err := validateForwardBindAddr(parts[0]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
			if err := validateForwardPort(parts[1]); err != nil {
				return "", &Error{Code: "invalid_value", Detail: raw}
			}
		default:
			return "", &Error{Code: "invalid_value", Detail: raw}
		}
	}

	return raw, nil
}

// ParseTunnelMetaField validates and parses a single # sshc: "tunnel.<name>=<L|R|D>:<spec>" pair.
func ParseTunnelMetaField(key, value string) (TunnelMeta, error) {
	name, ok := strings.CutPrefix(key, "tunnel.")
	if !ok {
		return TunnelMeta{}, &Error{Code: "invalid_value", Detail: key}
	}
	if err := ValidateTunnelName(name); err != nil {
		return TunnelMeta{}, err
	}
	rawType, spec, ok := strings.Cut(value, ":")
	if !ok {
		return TunnelMeta{}, &Error{Code: "invalid_value", Detail: value}
	}
	typ := TunnelType(rawType)
	if typ != TunnelLocal && typ != TunnelRemote && typ != TunnelDynamic {
		return TunnelMeta{}, &Error{Code: "invalid_value", Detail: value}
	}
	cleanSpec, err := ParseTunnelSpec(typ, spec)
	if err != nil {
		return TunnelMeta{}, err
	}
	return TunnelMeta{Name: name, Type: typ, Spec: cleanSpec}, nil
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func splitForwardParts(raw string) ([]string, error) {
	var parts []string
	start := 0
	inBracket := false
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '[':
			if inBracket || i != start {
				return nil, fmt.Errorf("unexpected '[' in %q", raw)
			}
			inBracket = true
		case ']':
			if !inBracket {
				return nil, fmt.Errorf("unexpected ']' in %q", raw)
			}
			inBracket = false
			if i+1 < len(raw) && raw[i+1] != ':' {
				return nil, fmt.Errorf("trailing chars after ']' in %q", raw)
			}
		case ':':
			if !inBracket {
				parts = append(parts, raw[start:i])
				start = i + 1
			}
		}
	}
	if inBracket {
		return nil, fmt.Errorf("unclosed '[' in %q", raw)
	}
	parts = append(parts, raw[start:])
	return parts, nil
}

func validateForwardPort(s string) error {
	if len(s) == 0 {
		return fmt.Errorf("empty port")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return fmt.Errorf("non-digit port %q", s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port out of range %q", s)
	}
	return nil
}

func validateForwardBindAddr(s string) error {
	if s == "" || s == "*" {
		return nil
	}
	return validateForwardHost(s)
}

func validateForwardHost(s string) error {
	if s == "" {
		return fmt.Errorf("empty host")
	}
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return fmt.Errorf("malformed IPv6 host %q", s)
		}
		inner := s[1 : len(s)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return fmt.Errorf("invalid IPv6 literal %q", s)
		}
		return nil
	}
	if strings.ContainsAny(s, "[]") || strings.HasPrefix(s, "-") {
		return fmt.Errorf("invalid host %q", s)
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Is4() {
			return nil
		}
		return fmt.Errorf("unbracketed IPv6 %q", s)
	}
	hasAlnum := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if isASCIIAlnum(b) {
			hasAlnum = true
			continue
		}
		if b != '.' && b != '-' && b != '_' {
			return fmt.Errorf("invalid host char %q in %q", b, s)
		}
	}
	if !hasAlnum || strings.Contains(s, "..") {
		return fmt.Errorf("invalid hostname %q", s)
	}
	return nil
}
