package sshconfig

import (
	"slices"
	"sort"
	"strings"
)

// ValueKind categorizes how OpenSSH tokenizes and merges a directive's values.
type ValueKind uint8

const (
	// ValueSingle takes a single argument; first obtained value wins.
	ValueSingle ValueKind = iota
	// ValueOptionalTwo takes one or two arguments; first obtained value wins.
	ValueOptionalTwo
	// ValueMultiFirstWins takes one or more space-separated arguments on a single line;
	// the first directive encountered wins (subsequent lines do not merge).
	ValueMultiFirstWins
	// ValueAccumulate accumulates entries across multiple matching lines in encounter order.
	ValueAccumulate
	// ValueSendEnv accumulates SendEnv patterns across lines and removes previously added
	// patterns when encountering a "-pattern" entry.
	ValueSendEnv
	// ValueRestOfLine preserves the raw remainder of the line as a shell command
	// (including '#' and quotes verbatim, matching OpenSSH readconf.c).
	ValueRestOfLine
	// ValueAlgorithmList takes a comma-separated algorithm list supporting '+', '-', '^' prefixes;
	// first obtained value wins.
	ValueAlgorithmList
	// ValueControl marks structural control directives (Host, Match, Include, IgnoreUnknown).
	ValueControl
)

// ValueCompletionKind describes how a directive's value should be completed by CLI or GUI callers.
type ValueCompletionKind uint8

const (
	// ValueCompleteNone indicates free-form values without fixed completion candidates.
	ValueCompleteNone ValueCompletionKind = iota
	// ValueCompleteEnum indicates fixed OpenSSH enum values listed in DirectiveSpec.EnumValues.
	ValueCompleteEnum
	// ValueCompleteFile indicates a local filesystem path (e.g., IdentityFile).
	ValueCompleteFile
	// ValueCompleteHostOrNone indicates "none" or concrete host aliases (e.g., ProxyJump).
	ValueCompleteHostOrNone
)

// TokenMask is a bitmask of OpenSSH %-tokens permitted for a directive.
type TokenMask uint32

const (
	TokenNone    TokenMask = 0
	TokenPercent TokenMask = 1 << iota // %%
	TokenC                             // %C SHA-1(%l%h%p%r%j)
	Tokend                             // %d local user home directory
	Tokenf                             // %f server host key fingerprint
	TokenH                             // %H known_hosts hostname/address
	Tokenh                             // %h remote hostname
	TokenI                             // %I KnownHostsCommand reason
	Tokeni                             // %i local UID
	Tokenj                             // %j ProxyJump value
	TokenK                             // %K base64 host key
	Tokenk                             // %k HostKeyAlias or original host
	TokenL                             // %L local hostname (short)
	Tokenl                             // %l local hostname (FQDN)
	Tokenn                             // %n original remote hostname
	Tokenp                             // %p remote port
	Tokenr                             // %r remote username
	TokenT                             // %T local tun/tap interface
	Tokent                             // %t server host key type
	Tokenu                             // %u local username
)

const (
	// Standard token set accepted by CertificateFile, ControlPath, IdentityAgent,
	// IdentityFile, LocalForward, Match exec, RemoteCommand, RemoteForward,
	// RevokedHostKeys, and UserKnownHostsFile per ssh_config(5).
	TokensStandard = TokenPercent | TokenC | Tokend | Tokenh | Tokeni | Tokenj | Tokenk | TokenL | Tokenl | Tokenn | Tokenp | Tokenr | Tokenu
	// TokensHostName is accepted by HostName.
	TokensHostName = TokenPercent | Tokenh
	// TokensProxy is accepted by ProxyCommand and ProxyJump.
	TokensProxy = TokenPercent | Tokenh | Tokenn | Tokenp | Tokenr
	// TokensKnownHostsCommand extends TokensStandard with KnownHostsCommand-specific tokens.
	TokensKnownHostsCommand = TokensStandard | Tokenf | TokenH | TokenI | TokenK | Tokent
	// TokensAll is accepted by LocalCommand.
	TokensAll = TokensKnownHostsCommand | TokenT
)

// DirectiveSpec describes a known OpenSSH ssh_config directive and its parsing/evaluation semantics.
type DirectiveSpec struct {
	CanonicalName     string
	AliasOf           string // Non-empty when this keyword is a deprecated alias of another canonical directive.
	Kind              ValueKind
	MinArgs           int // Minimum required arguments (0 for rest-of-line checks handled separately; usually >= 1).
	MaxArgs           int // Maximum arguments (0 means unlimited).
	SupportsNone      bool
	TokenMask         TokenMask
	SupportsEnvExpand bool
	MinOpenSSHVersion string // Non-empty when newer than OpenSSH 8.1 (e.g., "8.5", "8.8", "9.4").
	Deprecated        bool
	CompletionKind    ValueCompletionKind
	EnumValues        []string // Sorted canonical enum values when CompletionKind == ValueCompleteEnum.
	EnumOpen          bool     // True when custom non-enum values (e.g. socket path or duration) are also accepted.
}

// EffectiveCanonical returns the canonical directive name after resolving deprecated aliases.
func (s DirectiveSpec) EffectiveCanonical() string {
	if s.AliasOf != "" {
		return s.AliasOf
	}
	return s.CanonicalName
}

// Registry stores known OpenSSH directives and supports registering additional entries in future iterations.
type Registry struct {
	specs map[string]DirectiveSpec
}

// NewRegistry returns a copy of the default OpenSSH ssh_config directive registry.
func NewRegistry() *Registry {
	r := &Registry{
		specs: make(map[string]DirectiveSpec, len(defaultSpecs)),
	}
	for _, spec := range defaultSpecs {
		r.Register(spec)
	}
	return r
}

// Register adds or overrides a directive specification (case-insensitive on CanonicalName).
func (r *Registry) Register(spec DirectiveSpec) {
	r.specs[strings.ToLower(spec.CanonicalName)] = spec
}

// Lookup looks up a directive specification case-insensitively.
func (r *Registry) Lookup(keyword string) (DirectiveSpec, bool) {
	spec, ok := r.specs[strings.ToLower(keyword)]
	if ok && len(spec.EnumValues) > 0 {
		spec.EnumValues = slices.Clone(spec.EnumValues)
	}
	return spec, ok
}

// LookupEffective looks up a directive case-insensitively and follows AliasOf to its canonical spec.
func (r *Registry) LookupEffective(keyword string) (DirectiveSpec, bool) {
	spec, ok := r.Lookup(keyword)
	if !ok {
		return DirectiveSpec{}, false
	}
	if spec.AliasOf != "" {
		if target, ok := r.Lookup(spec.AliasOf); ok {
			return target, true
		}
	}
	return spec, true
}

// CompletableDirectives returns all non-control, non-deprecated directives sorted by CanonicalName.
func (r *Registry) CompletableDirectives() []DirectiveSpec {
	out := make([]DirectiveSpec, 0, len(r.specs))
	for _, spec := range r.specs {
		if spec.Kind == ValueControl || spec.Deprecated {
			continue
		}
		if len(spec.EnumValues) > 0 {
			spec.EnumValues = slices.Clone(spec.EnumValues)
		}
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CanonicalName < out[j].CanonicalName
	})
	return out
}

// EditableDirectives returns a sorted list of non-control, non-deprecated directives
// suitable for interactive completion and option editors.
func (r *Registry) EditableDirectives() []DirectiveSpec {
	out := make([]DirectiveSpec, 0, len(r.specs))
	for _, spec := range r.specs {
		if spec.Kind == ValueControl || spec.Deprecated {
			continue
		}
		if len(spec.EnumValues) > 0 {
			spec.EnumValues = slices.Clone(spec.EnumValues)
		}
		out = append(out, spec)
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].CanonicalName) < strings.ToLower(out[j].CanonicalName)
	})
	return out
}

var defaultRegistry = NewRegistry()

// LookupDirective queries the default OpenSSH directive registry.
func LookupDirective(keyword string) (DirectiveSpec, bool) {
	return defaultRegistry.Lookup(keyword)
}

// LookupEffectiveDirective queries the default registry and resolves deprecated aliases to canonical specs.
func LookupEffectiveDirective(keyword string) (DirectiveSpec, bool) {
	return defaultRegistry.LookupEffective(keyword)
}

// CompletableDirectives returns all non-control, non-deprecated directives from the default registry, sorted ascending.
func CompletableDirectives() []DirectiveSpec {
	return defaultRegistry.CompletableDirectives()
}

// EditableDirectives returns all sorted editable directives from the default registry.
func EditableDirectives() []DirectiveSpec {
	return defaultRegistry.EditableDirectives()
}

var boolEnumValues = []string{"no", "yes"}

var defaultSpecs = []DirectiveSpec{
	// Structural control directives
	{CanonicalName: "Host", Kind: ValueControl, MinArgs: 1, MaxArgs: 0},
	{CanonicalName: "Match", Kind: ValueControl, MinArgs: 1, MaxArgs: 0},
	{CanonicalName: "Include", Kind: ValueControl, MinArgs: 1, MaxArgs: 0},
	{CanonicalName: "IgnoreUnknown", Kind: ValueControl, MinArgs: 1, MaxArgs: 1},

	// Rest-of-line shell command directives (OpenSSH preserves raw remainder including '#' and quotes)
	{CanonicalName: "ProxyCommand", Kind: ValueRestOfLine, MinArgs: 1, SupportsNone: true, TokenMask: TokensProxy},
	{CanonicalName: "LocalCommand", Kind: ValueRestOfLine, MinArgs: 1, SupportsNone: true, TokenMask: TokensAll},
	{CanonicalName: "RemoteCommand", Kind: ValueRestOfLine, MinArgs: 1, SupportsNone: true, TokenMask: TokensStandard},
	{CanonicalName: "KnownHostsCommand", Kind: ValueRestOfLine, MinArgs: 1, SupportsNone: true, TokenMask: TokensKnownHostsCommand, SupportsEnvExpand: true, MinOpenSSHVersion: "8.5"},

	// Accumulative (multi-line) directives
	{CanonicalName: "IdentityFile", Kind: ValueAccumulate, MinArgs: 1, MaxArgs: 1, SupportsNone: true, TokenMask: TokensStandard, SupportsEnvExpand: true, CompletionKind: ValueCompleteFile},
	{CanonicalName: "CertificateFile", Kind: ValueAccumulate, MinArgs: 1, MaxArgs: 1, SupportsNone: true, TokenMask: TokensStandard, SupportsEnvExpand: true, CompletionKind: ValueCompleteFile},
	{CanonicalName: "LocalForward", Kind: ValueAccumulate, MinArgs: 2, MaxArgs: 2, TokenMask: TokensStandard, SupportsEnvExpand: true},
	{CanonicalName: "RemoteForward", Kind: ValueAccumulate, MinArgs: 1, MaxArgs: 2, TokenMask: TokensStandard, SupportsEnvExpand: true},
	{CanonicalName: "DynamicForward", Kind: ValueAccumulate, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "SendEnv", Kind: ValueSendEnv, MinArgs: 1, MaxArgs: 0},

	// Single-line multi-token directives (first obtained directive wins)
	{CanonicalName: "SetEnv", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0},
	{CanonicalName: "CanonicalDomains", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0, SupportsNone: true},
	{CanonicalName: "CanonicalizePermittedCNAMEs", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0, SupportsNone: true},
	{CanonicalName: "UserKnownHostsFile", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0, SupportsNone: true, TokenMask: TokensStandard, SupportsEnvExpand: true, CompletionKind: ValueCompleteFile},
	{CanonicalName: "GlobalKnownHostsFile", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0, SupportsNone: true, CompletionKind: ValueCompleteFile},
	{CanonicalName: "PermitRemoteOpen", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0, SupportsNone: true},
	{CanonicalName: "ChannelTimeout", Kind: ValueMultiFirstWins, MinArgs: 1, MaxArgs: 0, MinOpenSSHVersion: "9.2"},

	// Optional 1-or-2 argument directives (first wins)
	{CanonicalName: "AddKeysToAgent", Kind: ValueOptionalTwo, MinArgs: 1, MaxArgs: 2, CompletionKind: ValueCompleteEnum, EnumValues: []string{"ask", "confirm", "no", "yes"}, EnumOpen: true},
	{CanonicalName: "IPQoS", Kind: ValueOptionalTwo, MinArgs: 1, MaxArgs: 2, SupportsNone: true, CompletionKind: ValueCompleteEnum, EnumValues: []string{"af11", "af12", "af13", "af21", "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43", "cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "ef", "le", "lowdelay", "none", "reliability", "throughput"}},
	{CanonicalName: "RekeyLimit", Kind: ValueOptionalTwo, MinArgs: 1, MaxArgs: 2},

	// Algorithm list directives (single comma-separated token supporting + / - / ^ prefixes)
	{CanonicalName: "CASignatureAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "Ciphers", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "GSSAPIKexAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "HostbasedAcceptedAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "8.5"},
	{CanonicalName: "HostKeyAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "KexAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "MACs", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "PubkeyAcceptedAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "8.5"},

	// Core connection & host directives (single argument, first wins)
	{CanonicalName: "HostName", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, TokenMask: TokensHostName},
	{CanonicalName: "User", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "Port", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "ProxyJump", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true, TokenMask: TokensProxy, CompletionKind: ValueCompleteHostOrNone},
	{CanonicalName: "HostKeyAlias", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true},
	{CanonicalName: "Tag", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true, MinOpenSSHVersion: "8.8"},

	// Remaining standard OpenSSH ssh_config(5) directives
	{CanonicalName: "AddressFamily", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"any", "inet", "inet6"}},
	{CanonicalName: "BatchMode", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "BindAddress", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true},
	{CanonicalName: "BindInterface", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true},
	{CanonicalName: "CanonicalizeFallbackLocal", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "CanonicalizeHostname", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"always", "no", "yes"}},
	{CanonicalName: "CanonicalizeMaxDots", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "CheckHostIP", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "ClearAllForwardings", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "Compression", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "ConnectionAttempts", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "ConnectTimeout", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true},
	{CanonicalName: "ControlMaster", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"ask", "auto", "autoask", "no", "yes"}},
	{CanonicalName: "ControlPath", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true, TokenMask: TokensStandard, SupportsEnvExpand: true},
	{CanonicalName: "ControlPersist", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues, EnumOpen: true},
	{CanonicalName: "EnableEscapeCommandline", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "9.2", CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "EnableSSHKeysign", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "EscapeChar", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true},
	{CanonicalName: "ExitOnForwardFailure", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "FingerprintHash", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"md5", "sha256"}},
	{CanonicalName: "ForkAfterAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "8.7", CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "ForwardAgent", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, TokenMask: TokensStandard, SupportsEnvExpand: true, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues, EnumOpen: true},
	{CanonicalName: "ForwardX11", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "ForwardX11Timeout", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "ForwardX11Trusted", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "GatewayPorts", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"clientspecified", "no", "yes"}},
	{CanonicalName: "GSSAPIAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "GSSAPIClientIdentity", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "GSSAPIDelegateCredentials", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "GSSAPIKeyExchange", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "GSSAPIRenewalForcesRekey", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "GSSAPIServerIdentity", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "GSSAPITrustDns", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "HashKnownHosts", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "HostbasedAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "IdentitiesOnly", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "IdentityAgent", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true, TokenMask: TokensStandard, SupportsEnvExpand: true, CompletionKind: ValueCompleteEnum, EnumValues: []string{"SSH_AUTH_SOCK", "none"}, EnumOpen: true},
	{CanonicalName: "KbdInteractiveAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "KbdInteractiveDevices", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "LogLevel", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"DEBUG", "DEBUG1", "DEBUG2", "DEBUG3", "ERROR", "FATAL", "INFO", "QUIET", "VERBOSE"}},
	{CanonicalName: "LogVerbose", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "NoHostAuthenticationForLocalhost", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "NumberOfPasswordPrompts", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "ObscureKeystrokeTiming", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "9.5", CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues, EnumOpen: true},
	{CanonicalName: "PasswordAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "PermitLocalCommand", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "PKCS11Provider", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true},
	{CanonicalName: "PreferredAuthentications", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "ProxyUseFdpass", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "PubkeyAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"host-bound", "no", "unbound", "yes"}},
	{CanonicalName: "RequestTTY", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"auto", "force", "no", "yes"}},
	{CanonicalName: "RequiredRSASize", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "9.1"},
	{CanonicalName: "RevokedHostKeys", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, SupportsNone: true, TokenMask: TokensStandard, CompletionKind: ValueCompleteFile},
	{CanonicalName: "SecurityKeyProvider", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "8.2"},
	{CanonicalName: "ServerAliveCountMax", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "ServerAliveInterval", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "SessionType", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "8.7", CompletionKind: ValueCompleteEnum, EnumValues: []string{"default", "none", "subsystem"}},
	{CanonicalName: "StdinNull", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, MinOpenSSHVersion: "8.7", CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "StreamLocalBindMask", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "StreamLocalBindUnlink", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "StrictHostKeyChecking", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"accept-new", "ask", "no", "off", "yes"}},
	{CanonicalName: "SyslogFacility", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"AUTH", "DAEMON", "LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7", "USER"}},
	{CanonicalName: "TCPKeepAlive", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "Tunnel", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"ethernet", "no", "point-to-point", "yes"}},
	{CanonicalName: "TunnelDevice", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},
	{CanonicalName: "UpdateHostKeys", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"ask", "no", "yes"}},
	{CanonicalName: "VerifyHostKeyDNS", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: []string{"ask", "no", "yes"}},
	{CanonicalName: "VisualHostKey", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, CompletionKind: ValueCompleteEnum, EnumValues: boolEnumValues},
	{CanonicalName: "XAuthLocation", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1},

	// Deprecated aliases and legacy directives
	{CanonicalName: "ChallengeResponseAuthentication", AliasOf: "KbdInteractiveAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "PubkeyAcceptedKeyTypes", AliasOf: "PubkeyAcceptedAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "HostbasedKeyTypes", AliasOf: "HostbasedAcceptedAlgorithms", Kind: ValueAlgorithmList, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "Cipher", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "CompressionLevel", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "FallbackToRsh", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "Protocol", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "RhostsRSAAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "RSAAuthentication", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "UsePrivilegedPort", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "UseRoaming", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
	{CanonicalName: "UseRsh", Kind: ValueSingle, MinArgs: 1, MaxArgs: 1, Deprecated: true},
}
