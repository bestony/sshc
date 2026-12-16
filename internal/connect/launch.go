// Package connect prepares and runs system OpenSSH connections.
package connect

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Launch struct {
	Path        string
	Args, Env   []string
	SSH         settings.SSHSpec
	LookPath    func(string) (string, error)
	UserHomeDir func() (string, error)
}
type Hook func(*Launch, *hosts.Block) error
type Failure struct {
	Code, Detail string
	Err          error
}

func (e *Failure) Error() string { return e.Code + " " + e.Detail }
func (e *Failure) Unwrap() error { return e.Err }

// WithSSH configures the ssh executable specification and lookup hooks for this Launch.
func (l Launch) WithSSH(spec settings.SSHSpec, lookPath func(string) (string, error), userHomeDir func() (string, error)) Launch {
	norm := spec.Normalized()
	l.SSH = norm
	l.LookPath = lookPath
	l.UserHomeDir = userHomeDir
	if expanded, err := settings.ExpandSSHPath(norm.Value, userHomeDir); err == nil {
		l.Path = expanded
	} else {
		l.Path = norm.Value
	}
	return l
}

func Build(alias, config string, tail []string) Launch {
	l := Launch{Path: settings.DefaultSSHBinary}
	if config != "" {
		l.Args = []string{"-F", config}
	}
	l.Args = append(l.Args, alias)
	l.Args = append(l.Args, tail...)
	return l
}

// BuildTunnel builds the foreground OpenSSH port forwarding invocation:
// ssh [-F <config>] -N -<L|R|D> <spec> <alias> [<tail...>]
func BuildTunnel(alias, config string, typ hosts.TunnelType, spec string, tail []string) Launch {
	l := Launch{Path: settings.DefaultSSHBinary}
	if config != "" {
		l.Args = []string{"-F", config}
	}
	l.Args = append(l.Args, "-N", "-"+string(typ), spec, alias)
	l.Args = append(l.Args, tail...)
	return l
}
func Load(config string) (*sc.ConfigTree, error) {
	return LoadWithOptions(config)
}

// LoadWithOptions loads either the explicit config file or the default ~/.ssh/config tree.
func LoadWithOptions(config string, opts ...sc.LoadOption) (*sc.ConfigTree, error) {
	if config == "" {
		return sc.LoadDefault(opts...)
	}
	return sc.LoadFile(config, opts...)
}

// LoadChecked loads the SSH configuration tree and rejects I/O, permission, Include,
// or syntax errors with a *Failure carrying Code "read_failed".
func LoadChecked(config string, opts ...sc.LoadOption) (*sc.ConfigTree, error) {
	tree, err := LoadWithOptions(config, opts...)
	if err != nil {
		return nil, fileError(err)
	}
	for _, d := range tree.Diagnostics {
		if d.Severity != sc.SeverityError {
			continue
		}
		return nil, &Failure{Code: "read_failed", Detail: d.String()}
	}
	return tree, nil
}

func Prepare(alias, config string, tail []string, hooks ...Hook) (Launch, *sc.ConfigTree, error) {
	return PrepareWithOptions(alias, config, tail, nil, hooks...)
}

// PrepareWithOptions resolves alias against the selected SSH configuration using loadOpts
// and constructs the Launch description after running all hooks.
func PrepareWithOptions(alias, config string, tail []string, loadOpts []sc.LoadOption, hooks ...Hook) (Launch, *sc.ConfigTree, error) {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return Launch{}, nil, &Failure{Code: "invalid_usage", Detail: alias}
	}
	tree, err := LoadChecked(config, loadOpts...)
	if err != nil {
		return Launch{}, nil, err
	}
	block, err := hosts.Index(tree).Find(alias)
	if err != nil {
		var he *hosts.Error
		if errors.As(err, &he) {
			err = &Failure{Code: he.Code, Detail: he.Detail}
		}
		return Launch{}, nil, err
	}
	launch := Build(alias, config, tail)
	for _, hook := range hooks {
		if err := hook(&launch, block); err != nil {
			return Launch{}, nil, err
		}
	}
	return launch, tree, nil
}

// PrepareTunnelWithOptions resolves alias and tunnelName against the selected SSH configuration
// and constructs the foreground `ssh -N -L|-R|-D <spec> <alias>` Launch description after hooks.
func PrepareTunnelWithOptions(alias, tunnelName, config string, tail []string, loadOpts []sc.LoadOption, hooks ...Hook) (Launch, *hosts.TunnelMeta, *sc.ConfigTree, error) {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return Launch{}, nil, nil, &Failure{Code: "invalid_usage", Detail: alias}
	}
	if err := hosts.ValidateTunnelName(tunnelName); err != nil {
		return Launch{}, nil, nil, &Failure{Code: "invalid_value", Detail: tunnelName}
	}
	tree, err := LoadChecked(config, loadOpts...)
	if err != nil {
		return Launch{}, nil, nil, err
	}
	block, err := hosts.Index(tree).Find(alias)
	if err != nil {
		var he *hosts.Error
		if errors.As(err, &he) {
			err = &Failure{Code: he.Code, Detail: he.Detail}
		}
		return Launch{}, nil, nil, err
	}
	if block.InvalidMeta {
		return Launch{}, nil, nil, &Failure{Code: "invalid_meta", Detail: block.Doc.Path}
	}
	tm, ok := block.FindTunnel(tunnelName)
	if !ok {
		return Launch{}, nil, nil, &Failure{Code: "tunnel_not_found", Detail: tunnelName}
	}
	launch := BuildTunnel(alias, config, tm.Type, tm.Spec, tail)
	for _, hook := range hooks {
		if err := hook(&launch, block); err != nil {
			return Launch{}, nil, nil, err
		}
	}
	return launch, &tm, tree, nil
}
func fileError(err error) error {
	return &Failure{Code: "read_failed", Detail: err.Error()}
}

// ConfigEnvHook propagates an explicit SSH config path to the child ssh process
// via SSHC_CONFIG so OpenSSH-spawned ProxyCommand helpers (such as sshc proxy)
// read the same configuration file without mutating the parent process env.
func ConfigEnvHook(config string) Hook {
	return func(l *Launch, _ *hosts.Block) error {
		if config == "" {
			return nil
		}
		target := config
		if abs, err := filepath.Abs(config); err == nil {
			target = abs
		}
		l.Env = append(l.Env, "SSHC_CONFIG="+target)
		return nil
	}
}

func (l Launch) Command() (*exec.Cmd, error) {
	spec := l.SSH
	if spec.Value == "" {
		if l.Path != "" {
			spec = settings.SSHSpec{Value: l.Path, Source: "default", SourceType: settings.SourceDefault}
		} else {
			spec = settings.DefaultSSHSpec()
		}
	}
	path, err := settings.ResolveSSH(spec, settings.ResolveSSHOptions{
		LookPath:    l.LookPath,
		UserHomeDir: l.UserHomeDir,
	})
	if err != nil {
		var nfe *settings.SSHNotFoundError
		if errors.As(err, &nfe) {
			return nil, &Failure{Code: "ssh_not_found", Detail: nfe.Spec.Normalized().Value, Err: nfe}
		}
		return nil, fileError(err)
	}
	cmd := exec.Command(path, l.Args...)
	if len(l.Env) > 0 {
		cmd.Env = mergeEnv(os.Environ(), l.Env)
	}
	return cmd, nil
}

func mergeEnv(base, overrides []string) []string {
	merged := append([]string(nil), base...)
	for _, kv := range overrides {
		key, _, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			merged = append(merged, kv)
			continue
		}
		replaced := false
		for i, existing := range merged {
			ek, _, ok := strings.Cut(existing, "=")
			if !ok {
				continue
			}
			same := ek == key
			if runtime.GOOS == "windows" {
				same = strings.EqualFold(ek, key)
			}
			if same {
				merged[i] = kv
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, kv)
		}
	}
	return merged
}
