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
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type Launch struct {
	Path      string
	Args, Env []string
}
type Hook func(*Launch, *hosts.Block) error
type Failure struct{ Code, Detail string }

func (e *Failure) Error() string { return e.Code + " " + e.Detail }

func Build(alias, config string, tail []string) Launch {
	l := Launch{Path: "ssh"}
	if config != "" {
		l.Args = []string{"-F", config}
	}
	l.Args = append(l.Args, alias)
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
		return nil, &Failure{"read_failed", d.String()}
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
		return Launch{}, nil, &Failure{"invalid_usage", alias}
	}
	tree, err := LoadChecked(config, loadOpts...)
	if err != nil {
		return Launch{}, nil, err
	}
	block, err := hosts.Index(tree).Find(alias)
	if err != nil {
		var he *hosts.Error
		if errors.As(err, &he) {
			err = &Failure{he.Code, he.Detail}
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
func fileError(err error) error {
	return &Failure{"read_failed", err.Error()}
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
	path, err := exec.LookPath(l.Path)
	if errors.Is(err, exec.ErrNotFound) {
		return nil, &Failure{"ssh_not_found", l.Path}
	}
	if err != nil {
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
