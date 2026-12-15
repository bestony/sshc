// Package connect prepares and runs system OpenSSH connections.
package connect

import (
	"errors"
	"os"
	"os/exec"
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
	if config == "" {
		return sc.LoadDefault()
	}
	return sc.LoadFile(config)
}
func Prepare(alias, config string, tail []string, hooks ...Hook) (Launch, *sc.ConfigTree, error) {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return Launch{}, nil, &Failure{"invalid_usage", alias}
	}
	tree, err := Load(config)
	if err != nil {
		return Launch{}, nil, fileError(err)
	}
	for _, d := range tree.Diagnostics {
		if d.Severity != sc.SeverityError {
			continue
		}
		return Launch{}, nil, &Failure{"read_failed", d.String()}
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
		cmd.Env = append(os.Environ(), l.Env...)
	}
	return cmd, nil
}
