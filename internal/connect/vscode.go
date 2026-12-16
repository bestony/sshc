package connect

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bestony/sshc/internal/hosts"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

// CodeWarning describes a non-fatal warning produced while preparing `sshc code`.
type CodeWarning struct {
	Code   string // "custom_config_not_passed_to_vscode" | "sshc_not_in_path"
	Detail string
}

// InvalidRemotePathError describes an empty or control-character remote path passed to `sshc code`.
type InvalidRemotePathError struct {
	Value string
	Empty bool
}

func (e *InvalidRemotePathError) Error() string {
	if e.Empty {
		return "remote path must not be empty"
	}
	return "remote path must not contain control characters"
}

// CodeOptions injects VS Code lookup and SSH configuration loading dependencies.
type CodeOptions struct {
	GOOS        string
	LookPath    func(string) (string, error)
	UserHomeDir func() (string, error)
	ConfigPath  string
	LoadOptions []sc.LoadOption
}

// CodePlan describes a validated VS Code Remote - SSH launch plan.
type CodePlan struct {
	Alias      string
	Remote     string // "ssh-remote+" + Alias
	Path       string
	HasPath    bool
	Executable string
	Launch     Launch
	Warnings   []CodeWarning
}

func (o CodeOptions) targetOS() string {
	if o.GOOS != "" {
		return o.GOOS
	}
	return runtime.GOOS
}

func (o CodeOptions) homeDir() string {
	fn := o.UserHomeDir
	if fn == nil {
		fn = os.UserHomeDir
	}
	home, err := fn()
	if err != nil {
		return ""
	}
	return home
}

func (o CodeOptions) lookPath(file string) (string, error) {
	if o.LookPath != nil {
		return o.LookPath(file)
	}
	return exec.LookPath(file)
}

func (o CodeOptions) lookPathFirst(names ...string) (string, error) {
	var lastErr error
	for _, n := range names {
		p, err := o.lookPath(n)
		if err == nil && p != "" {
			return p, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = exec.ErrNotFound
	}
	return "", lastErr
}

// PrepareCodeLaunch validates alias and optional remotePath, verifies the alias
// exists uniquely in the selected SSH config tree (strictly read-only, without
// invoking ssh or Match exec), locates the `code` binary in PATH, and builds
// the launch plan with child-only SSHC_CONFIG propagation and non-fatal warnings.
func PrepareCodeLaunch(alias, remotePath string, hasRemotePath bool, opts CodeOptions) (CodePlan, *sc.ConfigTree, error) {
	if alias == "" || strings.HasPrefix(alias, "-") || hasControlChars(alias) {
		return CodePlan{}, nil, &Failure{Code: "invalid_usage", Detail: alias}
	}
	if hasRemotePath && (remotePath == "" || hasControlChars(remotePath)) {
		return CodePlan{}, nil, &Failure{
			Code:   "invalid_value",
			Detail: remotePath,
			Err:    &InvalidRemotePathError{Value: remotePath, Empty: remotePath == ""},
		}
	}

	loadOpts := opts.LoadOptions
	if opts.UserHomeDir != nil {
		if home := opts.homeDir(); home != "" {
			loadOpts = append([]sc.LoadOption{sc.WithHomeDir(home)}, loadOpts...)
		}
	}
	tree, err := LoadChecked(opts.ConfigPath, loadOpts...)
	if err != nil {
		return CodePlan{}, nil, err
	}
	block, err := hosts.Index(tree).Find(alias)
	if err != nil {
		var he *hosts.Error
		if errors.As(err, &he) {
			err = &Failure{Code: he.Code, Detail: he.Detail}
		}
		return CodePlan{}, nil, err
	}

	goos := opts.targetOS()
	codeCandidates := []string{"code"}
	if goos == "windows" {
		codeCandidates = []string{"code", "code.cmd", "code.exe"}
	}
	codePath, err := opts.lookPathFirst(codeCandidates...)
	if err != nil {
		return CodePlan{}, nil, &Failure{Code: "code_not_found", Detail: "code", Err: err}
	}
	alreadyAbs := (goos == "windows" && isWindowsAbsPath(codePath)) || (goos != "windows" && strings.HasPrefix(codePath, "/"))
	if !alreadyAbs {
		if abs, absErr := filepath.Abs(codePath); absErr == nil && abs != "" {
			codePath = abs
		}
	}

	remote := "ssh-remote+" + alias
	args := []string{"--remote", remote}
	if hasRemotePath {
		args = append(args, remotePath)
	}
	launch := Launch{
		Path: codePath,
		Args: args,
	}

	var warnings []CodeWarning
	if opts.ConfigPath != "" {
		absCfg := resolveAbsConfigPath(opts.ConfigPath, opts.homeDir(), goos)
		if err := ConfigEnvHook(absCfg)(&launch, block); err != nil {
			return CodePlan{}, nil, err
		}
		warnings = append(warnings, CodeWarning{
			Code:   "custom_config_not_passed_to_vscode",
			Detail: absCfg,
		})
	}

	if usesSSHCKnockProxy(tree, block, alias) {
		sshcCandidates := []string{"sshc"}
		if goos == "windows" {
			sshcCandidates = []string{"sshc", "sshc.exe"}
		}
		if _, err := opts.lookPathFirst(sshcCandidates...); err != nil {
			warnings = append(warnings, CodeWarning{
				Code:   "sshc_not_in_path",
				Detail: "sshc",
			})
		}
	}

	return CodePlan{
		Alias:      alias,
		Remote:     remote,
		Path:       remotePath,
		HasPath:    hasRemotePath,
		Executable: codePath,
		Launch:     launch,
		Warnings:   warnings,
	}, tree, nil
}

func usesSSHCKnockProxy(tree *sc.ConfigTree, block *hosts.Block, alias string) bool {
	if block != nil {
		if block.HasKnock || block.Knock != nil {
			return true
		}
		if block.Section != nil {
			for _, node := range block.Section.Nodes {
				dir, ok := node.(*sc.Directive)
				if !ok {
					continue
				}
				if strings.EqualFold(dir.CanonicalKey, "ProxyCommand") && isSSHCProxyCommand(dir.RawValue) {
					return true
				}
			}
		}
	}
	if tree != nil {
		resolved := tree.Resolve(alias, hosts.Context())
		if pc, ok := resolved.Get("ProxyCommand"); ok && !pc.IsNone && isSSHCProxyCommand(pc.RawValue) {
			return true
		}
	}
	return false
}

func isSSHCProxyCommand(raw string) bool {
	if hosts.IsManagedProxyCommand(raw) {
		return true
	}
	fields := strings.Fields(raw)
	if len(fields) < 2 {
		return false
	}
	bin := strings.ToLower(strings.TrimSuffix(baseNameAnyOS(strings.Trim(fields[0], `"'`)), ".exe"))
	return bin == "sshc" && fields[1] == "proxy"
}

// RunCodeLaunch synchronously executes the VS Code client launcher with Stdin=nil
// and captures stdout/stderr so CLI stdout (especially --json) stays clean.
// Process start errors or non-zero exit status return *Failure{Code: "launch_failed"}.
func RunCodeLaunch(plan CodePlan) error {
	if strings.TrimSpace(plan.Launch.Path) == "" {
		return &Failure{Code: "launch_failed", Detail: "empty code executable"}
	}
	cmd := exec.Command(plan.Launch.Path, plan.Launch.Args...)
	if len(plan.Launch.Env) > 0 {
		cmd.Env = mergeEnv(os.Environ(), plan.Launch.Env)
	}
	cmd.Stdin = nil
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderrBuf.String())
		if detail == "" {
			detail = strings.TrimSpace(stdoutBuf.String())
		}
		if detail == "" {
			detail = err.Error()
		}
		return &Failure{Code: "launch_failed", Detail: detail, Err: err}
	}
	return nil
}
