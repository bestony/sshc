package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/ui"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

var ciEnvVars = []string{
	"CI",
	"GITHUB_ACTIONS",
	"GITLAB_CI",
	"CIRCLECI",
	"TRAVIS",
	"JENKINS_URL",
	"BUILDKITE",
	"TF_BUILD",
}

func isUpdateCheckInvocation(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		switch arg {
		case "--config", "--color", "--output", "--lang", "--schema":
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg == "__update-check"
	}
	return false
}

func hiddenUpdateCheckCommand() *cobra.Command {
	return &cobra.Command{
		Use:           "__update-check",
		Hidden:        true,
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(_ *cobra.Command, _ []string) error {
			return nil
		},
	}
}

func runHiddenUpdateCheck(
	currentVer version.SemVer,
	getenv func(string) string,
	userHomeDir func() (string, error),
	rc runConfig,
) int {
	baseSettings := settings.Load(getenv, userHomeDir)
	if !baseSettings.Settings.UpdateCheck {
		return exitOK
	}

	var checkOpts version.CheckOptions
	if rc.versionCheckOpts != nil {
		checkOpts = *rc.versionCheckOpts
	}
	if checkOpts.Timeout <= 0 {
		checkOpts.Timeout = version.BackgroundCheckTimeout
	}

	_ = version.RefreshUpdateCache(context.Background(), currentVer, version.RefreshOptions{
		Getenv:      getenv,
		UserHomeDir: userHomeDir,
		CheckOpts:   checkOpts,
		Now:         rc.updateCheckNow,
	})
	return exitOK
}

func isDryRunInvocation(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	f := cmd.Flags().Lookup("dry-run")
	return f != nil && f.Value.String() == "true"
}

func isCIEnvironment(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	for _, key := range ciEnvVars {
		v := strings.TrimSpace(getenv(key))
		if v != "" && v != "0" && !strings.EqualFold(v, "false") {
			return true
		}
	}
	return false
}

func isUpdateCheckExcludedCommand(cmd *cobra.Command, interactive, showVersion, compReq, proxyMode, askpassMode, updateCheckMode bool) bool {
	if interactive || showVersion || compReq || proxyMode || askpassMode || updateCheckMode {
		return true
	}
	if cmd == nil {
		return true
	}
	cmdPath := cmd.CommandPath()
	switch cmdPath {
	case "sshc connect",
		"sshc tunnel",
		"sshc completion",
		"sshc __complete",
		"sshc __completeNoDesc",
		"sshc askpass",
		"sshc askpass init",
		"sshc __askpass",
		"sshc proxy",
		"sshc version",
		"sshc __update-check",
		"sshc export",
		"sshc schema":
		return true
	}
	for cur := cmd; cur != nil; cur = cur.Parent() {
		switch cur.Name() {
		case "askpass", "__askpass", "completion", "__complete", "__completeNoDesc", "proxy", "__update-check", "version", "connect", "export", "schema":
			return true
		}
	}
	return false
}

type updateCheckPostRun struct {
	opts            options
	currentVer      version.SemVer
	executedCmd     *cobra.Command
	exitCode        int
	flagParseFailed bool
	interactive     bool
	compReq         bool
	proxyMode       bool
	askpassMode     bool
	updateCheckMode bool
	stderr          io.Writer
	getenv          func(string) string
	userHomeDir     func() (string, error)
	rc              runConfig
}

func maybeRunBackgroundUpdateCheck(p updateCheckPostRun) {
	if p.stderr == nil {
		return
	}
	if p.flagParseFailed || p.exitCode == exitInvalidUsage || p.exitCode == exitInvalidConfig {
		return
	}
	if p.currentVer.IsDev() {
		return
	}
	if p.opts.jsonMode() {
		return
	}
	if isUpdateCheckExcludedCommand(p.executedCmd, p.interactive, p.opts.showVersion, p.compReq, p.proxyMode, p.askpassMode, p.updateCheckMode) {
		return
	}
	if isDryRunInvocation(p.executedCmd) {
		return
	}
	if !p.rc.streamOpts.Prober.IsColorTerminal(p.stderr) {
		return
	}
	if isCIEnvironment(p.getenv) {
		return
	}

	updateEnabled := p.opts.settings.UpdateCheck
	if p.executedCmd != nil {
		cp := p.executedCmd.CommandPath()
		if cp == "sshc settings set" || cp == "sshc settings unset" {
			updateEnabled = settings.Load(p.getenv, p.userHomeDir).Settings.UpdateCheck
		}
	}
	if !updateEnabled {
		return
	}

	cachePath, err := version.ResolveUpdateCachePath(p.getenv, p.userHomeDir)
	if err != nil {
		return
	}

	nowFn := p.rc.updateCheckNow
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	cache, _ := version.ReadUpdateCache(cachePath)
	eval := version.EvaluateCache(p.currentVer, cache, now)

	if eval.UpdateAvailable {
		hint := detectCLIUpgradeHint(eval.ReleaseURL, p.opts, p.getenv, p.userHomeDir, p.rc)
		line := formatUpdateAvailableLine(p.opts, p.currentVer, eval.Latest, hint)
		if line != "" {
			if p.opts.errTheme != nil {
				_, _ = fmt.Fprintln(p.stderr, p.opts.errTheme.WarnText(line))
			} else {
				_, _ = fmt.Fprintln(p.stderr, ui.SymbolWarning+" "+line)
			}
		}
	}

	if eval.NeedsRefresh {
		exeFn := p.rc.updateCheckExe
		if exeFn == nil {
			exeFn = os.Executable
		}
		exe, err := exeFn()
		if err != nil || exe == "" {
			return
		}
		spawnFn := p.rc.updateCheckSpawn
		if spawnFn == nil {
			spawnFn = spawnDetachedUpdateCheck
		}
		_ = spawnFn(exe, []string{"__update-check"})
	}
}

func detectCLIUpgradeHint(releaseURL string, o options, getenv func(string) string, userHomeDir func() (string, error), rc runConfig) version.UpgradeHint {
	if rc.updateCheckDetect != nil {
		det := *rc.updateCheckDetect
		if det.GOOS == "" {
			det.GOOS = o.targetOS()
		}
		if det.Getenv == nil {
			det.Getenv = getenv
		}
		if det.UserHomeDir == nil {
			det.UserHomeDir = userHomeDir
		}
		return version.DetectUpgradeHint(releaseURL, det)
	}
	exeFn := rc.updateCheckExe
	if exeFn == nil {
		exeFn = os.Executable
	}
	exe, _ := exeFn()
	return version.DetectUpgradeHint(releaseURL, version.ChannelDetectOptions{
		GOOS:        o.targetOS(),
		Executable:  exe,
		Getenv:      getenv,
		UserHomeDir: userHomeDir,
	})
}

func formatUpdateAvailableLine(o options, current, latest version.SemVer, hint version.UpgradeHint) string {
	var msg string
	if hint.Command != "" {
		msg = o.local(
			fmt.Sprintf("Update available (%s -> %s): run %q", current.String(), latest.String(), hint.Command),
			fmt.Sprintf("发现新版本（%s -> %s）：请运行 %q", current.String(), latest.String(), hint.Command),
		)
	} else {
		target := hint.URL
		if target == "" {
			target = version.DefaultReleasesPageURL
		}
		msg = o.local(
			fmt.Sprintf("Update available (%s -> %s): %s", current.String(), latest.String(), target),
			fmt.Sprintf("发现新版本（%s -> %s）：%s", current.String(), latest.String(), target),
		)
	}
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	return strings.TrimSpace(msg)
}
