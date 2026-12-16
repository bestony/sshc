package version

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

// InstallChannel identifies how the current sshc executable was installed.
type InstallChannel string

const (
	ChannelHomebrew      InstallChannel = "homebrew"
	ChannelScoop         InstallChannel = "scoop"
	ChannelWinget        InstallChannel = "winget"
	ChannelApt           InstallChannel = "apt"
	ChannelRPM           InstallChannel = "rpm"
	ChannelInstallScript InstallChannel = "install-script"
	ChannelUnknown       InstallChannel = "unknown"
)

// ChannelDetectOptions configures pure-path / read-only metadata package manager detection.
// All filesystem and environment probes are injectable for deterministic cross-platform testing.
type ChannelDetectOptions struct {
	GOOS              string
	Executable        string
	ResolvedPath      string
	Getenv            func(string) string
	UserHomeDir       func() (string, error)
	InstallRecordPath string
	Stat              func(string) (os.FileInfo, error)
	Glob              func(string) ([]string, error)
	LookPath          func(string) (string, error)
}

// UpgradeHint holds the inferred upgrade command or fallback GitHub Releases page URL.
type UpgradeHint struct {
	Channel InstallChannel
	Command string
	URL     string
}

// DetectUpgradeHint infers the package manager upgrade command purely from the executable path
// (both raw and symlink-resolved) and read-only system metadata without spawning subprocesses.
// When the installation channel cannot be determined, Command is empty and URL provides the
// GitHub Releases page.
func DetectUpgradeHint(releaseURL string, opts ChannelDetectOptions) UpgradeHint {
	fallbackURL := DefaultReleasesPageURL
	if isTrustedReleaseURL(releaseURL) {
		fallbackURL = releaseURL
	}

	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	getenv := opts.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	statFn := opts.Stat
	if statFn == nil {
		statFn = os.Stat
	}
	globFn := opts.Glob
	if globFn == nil {
		globFn = filepath.Glob
	}
	lookPathFn := opts.LookPath
	if lookPathFn == nil {
		lookPathFn = exec.LookPath
	}

	candidates := collectCandidatePaths(opts)
	if len(candidates) == 0 {
		return UpgradeHint{Channel: ChannelUnknown, URL: fallbackURL}
	}

	switch goos {
	case "darwin":
		if isHomebrewPath(candidates, getenv, true) {
			return UpgradeHint{Channel: ChannelHomebrew, Command: "brew upgrade sshc", URL: fallbackURL}
		}
	case "windows":
		if isScoopPath(candidates, getenv) {
			return UpgradeHint{Channel: ChannelScoop, Command: "scoop update sshc", URL: fallbackURL}
		}
		if isWingetPath(candidates) {
			return UpgradeHint{Channel: ChannelWinget, Command: "winget upgrade bestony.sshc", URL: fallbackURL}
		}
	case "linux":
		if isHomebrewPath(candidates, getenv, false) {
			return UpgradeHint{Channel: ChannelHomebrew, Command: "brew upgrade sshc", URL: fallbackURL}
		}
		if isLinuxSystemPackageBinary(candidates) {
			if isAptInstalled(statFn, globFn) {
				return UpgradeHint{Channel: ChannelApt, Command: "sudo apt update && sudo apt upgrade sshc", URL: fallbackURL}
			}
			if cmd, ok := detectRPMUpgradeCommand(statFn, lookPathFn); ok {
				return UpgradeHint{Channel: ChannelRPM, Command: cmd, URL: fallbackURL}
			}
		}
	}

	if matchesInstallScriptRecord(goos, candidates, getenv, opts) {
		return UpgradeHint{
			Channel: ChannelInstallScript,
			Command: installScriptUpgradeCommand(goos),
			URL:     fallbackURL,
		}
	}

	return UpgradeHint{Channel: ChannelUnknown, URL: fallbackURL}
}

func installScriptUpgradeCommand(goos string) string {
	if goos == "windows" {
		return WindowsInstallUpgradeCommand
	}
	return UnixInstallUpgradeCommand
}

func matchesInstallScriptRecord(goos string, candidates []string, getenv func(string) string, opts ChannelDetectOptions) bool {
	// Avoid leaking real host ~/.local/state/sshc/install.json into pure-mock unit tests
	// that inject Stat without configuring UserHomeDir or InstallRecordPath.
	if opts.InstallRecordPath == "" && opts.Stat != nil && opts.UserHomeDir == nil {
		return false
	}

	recordPath := opts.InstallRecordPath
	if recordPath == "" {
		var err error
		recordPath, err = ResolveInstallRecordPath(getenv, opts.UserHomeDir)
		if err != nil {
			return false
		}
	}

	rec, err := ReadInstallRecord(recordPath)
	if err != nil || rec == nil || rec.BinaryPath == "" {
		return false
	}

	recCandidates := []string{rec.BinaryPath}
	if opts.Stat == nil {
		if resolved, err := filepath.EvalSymlinks(rec.BinaryPath); err == nil && resolved != "" {
			recCandidates = append(recCandidates, resolved)
		}
	}

	fold := goos == "windows" || goos == "darwin"
	for _, rc := range recCandidates {
		normRec := normalizeSlashPath(rc)
		if normRec == "" {
			continue
		}
		if fold {
			normRec = strings.ToLower(normRec)
		}
		for _, c := range candidates {
			cmp := c
			if fold {
				cmp = strings.ToLower(cmp)
			}
			if cmp == normRec {
				return true
			}
		}
	}
	return false
}

func collectCandidatePaths(opts ChannelDetectOptions) []string {
	var raw []string
	if opts.Executable != "" {
		raw = append(raw, opts.Executable)
	}
	if opts.ResolvedPath != "" {
		raw = append(raw, opts.ResolvedPath)
	} else if opts.Executable != "" && opts.Stat == nil {
		if resolved, err := filepath.EvalSymlinks(opts.Executable); err == nil && resolved != "" {
			raw = append(raw, resolved)
		}
	}

	out := make([]string, 0, len(raw))
	for _, p := range raw {
		norm := normalizeSlashPath(p)
		if norm == "" {
			continue
		}
		duplicate := false
		for _, prev := range out {
			if prev == norm {
				duplicate = true
				break
			}
		}
		if !duplicate {
			out = append(out, norm)
		}
	}
	return out
}

func normalizeSlashPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func isUnderDir(candidate, prefix string, fold bool) bool {
	prefix = normalizeSlashPath(prefix)
	if prefix == "" || prefix == "/" {
		return false
	}
	if fold {
		candidate = strings.ToLower(candidate)
		prefix = strings.ToLower(prefix)
	}
	return candidate == prefix || strings.HasPrefix(candidate, prefix+"/")
}

func isHomebrewPath(candidates []string, getenv func(string) string, fold bool) bool {
	brewPrefix := normalizeSlashPath(getenv("HOMEBREW_PREFIX"))
	// Avoid misclassifying manual /usr/local/bin/sshc installs on Intel macOS where
	// HOMEBREW_PREFIX is /usr/local; Homebrew installs symlink into /usr/local/Cellar/.
	useExclusivePrefix := brewPrefix != "" && brewPrefix != "/usr/local" && brewPrefix != "/usr" && brewPrefix != "/"

	for _, c := range candidates {
		cmp := c
		if fold {
			cmp = strings.ToLower(c)
		}
		if (fold && strings.Contains(cmp, "/cellar/")) || (!fold && strings.Contains(cmp, "/Cellar/")) {
			return true
		}
		if isUnderDir(c, "/opt/homebrew", fold) ||
			isUnderDir(c, "/home/linuxbrew/.linuxbrew", fold) ||
			strings.Contains(cmp, "/.linuxbrew/") {
			return true
		}
		if useExclusivePrefix && isUnderDir(c, brewPrefix, fold) {
			return true
		}
	}
	return false
}

func isScoopPath(candidates []string, getenv func(string) string) bool {
	scoopDir := getenv("SCOOP")
	scoopGlobal := getenv("SCOOP_GLOBAL")
	for _, c := range candidates {
		low := strings.ToLower(c)
		if strings.Contains(low, "/scoop/apps/") || strings.Contains(low, "/scoop/shims/") {
			return true
		}
		if scoopDir != "" && isUnderDir(c, scoopDir, true) {
			return true
		}
		if scoopGlobal != "" && isUnderDir(c, scoopGlobal, true) {
			return true
		}
	}
	return false
}

func isWingetPath(candidates []string) bool {
	for _, c := range candidates {
		low := strings.ToLower(c)
		if strings.Contains(low, "/microsoft/winget/packages/") ||
			strings.Contains(low, "/microsoft/winget/links/") ||
			strings.Contains(low, "/winget/packages/") {
			return true
		}
	}
	return false
}

func isLinuxSystemPackageBinary(candidates []string) bool {
	for _, c := range candidates {
		cleaned := path.Clean(c)
		if cleaned == "/usr/bin/sshc" || cleaned == "/bin/sshc" {
			return true
		}
	}
	return false
}

func statExists(statFn func(string) (os.FileInfo, error), target string) bool {
	_, err := statFn(target)
	return err == nil
}

func isAptInstalled(statFn func(string) (os.FileInfo, error), globFn func(string) ([]string, error)) bool {
	if statExists(statFn, "/var/lib/dpkg/info/sshc.list") {
		return true
	}
	matches, err := globFn("/var/lib/dpkg/info/sshc:*.list")
	return err == nil && len(matches) > 0
}

func detectRPMUpgradeCommand(statFn func(string) (os.FileInfo, error), lookPathFn func(string) (string, error)) (string, bool) {
	if !statExists(statFn, "/var/lib/rpm") && !statExists(statFn, "/usr/lib/sysimage/rpm") {
		return "", false
	}
	hasBin := func(name, absPath string) bool {
		if statExists(statFn, absPath) {
			return true
		}
		_, err := lookPathFn(name)
		return err == nil
	}
	switch {
	case hasBin("dnf", "/usr/bin/dnf"):
		return "sudo dnf upgrade sshc", true
	case hasBin("zypper", "/usr/bin/zypper"):
		return "sudo zypper update sshc", true
	case hasBin("yum", "/usr/bin/yum"):
		return "sudo yum upgrade sshc", true
	default:
		return "", false
	}
}
