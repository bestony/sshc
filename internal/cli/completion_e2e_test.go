package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func buildCompletionTestBinary(t *testing.T) string {
	t.Helper()
	binDir := t.TempDir()
	name := "sshc"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	binPath := filepath.Join(binDir, name)
	cmd := exec.Command("go", "build", "-o", binPath, "../../cmd/sshc")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build sshc binary failed: %v\n%s", err, string(out))
	}
	return binDir
}

func setupShellE2EHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	incDir := filepath.Join(sshDir, "conf.d")
	if err := os.MkdirAll(incDir, 0700); err != nil {
		t.Fatal(err)
	}
	mainCfg := strings.Join([]string{
		"Include conf.d/*",
		"# sshc: tags=prod,web group=work",
		"Host web-1",
		"  HostName 10.0.1.11",
		"  User deploy",
		"Host *",
		"  ServerAliveInterval 30",
	}, "\n") + "\n"
	incCfg := strings.Join([]string{
		"# sshc: tags=db,prod group=data",
		"Host db-main",
		"  HostName 10.0.1.20",
		"  Port 2222",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(sshDir, "config"), []byte(mainCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(incDir, "work.conf"), []byte(incCfg), 0600); err != nil {
		t.Fatal(err)
	}
	return home
}

func parseSectionOutput(out string) map[string][]string {
	sections := make(map[string][]string)
	var current string
	for _, raw := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "=== ") && strings.HasSuffix(line, " ===") {
			current = strings.TrimSuffix(strings.TrimPrefix(line, "=== "), " ===")
			sections[current] = nil
			continue
		}
		if current != "" && line != "" {
			sections[current] = append(sections[current], line)
		}
	}
	return sections
}

func TestCompletionRealBashE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real bash E2E runs on Unix shells")
	}
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}

	binDir := buildCompletionTestBinary(t)
	home := setupShellE2EHome(t)

	script := `set -eo pipefail
export COMP_TYPE=9
export COLUMNS=80
if [[ -r /usr/share/bash-completion/bash_completion ]]; then
    source /usr/share/bash-completion/bash_completion
else
    _get_comp_words_by_ref() {
        while [[ $# -gt 0 ]]; do
            case "$1" in
                -n) shift 2 ;;
                cur) cur="${COMP_WORDS[COMP_CWORD]}" ; shift ;;
                prev) prev="${COMP_WORDS[COMP_CWORD-1]}" ; shift ;;
                words) words=("${COMP_WORDS[@]}") ; shift ;;
                cword) cword=$COMP_CWORD ; shift ;;
                *) shift ;;
            esac
        done
    }
fi

bash_script="$(sshc completion bash)"
bash -n <<<"$bash_script"
eval "$bash_script"
[[ "$(complete -p sshc)" == *"__start_sshc"* ]]

run_case() {
    local label="$1"
    shift
    COMP_WORDS=("$@")
    COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 ))
    COMP_LINE="${COMP_WORDS[*]}"
    COMP_POINT=${#COMP_LINE}
    COMPREPLY=()
    set +e
    __start_sshc 2>/dev/null
    set -e
    printf '=== %s ===\n' "$label"
    if (( ${#COMPREPLY[@]} > 0 )); then
        printf '%s\n' "${COMPREPLY[@]}"
    fi
}

run_case "show_initial" sshc show ""
run_case "set_key" sshc set web-1 StrictHost
run_case "set_enum" sshc set web-1 StrictHostKeyChecking ""

# Add a new host without reloading the completion script.
sshc add fresh-bash --hostname 10.0.1.99 >/dev/null
run_case "show_after_add" sshc show ""
`

	cmd := exec.Command(bashPath, "--norc", "--noprofile", "-c", script)
	cmd.Env = []string{
		"HOME=" + home,
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_STATE_HOME=" + filepath.Join(home, ".local", "state"),
		"SSHC_LANG=en",
	}
	rawOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash E2E failed: %v\n%s", err, string(rawOut))
	}

	sections := parseSectionOutput(string(rawOut))
	for _, alias := range []string{"db-main", "web-1"} {
		if !slices.Contains(sections["show_initial"], alias) {
			t.Errorf("bash show_initial missing %q: %v", alias, sections["show_initial"])
		}
	}
	if !slices.Contains(sections["set_key"], "StrictHostKeyChecking") {
		t.Errorf("bash set_key missing StrictHostKeyChecking: %v", sections["set_key"])
	}
	for _, val := range []string{"accept-new", "ask", "no", "off", "yes"} {
		if !slices.Contains(sections["set_enum"], val) {
			t.Errorf("bash set_enum missing %q: %v", val, sections["set_enum"])
		}
	}
	if !slices.Contains(sections["show_after_add"], "fresh-bash") {
		t.Errorf("bash show_after_add missing dynamically added fresh-bash: %v", sections["show_after_add"])
	}
}

func TestCompletionRealZshE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real zsh E2E runs on Unix shells")
	}
	zshPath, err := exec.LookPath("zsh")
	if err != nil {
		t.Skip("zsh not installed")
	}

	binDir := buildCompletionTestBinary(t)
	home := setupShellE2EHome(t)
	fpathDir := filepath.Join(t.TempDir(), "fpath")
	if err := os.MkdirAll(fpathDir, 0700); err != nil {
		t.Fatal(err)
	}
	zcompdump := filepath.Join(t.TempDir(), "zcompdump")

	script := `set -e
# 1. Verify fpath/_sshc installation and syntax
sshc completion zsh > "$FPATH_DIR/_sshc"
zsh -n "$FPATH_DIR/_sshc"
fpath=("$FPATH_DIR" $fpath)
autoload -Uz compinit
compinit -u -d "$ZCOMPDUMP"
[[ "${_comps[sshc]}" == "_sshc" ]] || { echo "compdef failed: ${_comps[sshc]}"; exit 1; }

# 2. Load via source once and drive _sshc end-to-end against real sshc __complete
source "$FPATH_DIR/_sshc"

_describe() {
    if [[ "$1" == "-V" ]]; then
        shift
    fi
    local arrname="$2"
    local -a items
    items=("${(@P)arrname}")
    local item
    for item in "${items[@]}"; do
        printf '%s\n' "${item%%:*}"
    done
    (( ${#items} > 0 ))
}

run_case() {
    local label="$1"
    shift
    words=("$@")
    CURRENT=${#words}
    printf '=== %s ===\n' "$label"
    _sshc || true
}

run_case "show_initial" sshc show ""
run_case "set_key" sshc set web-1 StrictHost
run_case "set_enum" sshc set web-1 StrictHostKeyChecking ""

# Add a new host without reloading the completion script.
sshc add fresh-zsh --hostname 10.0.1.88 >/dev/null
run_case "show_after_add" sshc show ""
`

	cmd := exec.Command(zshPath, "-f", "-c", script)
	cmd.Env = []string{
		"HOME=" + home,
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"XDG_STATE_HOME=" + filepath.Join(home, ".local", "state"),
		"SSHC_LANG=en",
		"FPATH_DIR=" + fpathDir,
		"ZCOMPDUMP=" + zcompdump,
	}
	rawOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("zsh E2E failed: %v\n%s", err, string(rawOut))
	}

	sections := parseSectionOutput(string(rawOut))
	for _, alias := range []string{"db-main", "web-1"} {
		if !slices.Contains(sections["show_initial"], alias) {
			t.Errorf("zsh show_initial missing %q: %v", alias, sections["show_initial"])
		}
	}
	if !slices.Contains(sections["set_key"], "StrictHostKeyChecking") {
		t.Errorf("zsh set_key missing StrictHostKeyChecking: %v", sections["set_key"])
	}
	for _, val := range []string{"accept-new", "ask", "no", "off", "yes"} {
		if !slices.Contains(sections["set_enum"], val) {
			t.Errorf("zsh set_enum missing %q: %v", val, sections["set_enum"])
		}
	}
	if !slices.Contains(sections["show_after_add"], "fresh-zsh") {
		t.Errorf("zsh show_after_add missing dynamically added fresh-zsh: %v", sections["show_after_add"])
	}
}

func TestCompletionRealFishE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("real fish E2E runs on Unix shells")
	}
	fishPath, err := exec.LookPath("fish")
	if err != nil {
		if os.Getenv("SSHC_REQUIRE_FISH") == "1" {
			t.Fatalf("SSHC_REQUIRE_FISH=1 but fish not found in PATH: %v", err)
		}
		t.Skip("fish not installed")
	}

	binDir := buildCompletionTestBinary(t)
	home := setupShellE2EHome(t)
	markerFile := filepath.Join(home, "fish-match-exec-ran")
	mainCfgPath := filepath.Join(home, ".ssh", "config")
	existingCfg, err := os.ReadFile(mainCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(mainCfgPath, append([]byte("Match exec \"touch "+markerFile+"\"\n  User danger\n"), existingCfg...), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Generate sshc.fish, verify syntax via `fish -n`, and test autoload from $XDG_CONFIG_HOME/fish/completions/sshc.fish.
	xdgConfig := filepath.Join(home, ".config")
	xdgState := filepath.Join(home, ".local", "state")
	fishCompDir := filepath.Join(xdgConfig, "fish", "completions")
	if err := os.MkdirAll(fishCompDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fishCompFile := filepath.Join(fishCompDir, "sshc.fish")

	genCmd := exec.Command(filepath.Join(binDir, "sshc"), "completion", "fish")
	genCmd.Env = []string{
		"HOME=" + home,
		"PATH=" + binDir,
		"XDG_CONFIG_HOME=" + xdgConfig,
		"XDG_STATE_HOME=" + xdgState,
		"SSHC_LANG=en",
	}
	fishScriptBytes, err := genCmd.Output()
	if err != nil {
		t.Fatalf("sshc completion fish failed: %v", err)
	}
	if err := os.WriteFile(fishCompFile, fishScriptBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	syntaxCmd := exec.Command(fishPath, "-n", fishCompFile)
	if syntaxOut, err := syntaxCmd.CombinedOutput(); err != nil || len(bytes.TrimSpace(syntaxOut)) != 0 {
		t.Fatalf("fish -n failed (err=%v): %s", err, string(syntaxOut))
	}

	autoloadScript := `
echo "=== connect_initial ==="
complete -C "sshc connect "
echo "=== ls_tag ==="
complete -C "sshc ls --tag "
echo "=== ls_group ==="
complete -C "sshc ls --group "
echo "=== set_key ==="
complete -C "sshc set web-1 StrictHost"
echo "=== set_enum ==="
complete -C "sshc set web-1 StrictHostKeyChecking "
sshc add fresh-fish --hostname 10.0.1.77 --no-verify >/dev/null
echo "=== connect_after_add ==="
complete -C "sshc connect "
`
	cmd := exec.Command(fishPath, "-c", autoloadScript)
	cmd.Env = []string{
		"HOME=" + home,
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"XDG_CONFIG_HOME=" + xdgConfig,
		"XDG_STATE_HOME=" + xdgState,
		"SSHC_LANG=en",
	}
	rawOut, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fish autoload E2E failed: %v\n%s", err, string(rawOut))
	}
	if _, err := os.Stat(markerFile); !os.IsNotExist(err) {
		t.Fatalf("Match exec was executed during fish completion!")
	}

	sections := parseSectionOutput(string(rawOut))
	connectInitial := completionNames(sections["connect_initial"])
	for _, alias := range []string{"db-main", "web-1"} {
		if !slices.Contains(connectInitial, alias) {
			t.Errorf("fish connect_initial missing %q: %v", alias, sections["connect_initial"])
		}
	}
	if slices.Contains(connectInitial, "*") {
		t.Errorf("fish connect_initial unexpectedly included wildcard '*': %v", sections["connect_initial"])
	}
	lsTags := completionNames(sections["ls_tag"])
	for _, tag := range []string{"db", "prod", "web"} {
		if !slices.Contains(lsTags, tag) {
			t.Errorf("fish ls_tag missing %q: %v", tag, sections["ls_tag"])
		}
	}
	lsGroups := completionNames(sections["ls_group"])
	for _, grp := range []string{"data", "work"} {
		if !slices.Contains(lsGroups, grp) {
			t.Errorf("fish ls_group missing %q: %v", grp, sections["ls_group"])
		}
	}
	if !slices.Contains(completionNames(sections["set_key"]), "StrictHostKeyChecking") {
		t.Errorf("fish set_key missing StrictHostKeyChecking: %v", sections["set_key"])
	}
	setEnums := completionNames(sections["set_enum"])
	for _, val := range []string{"accept-new", "ask", "no", "off", "yes"} {
		if !slices.Contains(setEnums, val) {
			t.Errorf("fish set_enum missing %q: %v", val, sections["set_enum"])
		}
	}
	if !slices.Contains(completionNames(sections["connect_after_add"]), "fresh-fish") {
		t.Errorf("fish connect_after_add missing dynamically added fresh-fish: %v", sections["connect_after_add"])
	}

	// 2. Verify inline `sshc completion fish | source` (without completions/sshc.fish file) and localized descriptions via lang.
	srcXDGConfig := filepath.Join(t.TempDir(), "xdg-config")
	sshcCfgDir := filepath.Join(srcXDGConfig, "sshc")
	if err := os.MkdirAll(sshcCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sshcCfgDir, "config.toml"), []byte("lang = \"zh-CN\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sourceScript := `
sshc completion fish | source
echo "=== source_connect ==="
complete -C "sshc connect "
echo "=== source_ls_tag ==="
complete -C "sshc ls --tag "
echo "=== source_root_cfg_zh ==="
complete -C "sshc "
echo "=== source_root_env_en ==="
set -gx SSHC_LANG en
complete -C "sshc "
echo "=== source_root_env_zh ==="
set -gx SSHC_LANG zh-CN
complete -C "sshc "
`
	srcCmd := exec.Command(fishPath, "-c", sourceScript)
	srcCmd.Env = []string{
		"HOME=" + home,
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"XDG_CONFIG_HOME=" + srcXDGConfig,
		"XDG_STATE_HOME=" + xdgState,
		"LANG=en_US.UTF-8",
	}
	srcOut, err := srcCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fish source E2E failed: %v\n%s", err, string(srcOut))
	}
	srcSections := parseSectionOutput(string(srcOut))
	for _, alias := range []string{"db-main", "web-1", "fresh-fish"} {
		if !slices.Contains(completionNames(srcSections["source_connect"]), alias) {
			t.Errorf("fish source_connect missing %q: %v", alias, srcSections["source_connect"])
		}
	}
	for _, tag := range []string{"db", "prod", "web"} {
		if !slices.Contains(completionNames(srcSections["source_ls_tag"]), tag) {
			t.Errorf("fish source_ls_tag missing %q: %v", tag, srcSections["source_ls_tag"])
		}
	}
	if !slices.Contains(srcSections["source_root_cfg_zh"], "ls\t列出主机") {
		t.Errorf("fish source_root_cfg_zh missing Chinese description: %v", srcSections["source_root_cfg_zh"])
	}
	if !slices.Contains(srcSections["source_root_env_en"], "ls\tList hosts") {
		t.Errorf("fish source_root_env_en missing English description: %v", srcSections["source_root_env_en"])
	}
	if !slices.Contains(srcSections["source_root_env_zh"], "ls\t列出主机") {
		t.Errorf("fish source_root_env_zh missing Chinese description: %v", srcSections["source_root_env_zh"])
	}

	// 3. Read-only degradation: missing ssh, missing/read-only BOM+CRLF symlink config, and corrupt config.toml.
	emptyHome := t.TempDir()
	emptyXDGConfig := filepath.Join(emptyHome, "xdg-cfg")
	emptyXDGState := filepath.Join(emptyHome, "xdg-state")
	degradeScript := `
sshc completion fish | source
echo "=== empty_connect ==="
complete -C "sshc connect "
echo "=== empty_ls_tag ==="
complete -C "sshc ls --tag "
`
	emptyCmd := exec.Command(fishPath, "-c", degradeScript)
	emptyCmd.Env = []string{
		"HOME=" + emptyHome,
		"PATH=" + binDir, // no ssh in PATH
		"XDG_CONFIG_HOME=" + emptyXDGConfig,
		"XDG_STATE_HOME=" + emptyXDGState,
		"SSHC_LANG=en",
	}
	emptyOut, err := emptyCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fish missing-config E2E failed: %v\n%s", err, string(emptyOut))
	}
	emptySections := parseSectionOutput(string(emptyOut))
	if len(emptySections["empty_connect"]) != 0 || len(emptySections["empty_ls_tag"]) != 0 {
		t.Fatalf("fish missing-config leaked completions: %+v", emptySections)
	}
	for _, absent := range []string{filepath.Join(emptyXDGConfig, "sshc"), filepath.Join(emptyXDGState, "sshc")} {
		if _, err := os.Stat(absent); !os.IsNotExist(err) {
			t.Fatalf("fish completion unexpectedly created %s", absent)
		}
	}

	// Read-only BOM + CRLF symlink config + corrupt config.toml must remain untouched and not leak warnings/JSON during completion.
	roSSHDir := filepath.Join(emptyHome, ".ssh")
	if err := os.MkdirAll(roSSHDir, 0o700); err != nil {
		t.Fatal(err)
	}
	roTarget := filepath.Join(roSSHDir, "config.target")
	roBytes := []byte("\xef\xbb\xbf# sshc: tags=rotag\r\nHost ro-box\r\n  HostName 10.9.0.1\r\n")
	if err := os.WriteFile(roTarget, roBytes, 0o400); err != nil {
		t.Fatal(err)
	}
	roLink := filepath.Join(roSSHDir, "config")
	if err := os.Symlink(roTarget, roLink); err != nil {
		t.Fatal(err)
	}
	roFishCompDir := filepath.Join(emptyXDGConfig, "fish", "completions")
	if err := os.MkdirAll(roFishCompDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roFishCompDir, "sshc.fish"), fishScriptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	badCfgDir := filepath.Join(emptyXDGConfig, "sshc")
	if err := os.MkdirAll(badCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	badCfgPath := filepath.Join(badCfgDir, "config.toml")
	badCfgBytes := []byte("[broken toml\n")
	if err := os.WriteFile(badCfgPath, badCfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Stat(roLink)
	if err != nil {
		t.Fatal(err)
	}

	roCompleteScript := `
echo "=== empty_connect ==="
complete -C "sshc connect "
echo "=== empty_ls_tag ==="
complete -C "sshc ls --tag "
`
	var roStdout, roStderr bytes.Buffer
	roCmd := exec.Command(fishPath, "-c", roCompleteScript)
	roCmd.Stdout = &roStdout
	roCmd.Stderr = &roStderr
	roCmd.Env = []string{
		"HOME=" + emptyHome,
		"PATH=" + binDir,
		"XDG_CONFIG_HOME=" + emptyXDGConfig,
		"XDG_STATE_HOME=" + emptyXDGState,
		"SSHC_LANG=en",
	}
	if err := roCmd.Run(); err != nil {
		t.Fatalf("fish readonly/corrupt E2E failed: %v\nstdout=%s\nstderr=%s", err, roStdout.String(), roStderr.String())
	}
	roOut := roStdout.String()
	if strings.Contains(roOut, `"error"`) || strings.Contains(roOut, "TOML") || strings.Contains(roStderr.String(), "TOML") || strings.Contains(roStderr.String(), `"error"`) {
		t.Fatalf("fish readonly/corrupt leaked diagnostic text: stdout=%q stderr=%q", roOut, roStderr.String())
	}
	roSections := parseSectionOutput(roOut)
	if !slices.Contains(completionNames(roSections["empty_connect"]), "ro-box") {
		t.Errorf("fish readonly connect missing ro-box: %v", roSections["empty_connect"])
	}
	if !slices.Contains(completionNames(roSections["empty_ls_tag"]), "rotag") {
		t.Errorf("fish readonly ls --tag missing rotag: %v", roSections["empty_ls_tag"])
	}
	afterInfo, err := os.Stat(roLink)
	if err != nil {
		t.Fatal(err)
	}
	gotRO, err := os.ReadFile(roLink)
	if err != nil || !bytes.Equal(gotRO, roBytes) || beforeInfo.Mode() != afterInfo.Mode() {
		t.Fatalf("readonly BOM+CRLF config altered: err=%v modeBefore=%v modeAfter=%v", err, beforeInfo.Mode(), afterInfo.Mode())
	}
	if linkDest, err := os.Readlink(roLink); err != nil || linkDest != roTarget {
		t.Fatalf("readonly symlink altered: %q %v", linkDest, err)
	}
	if gotBad, err := os.ReadFile(badCfgPath); err != nil || !bytes.Equal(gotBad, badCfgBytes) {
		t.Fatalf("corrupt config.toml altered: err=%v", err)
	}
}
