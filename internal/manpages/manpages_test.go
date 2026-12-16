package manpages

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func buildTestCommandTree() *cobra.Command {
	root := &cobra.Command{
		Use:   "sshc",
		Short: "Manage SSH configuration.",
		Long:  "Manage OpenSSH configuration files losslessly. Inspect, edit, check, and connect to hosts.",
		RunE:  func(*cobra.Command, []string) error { return nil },
	}
	root.SetHelpCommand(&cobra.Command{Hidden: true})
	root.CompletionOptions.DisableDefaultCmd = true

	pf := root.PersistentFlags()
	pf.String("config", "/secret/should-not-leak", "SSH configuration for read-only commands and connections")
	pf.Bool("json", false, "Write JSON output")
	pf.String("output", "json", "Output format (text, json)")
	pf.String("lang", "", "Language (en, zh-CN)")
	pf.String("color", "auto", "Color output (auto, always, never)")
	pf.String("schema", "v1", "JSON schema version (v1)")
	pf.Bool("legacy-hidden", false, "Hidden deprecated flag")
	_ = pf.MarkHidden("legacy-hidden")

	root.Flags().BoolP("help", "h", false, "Show help")
	root.Flags().Bool("tui", false, "Browse hosts and preview configuration")
	root.Flags().Bool("version", false, "Show version")

	setCmd := &cobra.Command{
		Use:     "set ALIAS [KEY VALUE]",
		Short:   "Set host options",
		Long:    "Update or add OpenSSH options in a host block. Preserve untouched formatting.",
		Example: "sshc set db-main Port 2222\nsshc set db-main -o ServerAliveInterval=30",
		RunE:    func(*cobra.Command, []string) error { return nil },
	}
	setCmd.Flags().StringArrayP("option", "o", nil, "Set Key=Value")
	setCmd.Flags().Bool("force", false, "Write a value outside the allowed range")

	checkCmd := &cobra.Command{
		Use:   "check [ALIAS...]",
		Short: "Check TCP port reachability for SSH hosts",
		RunE:  func(*cobra.Command, []string) error { return nil },
	}
	checkCmd.Flags().String("timeout", "3s", "Per-host connection timeout (e.g. 2s, 500ms)")

	knockCmd := &cobra.Command{
		Use:   "knock ALIAS",
		Short: "Knock port sequence for a host",
		RunE:  func(*cobra.Command, []string) error { return nil },
	}
	knockSetCmd := &cobra.Command{
		Use:   "set ALIAS PROTO:PORT...",
		Short: "Configure port knocking for a host",
		Long:  "Sequences are stored in plaintext in the # sshc: metadata line by default. --store keyring will ship with pass.",
		RunE:  func(*cobra.Command, []string) error { return nil },
	}
	knockCmd.AddCommand(knockSetCmd)

	hiddenProxy := &cobra.Command{
		Use:    "proxy ALIAS HOST PORT",
		Hidden: true,
		RunE:   func(*cobra.Command, []string) error { return nil },
	}

	root.AddCommand(setCmd, checkCmd, knockCmd, hiddenProxy)
	return root
}

func TestPlanGeneratesAllSectionsAndPassesLint(t *testing.T) {
	root := buildTestCommandTree()
	fixedDate := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	dir := filepath.Join(t.TempDir(), "man")

	plan, err := Plan(root, Options{
		Dir:     dir,
		Version: "1.2.3",
		Date:    fixedDate,
	})
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}

	// Verify caller env defaults were restored after planning.
	if got := root.PersistentFlags().Lookup("config").DefValue; got != "/secret/should-not-leak" {
		t.Fatalf("config DefValue not restored: %q", got)
	}
	if got := root.PersistentFlags().Lookup("output").DefValue; got != "json" {
		t.Fatalf("output DefValue not restored: %q", got)
	}

	if !slices.Equal(plan.Sections, []string{"man1", "man5"}) {
		t.Fatalf("unexpected sections: %v", plan.Sections)
	}

	byRel := make(map[string]Page, len(plan.Pages))
	var names []string
	for _, p := range plan.Pages {
		rel := p.Subdir + "/" + p.Filename
		byRel[rel] = p
		names = append(names, rel)
		if issues := LintRoff(p.Content); len(issues) > 0 {
			t.Errorf("%s failed lintRoff: %v\n---\n%s", rel, issues, string(p.Content))
		}
		// Never leak sanitized dynamic defaults or hidden flags into man pages.
		if bytes.Contains(p.Content, []byte("/secret/should-not-leak")) {
			t.Errorf("%s leaked SSHC_CONFIG value", rel)
		}
		if bytes.Contains(p.Content, []byte("legacy-hidden")) {
			t.Errorf("%s exposed hidden deprecated flag", rel)
		}
		if !bytes.Contains(p.Content, []byte(`"2026-12-15"`)) {
			t.Errorf("%s missing deterministic ISO date", rel)
		}
	}

	wantPages := []string{
		"man1/sshc-check.1",
		"man1/sshc-knock-set.1",
		"man1/sshc-knock.1",
		"man1/sshc-set.1",
		"man1/sshc.1",
		"man5/sshc-meta.5",
	}
	if !slices.Equal(names, wantPages) {
		t.Fatalf("generated pages = %v, want %v", names, wantPages)
	}

	// Check sshc(1) required content.
	rootPage := string(byRel["man1/sshc.1"].Content)
	for _, mustContain := range []string{
		`.TH "SSHC" "1" "2026-12-15" "sshc 1.2.3"`,
		`.SH NAME`,
		`.SH SYNOPSIS`,
		`.SH DESCRIPTION`,
		`.SH OPTIONS`,
		`.SH ENVIRONMENT`,
		`SSHC_CONFIG`,
		`SSHC_OUTPUT`,
		`--json / --output > SSHC_OUTPUT > config.toml > text`,
		`SSHC_LANG`,
		`NO_COLOR`,
		`CLICOLOR_FORCE`,
		`SSHC_DEPRECATED`,
		`SSHC_COMPAT`,
		`SSHC_SECRET_STORE`,
		`SSHC_NO_UPDATE_CHECK`,
		`XDG_CONFIG_HOME`,
		`XDG_STATE_HOME`,
		`.SH FILES`,
		`~/.ssh/config`,
		`$XDG_CONFIG_HOME/sshc/config.toml`,
		`~/.config/sshc/config.toml`,
		`$XDG_CONFIG_HOME/sshc/templates.toml`,
		`~/.config/sshc/templates.toml`,
		`$XDG_CONFIG_HOME/sshc/identity.age`,
		`$XDG_CONFIG_HOME/sshc/secrets.age`,
		`$XDG_STATE_HOME/sshc/backups/`,
		`~/.local/state/sshc/backups/`,
		`$XDG_STATE_HOME/sshc/update-check.json`,
		`~/.local/state/sshc/update-check.json`,
		`$XDG_STATE_HOME/sshc/install.json`,
		`~/.local/state/sshc/install.json`,
		`.SH "EXIT STATUS"`,
		`\fB0\fR`,
		`\fB1\fR`,
		`\fB2\fR`,
		`\fB3\fR`,
		`\fB10\fR`,
		`\fB127\fR`,
		`tty_required`,
		`invalid_config`,
		`ssh_keygen_not_found`,
		`ssh_keyscan_not_found`,
		`sshc connect`,
		`.SH "SEE ALSO"`,
		`\fBsshc-set\fR(1)`,
		`\fBsshc-meta\fR(5)`,
		`--output\fP="text"`,
		`--config\fP=""`,
		`--schema\fP="v1"`,
	} {
		if !strings.Contains(rootPage, mustContain) {
			t.Errorf("sshc(1) missing %q", mustContain)
		}
	}
	exitIdx := strings.Index(rootPage, `.SH "EXIT STATUS"`)
	seeAlsoIdx := strings.Index(rootPage, `.SH "SEE ALSO"`)
	if exitIdx < 0 || seeAlsoIdx <= exitIdx {
		t.Fatalf("sshc(1) missing EXIT STATUS or SEE ALSO section")
	}
	exitSection := rootPage[exitIdx:seeAlsoIdx]
	for _, want := range []string{"template_not_found", "template_exists", "template_readonly", "unsupported_platform", "secret_store_unavailable", "unlock_failed", "config_rejected", "cancelled", "SSHC_OUTPUT", "invalid_config", "ssh_not_found", "ssh_keygen_not_found", "ssh_keyscan_not_found"} {
		if !strings.Contains(exitSection, want) {
			t.Errorf("sshc(1) EXIT STATUS missing %q", want)
		}
	}
	for _, forbidden := range []string{`\fB4\fR`, `\fB5\fR`, `\fB6\fR`, "usage_error", "host_conflict", "parse_error", "file_changed", "permission_denied", "io_error"} {
		if strings.Contains(exitSection, forbidden) {
			t.Errorf("sshc(1) EXIT STATUS unexpectedly contains legacy token %q", forbidden)
		}
	}
	for _, mustNotContain := range []string{"sshc-proxy", "-o,", "-v,"} {
		if strings.Contains(rootPage, mustNotContain) {
			t.Errorf("sshc(1) unexpectedly contains %q", mustNotContain)
		}
	}

	// Check sshc-set(1) includes local + inherited options, EXAMPLES, and SEE ALSO sshc(1).
	setPage := string(byRel["man1/sshc-set.1"].Content)
	for _, mustContain := range []string{
		`.TH "SSHC-SET" "1" "2026-12-15"`,
		`sshc-set \- Set host options`,
		`--option`,
		`.SS "Global Options"`,
		`--output`,
		`.SH EXAMPLES`,
		`\fBsshc\fR(1)`,
	} {
		if !strings.Contains(setPage, mustContain) {
			t.Errorf("sshc-set(1) missing %q\n%s", mustContain, setPage)
		}
	}

	// Check sshc-meta(5) covers # sshc: metadata and ~/.config/sshc/config.toml.
	metaPage := string(byRel["man5/sshc-meta.5"].Content)
	metaJoined := strings.Join(strings.Fields(metaPage), " ")
	for _, mustContain := range []string{
		`.TH "SSHC-META" "5" "2026-12-15" "sshc 1.2.3" "File Formats Manual"`,
		`sshc-meta \- `,
		`# sshc:`,
		`duplicate_meta`,
		`invalid_meta`,
		`\fBtags\fR`,
		`\fBgroup\fR`,
		`\fBdesc\fR`,
		`\fBauth\fR`,
		`\fBknock\fR`,
		`\fBknock-delay\fR`,
		`\fBbackup\fR`,
		`\fBssh\fR`,
		`\fBconfirm_rm\fR`,
		`~/.config/sshc/config.toml`,
		`$XDG_CONFIG_HOME/sshc/config.toml`,
		`\fBverify_write\fR`,
		`\fBallow_exec\fR`,
		`\fBlang\fR`,
		`\fBoutput\fR`,
		`\fBupdate_check\fR`,
		`SSHC_NO_UPDATE_CHECK=1`,
		`\fBconfig\fR`,
		`--config > SSHC_CONFIG > config.toml > ~/.ssh/config`,
		`--no-verify`,
		`templates.toml`,
		`Windows AppData`,
		`macOS Application Support`,
		`CLI flags > environment variables > config.toml > built-in defaults`,
		`--lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en`,
		`\fBsshc\fR(1)`,
		`\fBssh_config\fR(5)`,
	} {
		if !strings.Contains(metaPage, mustContain) && !strings.Contains(metaJoined, mustContain) {
			t.Errorf("sshc-meta(5) missing %q", mustContain)
		}
	}
	if strings.Contains(metaJoined, "future named templates") {
		t.Errorf("sshc-meta(5) still contains outdated 'future named templates' wording")
	}
	if strings.Contains(metaJoined, "config, output") || strings.Contains(metaJoined, "config, lang") {
		t.Errorf("sshc-meta(5) still lists active key lang or output as unimplemented")
	}
	rootJoined := strings.Join(strings.Fields(rootPage), " ")
	if !strings.Contains(rootJoined, "config.toml > LC_ALL > LC_MESSAGES > LANG > en") {
		t.Errorf("sshc(1) SSHC_LANG missing config.toml precedence: %s", rootJoined)
	}
	if !strings.Contains(rootJoined, "--json / --output > SSHC_OUTPUT > config.toml > text") {
		t.Errorf("sshc(1) SSHC_OUTPUT missing config.toml precedence: %s", rootJoined)
	}
}

func TestPlanAutomaticallyIncludesAddedSubcommand(t *testing.T) {
	root := buildTestCommandTree()
	root.AddCommand(&cobra.Command{
		Use:   "custom-sub",
		Short: "Dynamically registered subcommand",
		RunE:  func(*cobra.Command, []string) error { return nil },
	})
	plan, err := Plan(root, Options{Dir: t.TempDir(), Version: "1.0.0", Date: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}
	found := false
	for _, p := range plan.Pages {
		if p.Subdir == "man1" && p.Filename == "sshc-custom-sub.1" {
			found = true
			if issues := LintRoff(p.Content); len(issues) > 0 {
				t.Fatalf("dynamic subcommand page failed lint: %v", issues)
			}
		}
	}
	if !found {
		t.Fatal("expected dynamically added subcommand man page sshc-custom-sub.1")
	}
}

func TestWriteAtomicAndIdempotent(t *testing.T) {
	root := buildTestCommandTree()
	dir := filepath.Join(t.TempDir(), "out-man")
	opts := Options{Dir: dir, Version: "1.0.0", Date: time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)}

	plan, err := Plan(root, opts)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if err := Write(plan); err != nil {
		t.Fatalf("first Write: %v", err)
	}

	firstBytes := make(map[string][]byte, len(plan.Pages))
	for _, p := range plan.Pages {
		data, err := os.ReadFile(p.AbsPath)
		if err != nil {
			t.Fatalf("read %s: %v", p.AbsPath, err)
		}
		if !bytes.Equal(data, p.Content) {
			t.Fatalf("written bytes mismatch for %s", p.AbsPath)
		}
		firstBytes[p.AbsPath] = data
	}

	// Second write should atomically replace with byte-identical output and leave zero temp files.
	if err := Write(plan); err != nil {
		t.Fatalf("second Write: %v", err)
	}
	for _, sec := range []string{"man1", "man5"} {
		entries, err := os.ReadDir(filepath.Join(dir, sec))
		if err != nil {
			t.Fatalf("ReadDir %s: %v", sec, err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".") {
				t.Fatalf("leftover dot temp file in %s: %s", sec, entry.Name())
			}
		}
	}
	for path, want := range firstBytes {
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("idempotent rewrite mismatch for %s: err=%v", path, err)
		}
	}
}
