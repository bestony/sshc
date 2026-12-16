package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/secrets"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/bestony/sshc/internal/ui"
	"github.com/spf13/cobra"
)

type passHooks struct {
	keyring        secrets.KeyringDriver
	cache          secrets.IdentityCache
	passRunner     secrets.PassRunner
	now            func() time.Time
	evalCtx        *sc.EvalContext
	onBeforeCommit func()
}

type cliPassPrompter struct {
	o      *options
	stdin  io.Reader
	stderr io.Writer
	prober terminal.Prober
}

func (p cliPassPrompter) readNoEcho(prompt string) ([]byte, error) {
	in := p.stdin
	if in == nil {
		in = os.Stdin
	}
	// Check native terminal capability BEFORE printing prompt so non-TTY/mintty
	// and JSON error paths never emit a stray prompt line to stderr.
	if !p.prober.IsTerminal(in) {
		if p.prober.IsCygwinTerminal(in) {
			return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonMintty}
		}
		return nil, &terminal.TTYRequiredError{Reason: terminal.ReasonNotTTY}
	}
	_, _ = fmt.Fprint(p.stderr, prompt)
	pw, err := p.prober.ReadPassword(in)
	_, _ = fmt.Fprintln(p.stderr)
	if err != nil {
		var ttyErr *terminal.TTYRequiredError
		if errors.As(err, &ttyErr) {
			return nil, ttyErr
		}
		return nil, &secrets.Error{Code: "cancelled", Detail: err.Error(), Err: err}
	}
	return pw, nil
}

func (p cliPassPrompter) PromptHostPassword(account string) ([]byte, error) {
	prompt := p.o.local(
		fmt.Sprintf("Password for %s: ", account),
		fmt.Sprintf("请输入 %s 的密码: ", account),
	)
	pw, err := p.readNoEcho(prompt)
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 {
		return nil, &secrets.Error{Code: "invalid_value", Detail: "empty_password"}
	}
	return pw, nil
}

func (p cliPassPrompter) PromptMasterPassword(confirm bool) ([]byte, error) {
	if !confirm {
		prompt := p.o.local(
			"Master password for secrets.age: ",
			"请输入 secrets.age 的主密码: ",
		)
		return p.readNoEcho(prompt)
	}
	pw1, err := p.readNoEcho(p.o.local(
		"Create master password for secrets.age: ",
		"请设置 secrets.age 的主密码: ",
	))
	if err != nil {
		return nil, err
	}
	if len(pw1) == 0 {
		return nil, &secrets.Error{Code: "invalid_value", Detail: "empty_master_password"}
	}
	pw2, err := p.readNoEcho(p.o.local(
		"Confirm master password: ",
		"请再次输入主密码确认: ",
	))
	if err != nil {
		clear(pw1)
		return nil, err
	}
	defer clear(pw2)
	if !bytes.Equal(pw1, pw2) {
		clear(pw1)
		return nil, &secrets.Error{Code: "invalid_value", Detail: "master_password_mismatch"}
	}
	return pw1, nil
}

func passCommand(
	o *options,
	in io.Reader,
	stdout, stderr io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	storeMode settings.SecretStoreMode,
	rc runConfig,
) *cobra.Command {
	root := &cobra.Command{
		Use:   "pass",
		Short: "Save, list, and remove host passwords in the credential store",
		Long: "Manage saved passwords for hosts that require password authentication. Credentials are indexed by effective user@hostname:port and never stored in plaintext or inside ssh_config (only auth=password is written to the host's # sshc: metadata line).\n" +
			"Security recommendation: Prefer SSH key authentication whenever the server allows it.",
		Example: "sshc pass set nas\nsshc pass ls\nsshc pass rm nas",
		Annotations: map[string]string{
			"zh": "在凭据库中保存、列出和删除主机密码",
			"long_zh": "管理只能通过密码登录的主机凭据。凭据按生效值 user@hostname:port 索引，绝不以明文落盘或写入 ssh_config（仅在主机前置 # sshc: 行联动维护 auth=password 标记）。\n" +
				"安全提示：服务器上能用密钥认证时，请优先使用 SSH 密钥。",
		},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &cmdError{
					command:  "pass",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s %q", o.local("Unknown subcommand", "未知子命令"), args[0]),
					exitCode: exitInvalidUsage,
				}
			}
			if err := validate(cmd); err != nil {
				return err
			}
			return o.help(cmd, stdout)
		},
	}

	root.AddCommand(
		passSetCommand(o, in, stdout, stderr, validate, prober, storeMode, rc),
		passListCommand(o, in, stdout, stderr, validate, prober, storeMode, rc),
		passRemoveCommand(o, in, stdout, stderr, validate, prober, storeMode, rc),
	)
	return root
}

func passSetCommand(
	o *options,
	in io.Reader,
	stdout, stderr io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	storeMode settings.SecretStoreMode,
	rc runConfig,
) *cobra.Command {
	var dryRun, split, allAliases, noVerify bool

	cmd := &cobra.Command{
		Use:     "set ALIAS",
		Short:   "Save a host password without echo and mark auth=password",
		Example: "sshc pass set nas\nsshc pass set web-1 --split\nsshc pass set nas --dry-run",
		Annotations: map[string]string{
			"zh": "无回显输入并保存主机密码，同时写入 auth=password",
		},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command: "pass set",
					code:    "invalid_usage",
					message: o.local(
						"Custom SSH configuration is supported only for read-only commands and connections",
						"自定义 SSH 配置仅适用于只读命令和连接",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "pass set",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc pass set ALIAS [--dry-run] [--no-verify] [--split] [--all-aliases]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			if split && allAliases {
				return &cmdError{
					command: "pass set",
					code:    "invalid_usage",
					message: o.local(
						"--split and --all-aliases cannot be used together",
						"--split 和 --all-aliases 不能同时使用",
					),
					exitCode: exitInvalidUsage,
				}
			}

			alias := args[0]
			cat, err := loadPassCatalog("pass set", o, rc.userHomeDir, false)
			if err != nil {
				return err
			}

			evalCtx := passEvalContext(rc)
			acctRes, err := cat.ResolveAccount(alias, evalCtx)
			if err != nil {
				return mapPassHostError("pass set", o, err)
			}

			authPlan, err := cat.PlanPassAuth(hosts.PassAuthRequest{
				Command:    "pass-set",
				Alias:      alias,
				Split:      split,
				AllAliases: allAliases,
			})
			if err != nil {
				return mapPassHostError("pass set", o, err)
			}
			authPlan.Plan.SetEnv(o.getenv, rc.userHomeDir)

			prompter := cliPassPrompter{o: o, stdin: in, stderr: stderr, prober: prober}
			store, err := resolvePassStore(storeMode, o, rc, prompter)
			if err != nil {
				return mapPassSecretError("pass set", o, err)
			}

			var warnings []WarningItem
			if acctRes.MatchAffected {
				warnings = append(warnings, WarningItem{
					Code: "match_affected",
					Message: o.local(
						fmt.Sprintf("Host %s may be affected by Match blocks; account %s was computed statically without executing Match exec", alias, acctRes.Account),
						fmt.Sprintf("主机 %s 可能受 Match 块影响；条目名 %s 已按静态配置计算且未执行 Match exec", alias, acctRes.Account),
					),
				})
			}

			if dryRun {
				diff := authPlan.Plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "pass set", schema.PassSetData{
						Alias:    alias,
						Account:  acctRes.Account,
						Store:    string(store.Kind()),
						Location: store.Location(),
						File:     authPlan.Plan.File,
						Changed:  false,
						DryRun:   true,
						Backup:   nil,
						Diff:     &diff,
					}, warnings)
				}
				emitTextWarnings(stderr, o, warnings)
				if diff != "" {
					writeColoredDiff(stdout, o, diff)
				}
				_, err := fmt.Fprintln(stdout, o.local(
					fmt.Sprintf("Dry run: would save password for %s (%s) to %s; nothing written", alias, acctRes.Account, displayStoreLocation(o, store)),
					fmt.Sprintf("预览完成：将为 %s（%s）保存密码至 %s；未写入文件", alias, acctRes.Account, displayStoreLocation(o, store)),
				))
				return err
			}

			if authPlan.AuthChanged {
				if err := authPlan.Plan.Capture(); err != nil {
					return mapPassHostError("pass set", o, err)
				}
			}

			pw, err := prompter.PromptHostPassword(acctRes.Account)
			if err != nil {
				return mapPassSecretError("pass set", o, err)
			}
			defer clear(pw)

			// Track pre-existing entry status only when config write can fail, so we can
			// best-effort roll back newly created entries on concurrent_modification / write_failed.
			existedBefore := false
			var prevSecret []byte
			if authPlan.AuthChanged {
				if existingList, lErr := store.List(); lErr == nil {
					for _, e := range existingList {
						if e.Account == acctRes.Account {
							existedBefore = true
							break
						}
					}
				}
				if existedBefore && store.Kind() == secrets.BackendFile {
					if prev, gErr := store.Get(acctRes.Account); gErr == nil {
						prevSecret = prev
						defer clear(prevSecret)
					}
				}
			}

			if err := store.Set(acctRes.Account, pw); err != nil {
				return mapPassSecretError("pass set", o, err)
			}

			if rc.passHooks.onBeforeCommit != nil {
				rc.passHooks.onBeforeCommit()
			}

			var backupPtr *string
			if authPlan.AuthChanged {
				authPlan.Plan.Verify = o.buildVerifyOptions(noVerify)
				backupPath, commitErr := authPlan.Plan.Commit()
				if commitErr != nil {
					// Best-effort rollback of credential change on ssh_config commit failure.
					if !existedBefore {
						_, _ = store.Delete(acctRes.Account)
					} else if len(prevSecret) > 0 {
						_ = store.Set(acctRes.Account, prevSecret)
					}
					return mapPassHostError("pass set", o, commitErr)
				}
				warnings = append(warnings, formatVerifyWarnings(*o, authPlan.Plan.VerifyWarnings)...)
				if backupPath != "" {
					b := backupPath
					backupPtr = &b
				}
			}

			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "pass set", schema.PassSetData{
					Alias:    alias,
					Account:  acctRes.Account,
					Store:    string(store.Kind()),
					Location: store.Location(),
					File:     authPlan.Plan.File,
					Changed:  true,
					DryRun:   false,
					Backup:   backupPtr,
				}, warnings)
			}

			emitTextWarnings(stderr, o, warnings)
			msg := o.local(
				fmt.Sprintf("Saved password for %s (%s) to %s", alias, acctRes.Account, displayStoreLocation(o, store)),
				fmt.Sprintf("已为 %s（%s）保存密码至 %s", alias, acctRes.Account, displayStoreLocation(o, store)),
			)
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			} else {
				msg = ui.SymbolSuccess + " " + msg
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without prompting or writing")
	flags.BoolVar(&noVerify, "no-verify", false, noVerifyFlagUsage)
	flags.BoolVar(&split, "split", false, "Edit just this alias")
	flags.BoolVar(&allAliases, "all-aliases", false, "Edit the entire shared block")
	return cmd
}

func passListCommand(
	o *options,
	in io.Reader,
	stdout, stderr io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	storeMode settings.SecretStoreMode,
	rc runConfig,
) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "ls",
		Short:   "List saved password entries and their storage location (never displays passwords)",
		Example: "sshc pass ls\nsshc pass ls --json",
		Annotations: map[string]string{
			"zh": "列出已保存的密码条目名和存储位置（不显示密码）",
		},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if len(args) != 0 {
				return &cmdError{
					command:  "pass ls",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc pass ls", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}

			prompter := cliPassPrompter{o: o, stdin: in, stderr: stderr, prober: prober}
			store, err := resolvePassStore(storeMode, o, rc, prompter)
			if err != nil {
				return mapPassSecretError("pass ls", o, err)
			}

			stored, err := store.List()
			if err != nil {
				return mapPassSecretError("pass ls", o, err)
			}

			var (
				aliasMap      = map[string][]string{}
				matchAffected bool
			)
			cat, catErr := loadPassCatalog("pass ls", o, rc.userHomeDir, true)
			if catErr != nil {
				return catErr
			}
			if cat != nil {
				aliasMap, matchAffected = cat.AccountAliases(passEvalContext(rc))
			}

			var warnings []WarningItem
			if matchAffected && len(stored) > 0 {
				warnings = append(warnings, WarningItem{
					Code: "match_affected",
					Message: o.local(
						"SSH config contains Match blocks; host aliases were matched statically without executing Match exec",
						"SSH 配置包含 Match 块；主机别名已按静态配置关联且未执行 Match exec",
					),
				})
			}

			entries := make([]schema.PassEntry, 0, len(stored))
			for _, item := range stored {
				aliases := schema.NonNilSlice(aliasMap[item.Account])
				entries = append(entries, schema.PassEntry{
					Aliases:  aliases,
					Account:  item.Account,
					Store:    string(item.Store),
					Location: item.Location,
				})
			}

			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "pass ls", schema.PassListData{
					Store:    string(store.Kind()),
					Location: store.Location(),
					Entries:  entries,
				}, warnings)
			}

			emitTextWarnings(stderr, o, warnings)
			if len(entries) == 0 {
				_, err := fmt.Fprintln(stdout, o.local(
					fmt.Sprintf("No saved passwords in %s", displayStoreLocation(o, store)),
					fmt.Sprintf("%s 中没有已保存的密码", displayStoreLocation(o, store)),
				))
				return err
			}

			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			header := "ALIAS\tACCOUNT\tSTORE"
			if o.outTheme != nil {
				header = o.outTheme.HeadingText("ALIAS") + "\t" + o.outTheme.HeadingText("ACCOUNT") + "\t" + o.outTheme.HeadingText("STORE")
			}
			_, _ = fmt.Fprintln(tw, header)
			for _, item := range entries {
				aliasCol := "-"
				if len(item.Aliases) > 0 {
					aliasCol = strings.Join(item.Aliases, ",")
				}
				locCol := item.Location
				if item.Store == string(secrets.BackendFile) {
					locCol = prettyPathWithHome(item.Location, o.homeDir())
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", aliasCol, item.Account, locCol)
			}
			return tw.Flush()
		},
	}
	return cmd
}

func passRemoveCommand(
	o *options,
	in io.Reader,
	stdout, stderr io.Writer,
	validate func(*cobra.Command) error,
	prober terminal.Prober,
	storeMode settings.SecretStoreMode,
	rc runConfig,
) *cobra.Command {
	var dryRun, split, allAliases, noVerify bool

	cmd := &cobra.Command{
		Use:     "rm ALIAS",
		Short:   "Remove a saved host password and clear auth=password",
		Example: "sshc pass rm nas\nsshc pass rm nas --dry-run",
		Annotations: map[string]string{
			"zh": "删除已保存的主机密码并移除 auth=password",
		},
		Args:          cobra.ArbitraryArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validate(cmd); err != nil {
				return err
			}
			if o.config != "" {
				return &cmdError{
					command: "pass rm",
					code:    "invalid_usage",
					message: o.local(
						"Custom SSH configuration is supported only for read-only commands and connections",
						"自定义 SSH 配置仅适用于只读命令和连接",
					),
					exitCode: exitInvalidUsage,
				}
			}
			if len(args) != 1 {
				return &cmdError{
					command:  "pass rm",
					code:     "invalid_usage",
					message:  fmt.Sprintf("%s: sshc pass rm ALIAS [--dry-run] [--no-verify] [--split] [--all-aliases]", o.local("Usage", "用法")),
					exitCode: exitInvalidUsage,
				}
			}
			if split && allAliases {
				return &cmdError{
					command: "pass rm",
					code:    "invalid_usage",
					message: o.local(
						"--split and --all-aliases cannot be used together",
						"--split 和 --all-aliases 不能同时使用",
					),
					exitCode: exitInvalidUsage,
				}
			}

			alias := args[0]
			cat, err := loadPassCatalog("pass rm", o, rc.userHomeDir, false)
			if err != nil {
				return err
			}

			evalCtx := passEvalContext(rc)
			acctRes, err := cat.ResolveAccount(alias, evalCtx)
			if err != nil {
				return mapPassHostError("pass rm", o, err)
			}

			authPlan, err := cat.PlanPassAuth(hosts.PassAuthRequest{
				Command:    "pass-rm",
				Alias:      alias,
				Split:      split,
				AllAliases: allAliases,
			})
			if err != nil {
				return mapPassHostError("pass rm", o, err)
			}
			authPlan.Plan.SetEnv(o.getenv, rc.userHomeDir)

			prompter := cliPassPrompter{o: o, stdin: in, stderr: stderr, prober: prober}
			store, err := resolvePassStore(storeMode, o, rc, prompter)
			if err != nil {
				return mapPassSecretError("pass rm", o, err)
			}

			var warnings []WarningItem
			if acctRes.MatchAffected {
				warnings = append(warnings, WarningItem{
					Code: "match_affected",
					Message: o.local(
						fmt.Sprintf("Host %s may be affected by Match blocks; account %s was computed statically without executing Match exec", alias, acctRes.Account),
						fmt.Sprintf("主机 %s 可能受 Match 块影响；条目名 %s 已按静态配置计算且未执行 Match exec", alias, acctRes.Account),
					),
				})
			}

			if dryRun {
				diff := authPlan.Plan.Diff()
				if o.jsonMode() {
					return writeEnvelopeOK(stdout, o, "pass rm", schema.PassRemoveData{
						Alias:         alias,
						Account:       acctRes.Account,
						Store:         string(store.Kind()),
						Location:      store.Location(),
						File:          authPlan.Plan.File,
						RemovedSecret: false,
						RemovedAuth:   false,
						Changed:       false,
						DryRun:        true,
						Backup:        nil,
						Diff:          &diff,
					}, warnings)
				}
				emitTextWarnings(stderr, o, warnings)
				if diff != "" {
					writeColoredDiff(stdout, o, diff)
				}
				_, err := fmt.Fprintln(stdout, o.local(
					fmt.Sprintf("Dry run: would remove saved password for %s (%s) from %s; nothing written", alias, acctRes.Account, displayStoreLocation(o, store)),
					fmt.Sprintf("预览完成：将从 %s 删除 %s（%s）的密码；未写入文件", displayStoreLocation(o, store), alias, acctRes.Account),
				))
				return err
			}

			if authPlan.AuthChanged {
				if err := authPlan.Plan.Capture(); err != nil {
					return mapPassHostError("pass rm", o, err)
				}
			}

			// Capture previous secret only for unlocked file backend when config commit could fail.
			var prevSecret []byte
			if authPlan.AuthChanged && store.Kind() == secrets.BackendFile {
				if prev, gErr := store.Get(acctRes.Account); gErr == nil {
					prevSecret = prev
					defer clear(prevSecret)
				}
			}

			removedSecret, err := store.Delete(acctRes.Account)
			if err != nil {
				return mapPassSecretError("pass rm", o, err)
			}

			if rc.passHooks.onBeforeCommit != nil {
				rc.passHooks.onBeforeCommit()
			}

			var backupPtr *string
			removedAuth := false
			if authPlan.AuthChanged {
				authPlan.Plan.Verify = o.buildVerifyOptions(noVerify)
				backupPath, commitErr := authPlan.Plan.Commit()
				if commitErr != nil {
					if removedSecret && len(prevSecret) > 0 {
						_ = store.Set(acctRes.Account, prevSecret)
					}
					return mapPassHostError("pass rm", o, commitErr)
				}
				warnings = append(warnings, formatVerifyWarnings(*o, authPlan.Plan.VerifyWarnings)...)
				removedAuth = true
				if backupPath != "" {
					b := backupPath
					backupPtr = &b
				}
			}

			changed := removedSecret || removedAuth
			if o.jsonMode() {
				return writeEnvelopeOK(stdout, o, "pass rm", schema.PassRemoveData{
					Alias:         alias,
					Account:       acctRes.Account,
					Store:         string(store.Kind()),
					Location:      store.Location(),
					File:          authPlan.Plan.File,
					RemovedSecret: removedSecret,
					RemovedAuth:   removedAuth,
					Changed:       changed,
					DryRun:        false,
					Backup:        backupPtr,
				}, warnings)
			}

			emitTextWarnings(stderr, o, warnings)
			if !changed {
				_, err := fmt.Fprintln(stdout, o.local(
					fmt.Sprintf("No saved password for %s (%s)", alias, acctRes.Account),
					fmt.Sprintf("主机 %s（%s）未保存过密码，无变更", alias, acctRes.Account),
				))
				return err
			}

			msg := o.local(
				fmt.Sprintf("Removed saved password for %s (%s)", alias, acctRes.Account),
				fmt.Sprintf("已删除 %s（%s）的密码", alias, acctRes.Account),
			)
			if o.outTheme != nil {
				msg = o.outTheme.SuccessText(msg)
			} else {
				msg = ui.SymbolSuccess + " " + msg
			}
			_, err = fmt.Fprintln(stdout, msg)
			return err
		},
	}

	flags := cmd.Flags()
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without removing or writing")
	flags.BoolVar(&noVerify, "no-verify", false, noVerifyFlagUsage)
	flags.BoolVar(&split, "split", false, "Edit just this alias")
	flags.BoolVar(&allAliases, "all-aliases", false, "Edit the entire shared block")
	return cmd
}

func resolvePassStore(mode settings.SecretStoreMode, o *options, rc runConfig, prompter secrets.Prompter) (secrets.Store, error) {
	return secrets.Resolve(secrets.ResolveOptions{
		Mode:        secrets.Mode(mode),
		GOOS:        o.goos,
		Getenv:      o.getenv,
		UserHomeDir: rc.userHomeDir,
		Prompter:    prompter,
		Keyring:     rc.passHooks.keyring,
		Cache:       rc.passHooks.cache,
		PassRunner:  rc.passHooks.passRunner,
		Now:         rc.passHooks.now,
	})
}

func passEvalContext(rc runConfig) sc.EvalContext {
	if rc.passHooks.evalCtx != nil {
		return *rc.passHooks.evalCtx
	}
	return hosts.Context()
}

func displayStoreLocation(o *options, st secrets.Store) string {
	if st.Kind() == secrets.BackendFile {
		return prettyPathWithHome(st.Location(), o.homeDir())
	}
	return st.Location()
}

func loadPassCatalog(command string, o *options, userHomeDir func() (string, error), allowMissingDefault bool) (*hosts.Catalog, error) {
	var loadOpts []sc.LoadOption
	if userHomeDir != nil {
		if home, err := userHomeDir(); err == nil && home != "" {
			loadOpts = append(loadOpts, sc.WithHomeDir(home))
		}
	}

	var (
		tree *sc.ConfigTree
		err  error
	)
	if o.config != "" {
		tree, err = sc.LoadFile(o.config, loadOpts...)
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration: %v", err),
					fmt.Sprintf("读取 SSH 配置权限不足：%v", err),
				),
				exitCode: exitError,
			}
		}
		if allowMissingDefault && o.config == "" && errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &cmdError{
			command: command,
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Cannot read SSH configuration: %v", err),
				fmt.Sprintf("无法读取 SSH 配置：%v", err),
			),
			exitCode: exitError,
		}
	}

	if allowMissingDefault && o.config == "" && !tree.Exists {
		return nil, nil
	}

	for _, diag := range tree.Diagnostics {
		if diag.Severity != sc.SeverityError {
			continue
		}
		switch diag.Code {
		case sc.ErrFilePermissionDenied:
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Permission denied reading SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("读取 SSH 配置权限不足（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		case sc.ErrFileReadError, sc.ErrIncludeCycle, sc.ErrIncludeDepthExceeded:
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot read SSH configuration (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("无法读取 SSH 配置（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		default:
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("SSH configuration syntax error (%s): %s", diag.Pos.String(), diag.Message),
					fmt.Sprintf("SSH 配置语法错误（%s）：%s", diag.Pos.String(), diag.Message),
				),
				exitCode: exitError,
			}
		}
	}

	cat := hosts.Index(tree)
	cat.BackupKeep = o.settings.Backup
	return cat, nil
}

func mapPassHostError(command string, o *options, err error) error {
	if ce, ok := mapVerifyError(*o, command, err); ok {
		return ce
	}
	var he *hosts.Error
	if !errors.As(err, &he) {
		return &cmdError{
			command:  command,
			code:     "write_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}
	switch he.Code {
	case "host_not_found":
		return &cmdError{
			command:  command,
			code:     "host_not_found",
			message:  strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + he.Detail),
			exitCode: exitError,
		}
	case "ambiguous_host":
		return &cmdError{
			command:  command,
			code:     "ambiguous_host",
			message:  strings.TrimSpace(o.local("Host is defined in multiple places:", "主机别名在多处定义：") + " " + he.Detail),
			exitCode: exitError,
		}
	case "multi_alias_block":
		return &cmdError{
			command: command,
			code:    "multi_alias_block",
			message: o.local(
				fmt.Sprintf("Host block shares multiple aliases (%s); pass --split or --all-aliases", he.Detail),
				fmt.Sprintf("主机块包含多个共享别名（%s），请显式传入 --split 或 --all-aliases", he.Detail),
			),
			exitCode: exitError,
		}
	case "invalid_meta":
		return &cmdError{
			command: command,
			code:    "invalid_meta",
			message: o.local(
				fmt.Sprintf("Invalid # sshc: metadata line (%s)", he.Detail),
				fmt.Sprintf("# sshc: 元数据行无效（%s）", he.Detail),
			),
			exitCode: exitError,
		}
	case "concurrent_modification":
		return &cmdError{
			command: command,
			code:    "concurrent_modification",
			message: o.local(
				fmt.Sprintf("Configuration file was modified concurrently (%s); please retry", he.Detail),
				fmt.Sprintf("配置文件在写入前被并发修改（%s），请重试", he.Detail),
			),
			exitCode: exitError,
		}
	case "invalid_usage":
		if he.Detail == "--split" {
			return &cmdError{
				command: command,
				code:    "invalid_usage",
				message: o.local(
					"--split cannot be used on Host blocks containing wildcards or negated patterns",
					"含通配符或否定模式的 Host 块不能使用 --split",
				),
				exitCode: exitInvalidUsage,
			}
		}
		return &cmdError{
			command:  command,
			code:     "invalid_usage",
			message:  strings.TrimSpace(o.local("Invalid usage:", "参数用法错误：") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_value":
		switch he.Detail {
		case "Port":
			return &cmdError{
				command: command,
				code:    "invalid_value",
				message: o.local(
					"Effective Port is invalid (expected 1-65535 or a valid TCP service name)",
					"生效端口无效（需要 1-65535 或有效的 TCP 服务名）",
				),
				exitCode: exitInvalidUsage,
			}
		case "User":
			return &cmdError{
				command: command,
				code:    "invalid_value",
				message: o.local(
					"Unable to determine effective User for host; configure User in ssh_config",
					"无法确定主机的生效用户名，请在 ssh_config 中配置 User",
				),
				exitCode: exitInvalidUsage,
			}
		default:
			return &cmdError{
				command:  command,
				code:     "invalid_value",
				message:  strings.TrimSpace(o.local("Invalid value:", "取值无效：") + " " + he.Detail),
				exitCode: exitInvalidUsage,
			}
		}
	case "read_failed":
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  strings.TrimSpace(o.local("Cannot read SSH configuration:", "无法读取 SSH 配置：") + " " + he.Detail),
			exitCode: exitError,
		}
	default:
		return &cmdError{
			command:  command,
			code:     "write_failed",
			message:  strings.TrimSpace(o.local("Failed to write SSH configuration:", "写入 SSH 配置失败：") + " " + he.Detail),
			exitCode: exitError,
		}
	}
}

func mapPassSecretError(command string, o *options, err error) error {
	var ttyErr *terminal.TTYRequiredError
	if errors.As(err, &ttyErr) {
		return &cmdError{
			command:  command,
			code:     "invalid_usage",
			message:  FormatTTYRequiredError(o.chinese(), ttyErr),
			exitCode: exitInvalidUsage,
		}
	}
	var se *secrets.Error
	if !errors.As(err, &se) {
		return &cmdError{
			command:  command,
			code:     "write_failed",
			message:  err.Error(),
			exitCode: exitError,
		}
	}
	switch se.Code {
	case "secret_store_unavailable":
		return &cmdError{
			command: command,
			code:    "secret_store_unavailable",
			message: o.local(
				fmt.Sprintf("Credential store is unavailable: %s", se.Detail),
				fmt.Sprintf("凭据库不可用：%s", se.Detail),
			),
			exitCode: exitError,
		}
	case "unlock_failed":
		return &cmdError{
			command: command,
			code:    "unlock_failed",
			message: o.local(
				"Failed to unlock secrets.age: incorrect master password",
				"解锁 secrets.age 失败：主密码错误",
			),
			exitCode: exitError,
		}
	case "cancelled":
		return &cmdError{
			command: command,
			code:    "cancelled",
			message: o.local(
				"Password input cancelled",
				"已取消密码输入",
			),
			exitCode: exitError,
		}
	case "invalid_value":
		switch se.Detail {
		case "empty_password":
			return &cmdError{
				command:  command,
				code:     "invalid_value",
				message:  o.local("Password cannot be empty", "密码不能为空"),
				exitCode: exitInvalidUsage,
			}
		case "empty_master_password":
			return &cmdError{
				command:  command,
				code:     "invalid_value",
				message:  o.local("Master password cannot be empty", "主密码不能为空"),
				exitCode: exitInvalidUsage,
			}
		case "master_password_mismatch":
			return &cmdError{
				command:  command,
				code:     "invalid_value",
				message:  o.local("Master passwords do not match", "两次输入的主密码不一致"),
				exitCode: exitInvalidUsage,
			}
		default:
			return &cmdError{
				command:  command,
				code:     "invalid_value",
				message:  strings.TrimSpace(o.local("Invalid value:", "取值无效：") + " " + se.Detail),
				exitCode: exitInvalidUsage,
			}
		}
	case "read_failed":
		return &cmdError{
			command: command,
			code:    "read_failed",
			message: o.local(
				fmt.Sprintf("Failed to read credential store: %s", se.Detail),
				fmt.Sprintf("读取凭据库失败：%s", se.Detail),
			),
			exitCode: exitError,
		}
	default:
		return &cmdError{
			command: command,
			code:    "write_failed",
			message: o.local(
				fmt.Sprintf("Failed to write credential store: %s", se.Detail),
				fmt.Sprintf("写入凭据库失败：%s", se.Detail),
			),
			exitCode: exitError,
		}
	}
}
