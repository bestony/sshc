package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knock"
	"github.com/bestony/sshc/internal/netprobe"
	sc "github.com/bestony/sshc/internal/sshconfig"
	"github.com/bestony/sshc/internal/version"
	"github.com/spf13/cobra"
)

type proxyError struct {
	code     string
	message  string
	exitCode int
}

func (e *proxyError) Error() string { return e.message }

func isProxyInvocation(args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return false
		}
		switch arg {
		case "--config", "--color", "--output", "--lang":
			i++
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		return arg == "proxy"
	}
	return false
}

func knockCommand(o *options, w io.Writer, validate func(*cobra.Command) error, rc runConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "knock ALIAS",
		Short: "Knock port sequence for a host",
		Long: "Note: Port knocking only hides ports and is not authentication; knock packets can be observed and replayed.\n" +
			"Known limitation: when invoking ssh -F <file> directly, OpenSSH does not expose the -F path to ProxyCommand, so sshc proxy reads the default SSH config unless SSHC_CONFIG is set or you run sshc --config <file> connect <alias>.",
		Annotations: map[string]string{
			"zh": "执行主机端口敲门",
			"long_zh": "注意：端口敲门仅用于隐藏端口，不是身份认证；敲门包可被抓包观察并重放。\n" +
				"已知限制：直接运行 ssh -F <文件> 时，OpenSSH 不会将 -F 路径传给 ProxyCommand，sshc proxy 会读取默认配置；请设置 SSHC_CONFIG 或改用 sshc --config <文件> connect <别名>。",
		},
		Args: cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) != 1 {
			return &cmdError{
				command:  "knock",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc knock ALIAS", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}

		alias := args[0]
		cat, err := loadKnockCatalog("knock", o, rc.userHomeDir)
		if err != nil {
			return err
		}

		b, err := cat.Find(alias)
		if err != nil {
			return mapKnockHostError("knock", o, err)
		}
		if b.InvalidMeta {
			return &cmdError{
				command: "knock",
				code:    "invalid_meta",
				message: o.local(
					fmt.Sprintf("Invalid # sshc: metadata line for host %s (%s)", alias, b.Doc.Path),
					fmt.Sprintf("主机 %s 的 # sshc: 元数据行无效（%s）", alias, b.Doc.Path),
				),
				exitCode: exitError,
			}
		}
		if !b.HasKnock {
			return &cmdError{
				command: "knock",
				code:    "knock_not_set",
				message: o.local(
					fmt.Sprintf("Host %s has no knock sequence configured", alias),
					fmt.Sprintf("主机 %s 未配置敲门序列", alias),
				),
				exitCode: exitError,
			}
		}
		if b.Knock == nil {
			return &cmdError{
				command: "knock",
				code:    "invalid_meta",
				message: o.local(
					fmt.Sprintf("Invalid knock sequence for host %s", alias),
					fmt.Sprintf("主机 %s 的敲门序列格式无效", alias),
				),
				exitCode: exitError,
			}
		}
		if b.Knock.Store == "keyring" {
			return &cmdError{
				command: "knock",
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Host %s uses knock=keyring, which is not yet supported; credential store support ships with pass", alias),
					fmt.Sprintf("主机 %s 使用了 knock=keyring，暂不支持；凭据库存储将随 pass 一起上线", alias),
				),
				exitCode: exitInvalidUsage,
			}
		}

		steps, err := knock.ParseSteps(b.Knock.Sequence)
		if err != nil {
			return &cmdError{
				command: "knock",
				code:    "invalid_meta",
				message: o.local(
					fmt.Sprintf("Invalid knock sequence for host %s: %v", alias, err),
					fmt.Sprintf("主机 %s 的敲门序列无效：%v", alias, err),
				),
				exitCode: exitError,
			}
		}

		resolved := cat.Tree.Resolve(alias, hosts.Context())
		host := resolved.EffectiveHost
		if host == "" {
			host = alias
		}
		port := 22
		if pv, ok := resolved.Get("Port"); ok && strings.TrimSpace(pv.Expanded) != "" {
			p, pErr := hosts.ResolvePort(pv.Expanded)
			if pErr != nil {
				return &cmdError{
					command: "knock",
					code:    "read_failed",
					message: o.local(
						fmt.Sprintf("Invalid Port %q for host %s", pv.Expanded, alias),
						fmt.Sprintf("主机 %s 的 Port 无效 %q", alias, pv.Expanded),
					),
					exitCode: exitError,
				}
			}
			port = p
		}

		delay := knock.DefaultDelay
		delayStr := delay.String()
		if b.KnockDelay != nil && *b.KnockDelay != "" {
			parsedDelay, dErr := time.ParseDuration(*b.KnockDelay)
			if dErr != nil || parsedDelay <= 0 {
				return &cmdError{
					command: "knock",
					code:    "invalid_meta",
					message: o.local(
						fmt.Sprintf("Invalid knock-delay %q for host %s", *b.KnockDelay, alias),
						fmt.Sprintf("主机 %s 的 knock-delay 无效 %q", alias, *b.KnockDelay),
					),
					exitCode: exitError,
				}
			}
			delay = parsedDelay
			delayStr = *b.KnockDelay
		}

		kopts := knock.Options{Delay: delay}
		if rc.knockOpts != nil {
			kopts = *rc.knockOpts
			if b.KnockDelay != nil && *b.KnockDelay != "" {
				kopts.Delay = delay
			} else if kopts.Delay <= 0 {
				kopts.Delay = delay
			}
		}
		if af, ok := resolved.Get("AddressFamily"); ok && strings.TrimSpace(af.Expanded) != "" {
			kopts.AddressFamily = strings.TrimSpace(af.Expanded)
		}

		warnings := collectKnockMetaWarnings(o, cat.Warnings)
		if resolved.MatchedSection || len(resolved.SkippedDynamic) > 0 {
			warnings = append(warnings, o.local(
				fmt.Sprintf("Host %s may be affected by Match blocks; static HostName/Port used", alias),
				fmt.Sprintf("主机 %s 可能受 Match 块影响；已使用静态求值的 HostName/Port", alias),
			))
		}

		ip, conn, err := knock.Execute(cmd.Context(), host, port, steps, kopts)
		if err != nil {
			if errors.Is(err, knock.ErrPortNotOpen) {
				portWord := "ports"
				if len(steps) == 1 {
					portWord = "port"
				}
				return &cmdError{
					command: "knock",
					code:    "knock_failed",
					message: o.local(
						fmt.Sprintf("Knocked %d %s on %s, but port %d did not open", len(steps), portWord, host, port),
						fmt.Sprintf("已向 %s 敲门 %d 次，但端口 %d 未打开", host, len(steps), port),
					),
					exitCode: exitUnreachable,
				}
			}
			return &cmdError{
				command: "knock",
				code:    "knock_failed",
				message: o.local(
					fmt.Sprintf("Knock failed for %s (%s:%d): %v", alias, host, port, err),
					fmt.Sprintf("主机 %s（%s:%d）敲门失败：%v", alias, host, port, err),
				),
				exitCode: exitUnreachable,
			}
		}
		_ = conn.Close()

		if o.jsonMode() {
			jsonWarnings := append(o.formattedConfigWarnings(), warnings...)
			env := commandEnvelope{
				Schema:  version.SchemaVersion,
				Command: "knock",
				OK:      true,
				Data: map[string]any{
					"alias":       alias,
					"host":        host,
					"ip":          ip.String(),
					"port":        port,
					"knock":       b.Knock,
					"knock_delay": delayStr,
					"open":        true,
				},
				Warnings: jsonWarnings,
			}
			return json.NewEncoder(w).Encode(env)
		}

		writeKnockWarnings(cmd.ErrOrStderr(), o, warnings)
		portWord := "ports"
		if len(steps) == 1 {
			portWord = "port"
		}
		msg := o.local(
			fmt.Sprintf("knocked %d %s on %s, port %d now open", len(steps), portWord, host, port),
			fmt.Sprintf("已向 %s 敲门 %d 次，端口 %d 现已开放", host, len(steps), port),
		)
		if o.outTheme != nil {
			msg = o.outTheme.SuccessText(msg)
		}
		_, err = fmt.Fprintln(w, msg)
		return err
	}

	cmd.AddCommand(knockSetCommand(o, w, validate, rc))
	cmd.AddCommand(knockUnsetCommand(o, w, validate, rc))
	return cmd
}

func knockSetCommand(o *options, w io.Writer, validate func(*cobra.Command) error, rc runConfig) *cobra.Command {
	var delayStr string
	var store string
	var force, dryRun, split, allAliases bool

	cmd := &cobra.Command{
		Use:   "set ALIAS PROTO:PORT...",
		Short: "Configure port knocking for a host",
		Long: "Security note: Port knocking only hides ports and is not authentication; knock packets can be observed and replayed.\n" +
			"Sequences are stored in plaintext in the # sshc: metadata line by default. --store keyring will ship with pass for public dotfiles repositories.",
		Annotations: map[string]string{
			"zh": "为主机配置端口敲门序列",
			"long_zh": "安全提示：端口敲门仅用于隐藏端口，不是身份认证；敲门包可被抓包观察并重放。\n" +
				"敲门序列默认以明文保存在 # sshc: 元数据行；面向公开 dotfiles 仓库的 --store keyring 将随 pass 一起上线。",
		},
		Args: cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.StringVar(&delayStr, "delay", "200ms", "Delay between knock packets (e.g. 200ms)")
	flags.StringVar(&store, "store", "config", "Sequence storage backend (config, keyring)")
	flags.BoolVar(&force, "force", false, "Overwrite an existing ProxyCommand (ProxyJump is always rejected)")
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	flags.BoolVar(&split, "split", false, "Edit just this alias")
	flags.BoolVar(&allAliases, "all-aliases", false, "Edit the entire shared block")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) == 0 {
			return &cmdError{
				command:  "knock set",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc knock set ALIAS PROTO:PORT...", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		if split && allAliases {
			return &cmdError{
				command: "knock set",
				code:    "invalid_usage",
				message: o.local(
					"--split and --all-aliases cannot be used together",
					"--split 和 --all-aliases 不能同时使用",
				),
				exitCode: exitInvalidUsage,
			}
		}

		storeVal := strings.TrimSpace(store)
		if strings.EqualFold(storeVal, "keyring") {
			return &cmdError{
				command: "knock set",
				code:    "invalid_value",
				message: o.local(
					"--store keyring is not yet available; credential store support ships with pass",
					"--store keyring 暂不可用；凭据库存储将随 pass 一起上线",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if storeVal != "config" {
			return &cmdError{
				command: "knock set",
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Invalid --store value %q: expected config (keyring ships with pass)", store),
					fmt.Sprintf("--store 的值无效 %q：请使用 config（keyring 将随 pass 一起上线）", store),
				),
				exitCode: exitInvalidUsage,
			}
		}

		reqDelay := ""
		if flags.Changed("delay") {
			d, err := time.ParseDuration(delayStr)
			if err != nil || d <= 0 {
				return &cmdError{
					command: "knock set",
					code:    "invalid_value",
					message: o.local(
						fmt.Sprintf("Invalid --delay value %q: expected a positive duration such as 200ms", delayStr),
						fmt.Sprintf("--delay 的值无效 %q：需要正时长（如 200ms）", delayStr),
					),
					exitCode: exitInvalidUsage,
				}
			}
			reqDelay = delayStr
		}

		if _, err := hosts.ParseKnockSequence(args[1:]); err != nil {
			return &cmdError{
				command: "knock set",
				code:    "invalid_value",
				message: o.local(
					fmt.Sprintf("Invalid knock sequence: %v", err),
					fmt.Sprintf("敲门序列无效：%v", err),
				),
				exitCode: exitInvalidUsage,
			}
		}

		cat, err := loadKnockCatalog("knock set", o, rc.userHomeDir)
		if err != nil {
			return err
		}

		res, err := cat.PlanKnock(hosts.KnockRequest{
			Command:    "knock-set",
			Alias:      args[0],
			Sequence:   args[1:],
			Delay:      reqDelay,
			Force:      force,
			Split:      split,
			AllAliases: allAliases,
		})
		if err != nil {
			return mapKnockHostError("knock set", o, err)
		}

		if err := res.Plan.Capture(); err != nil {
			return mapKnockCommitError("knock set", o, err)
		}

		warnings := collectKnockMetaWarnings(o, cat.Warnings)
		lookPath := rc.lookPath
		if lookPath == nil {
			lookPath = exec.LookPath
		}
		if _, err := lookPath("sshc"); err != nil {
			warnings = append(warnings, o.local(
				"sshc was not found in PATH; ProxyCommand sshc proxy %n %h %p requires sshc in PATH",
				"未在 PATH 中找到 sshc；ProxyCommand sshc proxy %n %h %p 需要 sshc 位于 PATH 中",
			))
		}

		if dryRun {
			diff := res.Plan.Diff()
			if o.jsonMode() {
				jsonWarnings := append(o.formattedConfigWarnings(), warnings...)
				env := commandEnvelope{
					Schema:  version.SchemaVersion,
					Command: "knock set",
					OK:      true,
					Data: map[string]any{
						"alias":       res.Plan.Alias,
						"file":        res.Plan.File,
						"changed":     false,
						"dry_run":     true,
						"backup":      nil,
						"diff":        diff,
						"knock":       res.Knock,
						"knock_delay": res.KnockDelay,
					},
					Warnings: jsonWarnings,
				}
				return json.NewEncoder(w).Encode(env)
			}
			writeKnockWarnings(cmd.ErrOrStderr(), o, warnings)
			writeColoredDiff(w, o, diff)
			_, err := fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件"))
			return err
		}

		backup, err := res.Plan.Commit()
		if err != nil {
			return mapKnockCommitError("knock set", o, err)
		}
		changed := backup != ""
		var backupVal any
		if backup != "" {
			backupVal = backup
		}

		if o.jsonMode() {
			jsonWarnings := append(o.formattedConfigWarnings(), warnings...)
			env := commandEnvelope{
				Schema:  version.SchemaVersion,
				Command: "knock set",
				OK:      true,
				Data: map[string]any{
					"alias":       res.Plan.Alias,
					"file":        res.Plan.File,
					"changed":     changed,
					"dry_run":     false,
					"backup":      backupVal,
					"knock":       res.Knock,
					"knock_delay": res.KnockDelay,
				},
				Warnings: jsonWarnings,
			}
			return json.NewEncoder(w).Encode(env)
		}

		writeKnockWarnings(cmd.ErrOrStderr(), o, warnings)
		effDelay := reqDelay
		if effDelay == "" {
			effDelay = knock.DefaultDelay.String()
		}
		line1 := o.local(
			fmt.Sprintf("%s knock: %s (%s apart)", res.Plan.Alias, strings.Join(res.Knock.Sequence, ", "), effDelay),
			fmt.Sprintf("%s 敲门序列：%s（间隔 %s）", res.Plan.Alias, strings.Join(res.Knock.Sequence, ", "), effDelay),
		)
		if o.outTheme != nil {
			line1 = o.outTheme.SuccessText(line1)
		}
		line2 := o.local(
			fmt.Sprintf("Added ProxyCommand to %s, so ssh, scp and git knock first", res.Plan.Alias),
			fmt.Sprintf("已为 %s 写入 ProxyCommand，直接使用 ssh、scp、git 也会先敲门", res.Plan.Alias),
		)
		_, err = fmt.Fprintf(w, "%s\n%s\n", line1, line2)
		return err
	}

	return cmd
}

func knockUnsetCommand(o *options, w io.Writer, validate func(*cobra.Command) error, rc runConfig) *cobra.Command {
	var dryRun, split, allAliases bool

	cmd := &cobra.Command{
		Use:         "unset ALIAS",
		Short:       "Remove port knocking from a host",
		Annotations: map[string]string{"zh": "移除主机的端口敲门配置"},
		Args:        cobra.ArbitraryArgs,
	}

	flags := cmd.Flags()
	flags.BoolVar(&dryRun, "dry-run", false, "Preview without writing")
	flags.BoolVar(&split, "split", false, "Edit just this alias")
	flags.BoolVar(&allAliases, "all-aliases", false, "Edit the entire shared block")

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd); err != nil {
			return err
		}
		if len(args) != 1 {
			return &cmdError{
				command:  "knock unset",
				code:     "invalid_usage",
				message:  fmt.Sprintf("%s: sshc knock unset ALIAS", o.local("Usage", "用法")),
				exitCode: exitInvalidUsage,
			}
		}
		if split && allAliases {
			return &cmdError{
				command: "knock unset",
				code:    "invalid_usage",
				message: o.local(
					"--split and --all-aliases cannot be used together",
					"--split 和 --all-aliases 不能同时使用",
				),
				exitCode: exitInvalidUsage,
			}
		}

		cat, err := loadKnockCatalog("knock unset", o, rc.userHomeDir)
		if err != nil {
			return err
		}

		res, err := cat.PlanKnock(hosts.KnockRequest{
			Command:    "knock-unset",
			Alias:      args[0],
			Split:      split,
			AllAliases: allAliases,
		})
		if err != nil {
			return mapKnockHostError("knock unset", o, err)
		}

		if err := res.Plan.Capture(); err != nil {
			return mapKnockCommitError("knock unset", o, err)
		}

		warnings := collectKnockMetaWarnings(o, cat.Warnings)
		customPreserved := false
		for _, warnCode := range res.Warnings {
			if warnCode == "custom_proxy_command_preserved" {
				customPreserved = true
				warnings = append(warnings, o.local(
					fmt.Sprintf("Kept custom ProxyCommand on %s (only sshc-managed ProxyCommand lines are removed automatically)", res.Plan.Alias),
					fmt.Sprintf("已保留 %s 上自定义的 ProxyCommand（仅自动删除由 sshc 写入的 ProxyCommand 行）", res.Plan.Alias),
				))
			}
		}

		if dryRun {
			diff := res.Plan.Diff()
			if o.jsonMode() {
				jsonWarnings := append(o.formattedConfigWarnings(), warnings...)
				env := commandEnvelope{
					Schema:  version.SchemaVersion,
					Command: "knock unset",
					OK:      true,
					Data: map[string]any{
						"alias":   res.Plan.Alias,
						"file":    res.Plan.File,
						"changed": false,
						"dry_run": true,
						"backup":  nil,
						"diff":    diff,
					},
					Warnings: jsonWarnings,
				}
				return json.NewEncoder(w).Encode(env)
			}
			writeKnockWarnings(cmd.ErrOrStderr(), o, warnings)
			writeColoredDiff(w, o, diff)
			_, err := fmt.Fprintln(w, o.local("Dry run, nothing written", "预览完成，未写入文件"))
			return err
		}

		backup, err := res.Plan.Commit()
		if err != nil {
			return mapKnockCommitError("knock unset", o, err)
		}
		changed := backup != ""
		var backupVal any
		if backup != "" {
			backupVal = backup
		}

		if o.jsonMode() {
			jsonWarnings := append(o.formattedConfigWarnings(), warnings...)
			env := commandEnvelope{
				Schema:  version.SchemaVersion,
				Command: "knock unset",
				OK:      true,
				Data: map[string]any{
					"alias":   res.Plan.Alias,
					"file":    res.Plan.File,
					"changed": changed,
					"dry_run": false,
					"backup":  backupVal,
				},
				Warnings: jsonWarnings,
			}
			return json.NewEncoder(w).Encode(env)
		}

		writeKnockWarnings(cmd.ErrOrStderr(), o, warnings)
		var msg string
		if customPreserved {
			msg = o.local(
				fmt.Sprintf("Removed knock sequence from %s (custom ProxyCommand preserved)", res.Plan.Alias),
				fmt.Sprintf("已移除 %s 的敲门序列（已保留自定义 ProxyCommand）", res.Plan.Alias),
			)
		} else {
			msg = o.local(
				fmt.Sprintf("Removed knock sequence and ProxyCommand from %s", res.Plan.Alias),
				fmt.Sprintf("已移除 %s 的敲门序列与 ProxyCommand", res.Plan.Alias),
			)
		}
		if o.outTheme != nil {
			msg = o.outTheme.SuccessText(msg)
		}
		_, err = fmt.Fprintln(w, msg)
		return err
	}

	return cmd
}

func proxyCommand(o *options, stdout, stderr io.Writer, rc runConfig) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "proxy ALIAS HOST PORT",
		Hidden: true,
		Args:   cobra.ArbitraryArgs,
	}

	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if o.jsonMode() {
			return &proxyError{
				code: "invalid_usage",
				message: o.local(
					"invalid_usage: sshc proxy does not support --json or --output json",
					"invalid_usage: sshc proxy 不支持 --json 或 --output json",
				),
				exitCode: exitInvalidUsage,
			}
		}
		if o.output != "text" {
			return &proxyError{
				code: "invalid_usage",
				message: o.local(
					fmt.Sprintf("invalid_usage: invalid --output value %q", o.output),
					fmt.Sprintf("invalid_usage: --output 的值无效 %q", o.output),
				),
				exitCode: exitInvalidUsage,
			}
		}
		if len(args) != 3 {
			return &proxyError{
				code: "invalid_usage",
				message: o.local(
					"invalid_usage: expected 3 arguments: sshc proxy ALIAS HOST PORT",
					"invalid_usage: 需要 3 个参数：sshc proxy ALIAS HOST PORT",
				),
				exitCode: exitInvalidUsage,
			}
		}

		o.emitConfigWarnings(stderr)
		alias, host, portStr := args[0], args[1], args[2]
		port, err := knock.ValidateProxyArgs(alias, host, portStr)
		if err != nil {
			return &proxyError{
				code:     "invalid_usage",
				message:  fmt.Sprintf("invalid_usage: %v", err),
				exitCode: exitInvalidUsage,
			}
		}

		cat, err := loadProxyCatalog(o, rc.userHomeDir)
		if err != nil {
			return &proxyError{message: err.Error(), exitCode: exitError}
		}

		in := rc.stdin
		if in == nil {
			in = os.Stdin
		}
		baseOpts := knock.Options{}
		if rc.knockOpts != nil {
			baseOpts = *rc.knockOpts
		}
		resolved := cat.Tree.Resolve(alias, hosts.Context())
		if af, ok := resolved.Get("AddressFamily"); ok && strings.TrimSpace(af.Expanded) != "" {
			baseOpts.AddressFamily = strings.TrimSpace(af.Expanded)
		}

		b, findErr := cat.FindForProxy(alias)
		if findErr != nil {
			var he *hosts.Error
			if errors.As(findErr, &he) && he.Code == "ambiguous_host" {
				return &proxyError{
					message: o.local(
						fmt.Sprintf("sshc proxy: multiple definitions for host %s (%s)", alias, he.Detail),
						fmt.Sprintf("sshc proxy: 主机 %s 存在多处定义（%s）", alias, he.Detail),
					),
					exitCode: exitError,
				}
			}
			// Missing host block: warn on stderr only and fall back to direct binary relay.
			return proxyDirectRelay(cmd, o, stderr, in, stdout, alias, host, port, baseOpts)
		}

		if b.InvalidMeta {
			return &proxyError{
				message: o.local(
					fmt.Sprintf("sshc proxy: invalid # sshc: metadata line for host %s (%s)", alias, b.Doc.Path),
					fmt.Sprintf("sshc proxy: 主机 %s 的 # sshc: 元数据行无效（%s）", alias, b.Doc.Path),
				),
				exitCode: exitError,
			}
		}
		if !b.HasKnock {
			return proxyDirectRelay(cmd, o, stderr, in, stdout, alias, host, port, baseOpts)
		}
		if b.Knock == nil {
			return &proxyError{
				message: o.local(
					fmt.Sprintf("sshc proxy: invalid knock sequence for host %s", alias),
					fmt.Sprintf("sshc proxy: 主机 %s 的敲门序列无效", alias),
				),
				exitCode: exitError,
			}
		}
		if b.Knock.Store == "keyring" {
			return &proxyError{
				message: o.local(
					fmt.Sprintf("sshc proxy: host %s uses knock=keyring, which is not yet supported (ships with pass)", alias),
					fmt.Sprintf("sshc proxy: 主机 %s 使用了 knock=keyring，暂不支持（将随 pass 一起上线）", alias),
				),
				exitCode: exitError,
			}
		}

		steps, err := knock.ParseSteps(b.Knock.Sequence)
		if err != nil {
			return &proxyError{
				message: o.local(
					fmt.Sprintf("sshc proxy: invalid knock sequence for %s: %v", alias, err),
					fmt.Sprintf("sshc proxy: 主机 %s 的敲门序列无效：%v", alias, err),
				),
				exitCode: exitError,
			}
		}

		kopts := baseOpts
		if b.KnockDelay != nil && *b.KnockDelay != "" {
			d, dErr := time.ParseDuration(*b.KnockDelay)
			if dErr != nil || d <= 0 {
				return &proxyError{
					message: o.local(
						fmt.Sprintf("sshc proxy: invalid knock-delay %q for %s", *b.KnockDelay, alias),
						fmt.Sprintf("sshc proxy: 主机 %s 的 knock-delay 无效 %q", alias, *b.KnockDelay),
					),
					exitCode: exitError,
				}
			}
			kopts.Delay = d
		} else if kopts.Delay <= 0 {
			kopts.Delay = knock.DefaultDelay
		}

		_, conn, err := knock.Execute(cmd.Context(), host, port, steps, kopts)
		if err != nil {
			if errors.Is(err, knock.ErrPortNotOpen) {
				portWord := "ports"
				if len(steps) == 1 {
					portWord = "port"
				}
				return &proxyError{
					message: o.local(
						fmt.Sprintf("sshc proxy: knocked %d %s on %s for %s, but port %d did not open", len(steps), portWord, host, alias, port),
						fmt.Sprintf("sshc proxy: 已为主机 %s 向 %s 敲门 %d 次，但端口 %d 未打开", alias, host, len(steps), port),
					),
					exitCode: exitError,
				}
			}
			return &proxyError{
				message: o.local(
					fmt.Sprintf("sshc proxy: knock failed for %s (%s:%d): %v", alias, host, port, err),
					fmt.Sprintf("sshc proxy: 主机 %s（%s:%d）敲门失败：%v", alias, host, port, err),
				),
				exitCode: exitError,
			}
		}

		if err := knock.Relay(cmd.Context(), conn, in, stdout); err != nil {
			return &proxyError{
				message: o.local(
					fmt.Sprintf("sshc proxy: relay error for %s: %v", alias, err),
					fmt.Sprintf("sshc proxy: 主机 %s 转发失败：%v", alias, err),
				),
				exitCode: exitError,
			}
		}
		return nil
	}

	return cmd
}

func proxyDirectRelay(
	cmd *cobra.Command,
	o *options,
	stderr io.Writer,
	in io.Reader,
	stdout io.Writer,
	alias, host string,
	port int,
	opts knock.Options,
) error {
	_, _ = fmt.Fprintln(stderr, o.local(
		fmt.Sprintf("sshc proxy: warning: no knock sequence configured for %s; connecting directly to %s:%d", alias, host, port),
		fmt.Sprintf("sshc proxy: 警告：主机 %s 未配置敲门序列，将直接连接 %s:%d", alias, host, port),
	))
	addr, err := knock.ResolveSingleAddr(cmd.Context(), host, opts)
	if err != nil {
		return &proxyError{
			message: o.local(
				fmt.Sprintf("sshc proxy: failed to resolve %s: %v", host, err),
				fmt.Sprintf("sshc proxy: 无法解析 %s：%v", host, err),
			),
			exitCode: exitError,
		}
	}
	dialTimeout := opts.WaitTimeout
	if dialTimeout <= 0 {
		dialTimeout = knock.DefaultWaitTimeout
	}
	conn, err := netprobe.DialOnce(cmd.Context(), addr.String(), port, dialTimeout, opts.DialContext)
	if err != nil {
		return &proxyError{
			message: o.local(
				fmt.Sprintf("sshc proxy: failed to connect to %s: %v", netprobe.FormatTarget(addr.String(), port), err),
				fmt.Sprintf("sshc proxy: 无法连接 %s：%v", netprobe.FormatTarget(addr.String(), port), err),
			),
			exitCode: exitError,
		}
	}
	if err := knock.Relay(cmd.Context(), conn, in, stdout); err != nil {
		return &proxyError{
			message: o.local(
				fmt.Sprintf("sshc proxy: relay error for %s: %v", alias, err),
				fmt.Sprintf("sshc proxy: 主机 %s 转发失败：%v", alias, err),
			),
			exitCode: exitError,
		}
	}
	return nil
}

func loadKnockCatalog(command string, o *options, userHomeDir func() (string, error)) (*hosts.Catalog, error) {
	var loadOpts []sc.LoadOption
	if userHomeDir != nil {
		home, err := userHomeDir()
		if err != nil {
			return nil, &cmdError{
				command: command,
				code:    "read_failed",
				message: o.local(
					fmt.Sprintf("Cannot determine user home directory: %v", err),
					fmt.Sprintf("无法确定用户主目录：%v", err),
				),
				exitCode: exitError,
			}
		}
		loadOpts = append(loadOpts, sc.WithHomeDir(home))
	}

	var tree *sc.ConfigTree
	var err error
	if o.config != "" {
		tree, err = sc.LoadFile(o.config, loadOpts...)
	} else {
		tree, err = sc.LoadDefault(loadOpts...)
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) || hasDiagnosticCode(tree, sc.ErrFilePermissionDenied) {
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

	return hosts.Index(tree), nil
}

func loadProxyCatalog(o *options, userHomeDir func() (string, error)) (*hosts.Catalog, error) {
	cat, err := loadKnockCatalog("proxy", o, userHomeDir)
	if err != nil {
		return nil, fmt.Errorf("sshc proxy: %s", err.Error())
	}
	return cat, nil
}

func mapKnockHostError(command string, o *options, err error) error {
	var he *hosts.Error
	if !errors.As(err, &he) {
		return err
	}
	switch he.Code {
	case "host_not_found":
		return &cmdError{
			command:  command,
			code:     "host_not_found",
			message:  strings.TrimSpace(o.local("Host not found", "找不到主机") + " " + he.Detail),
			exitCode: exitError,
		}
	case "knock_not_set":
		return &cmdError{
			command: command,
			code:    "knock_not_set",
			message: o.local(
				fmt.Sprintf("Host %s has no knock sequence configured", he.Detail),
				fmt.Sprintf("主机 %s 未配置敲门序列", he.Detail),
			),
			exitCode: exitError,
		}
	case "ambiguous_host", "host_conflict":
		return &cmdError{
			command:  command,
			code:     "ambiguous_host",
			message:  strings.TrimSpace(o.local("Multiple definitions for host", "主机存在多处定义") + " " + he.Detail),
			exitCode: exitError,
		}
	case "proxy_conflict_jump":
		return &cmdError{
			command: command,
			code:    "proxy_conflict",
			message: o.local(
				fmt.Sprintf("Host uses ProxyJump (%s); port knocking cannot reach behind a jump host even with --force — configure knock on the jump host block instead", he.Detail),
				fmt.Sprintf("主机使用了 ProxyJump（%s）；即使加 --force 也不能为跳板机后的目标机配置敲门，请改在跳板机主机块上设置敲门", he.Detail),
			),
			exitCode: exitError,
		}
	case "proxy_conflict_inherited":
		return &cmdError{
			command: command,
			code:    "proxy_conflict",
			message: o.local(
				fmt.Sprintf("An earlier matching block already defines ProxyCommand (%s), which overrides this host in OpenSSH even with --force", he.Detail),
				fmt.Sprintf("更靠前的匹配块已定义了 ProxyCommand（%s），在 OpenSSH 中优先于当前主机块，即使加 --force 也无法生效", he.Detail),
			),
			exitCode: exitError,
		}
	case "proxy_conflict_fdpass":
		return &cmdError{
			command: command,
			code:    "proxy_conflict",
			message: o.local(
				fmt.Sprintf("Host uses ProxyUseFdpass yes (%s), which is incompatible with sshc proxy byte-stream forwarding", he.Detail),
				fmt.Sprintf("主机启用了 ProxyUseFdpass yes（%s），与 sshc proxy 的字节流转发不兼容", he.Detail),
			),
			exitCode: exitError,
		}
	case "proxy_conflict":
		return &cmdError{
			command: command,
			code:    "proxy_conflict",
			message: o.local(
				fmt.Sprintf("Host already defines ProxyCommand (%s); pass --force to overwrite it", he.Detail),
				fmt.Sprintf("主机已配置 ProxyCommand（%s）；如需覆盖请加 --force", he.Detail),
			),
			exitCode: exitError,
		}
	case "multi_alias_block":
		return &cmdError{
			command: command,
			code:    "multi_alias_block",
			message: o.local(
				fmt.Sprintf("Shared Host block %s; pass --split or --all-aliases", he.Detail),
				fmt.Sprintf("多个别名共享主机块 %s；请指定 --split 或 --all-aliases", he.Detail),
			),
			exitCode: exitError,
		}
	case "invalid_value":
		return &cmdError{
			command:  command,
			code:     "invalid_value",
			message:  strings.TrimSpace(o.local("Invalid value", "值无效") + " " + he.Detail),
			exitCode: exitInvalidUsage,
		}
	case "invalid_meta":
		return &cmdError{
			command:  command,
			code:     "invalid_meta",
			message:  strings.TrimSpace(o.local("Invalid host metadata", "无效的主机元数据") + " " + he.Detail),
			exitCode: exitError,
		}
	case "invalid_usage", "usage_error":
		return &cmdError{
			command: command,
			code:    "invalid_usage",
			message: o.local(
				fmt.Sprintf("Invalid arguments: %s", he.Detail),
				fmt.Sprintf("参数无效：%s", he.Detail),
			),
			exitCode: exitInvalidUsage,
		}
	default:
		return &cmdError{
			command:  command,
			code:     "read_failed",
			message:  he.Error(),
			exitCode: exitError,
		}
	}
}

func mapKnockCommitError(command string, o *options, err error) error {
	var he *hosts.Error
	if errors.As(err, &he) {
		switch he.Code {
		case "concurrent_modification":
			return &cmdError{
				command: command,
				code:    "concurrent_modification",
				message: o.local(
					fmt.Sprintf("Configuration file changed before writing (%s)", he.Detail),
					fmt.Sprintf("写入前配置文件已被外部修改（%s）", he.Detail),
				),
				exitCode: exitError,
			}
		case "write_failed":
			low := strings.ToLower(he.Detail)
			if strings.Contains(low, "permission denied") || strings.Contains(low, "access is denied") {
				return &cmdError{
					command: command,
					code:    "write_failed",
					message: o.local(
						fmt.Sprintf("Permission denied writing SSH configuration: %s", he.Detail),
						fmt.Sprintf("写入 SSH 配置权限不足：%s", he.Detail),
					),
					exitCode: exitError,
				}
			}
			return &cmdError{
				command: command,
				code:    "write_failed",
				message: o.local(
					fmt.Sprintf("Cannot save SSH configuration or backup: %s", he.Detail),
					fmt.Sprintf("无法保存 SSH 配置或备份：%s", he.Detail),
				),
				exitCode: exitError,
			}
		}
	}
	if errors.Is(err, fs.ErrPermission) {
		return &cmdError{
			command: command,
			code:    "write_failed",
			message: o.local(
				fmt.Sprintf("Permission denied writing SSH configuration: %v", err),
				fmt.Sprintf("写入 SSH 配置权限不足：%v", err),
			),
			exitCode: exitError,
		}
	}
	return &cmdError{
		command: command,
		code:    "write_failed",
		message: o.local(
			fmt.Sprintf("Cannot save SSH configuration or backup: %v", err),
			fmt.Sprintf("无法保存 SSH 配置或备份：%v", err),
		),
		exitCode: exitError,
	}
}

func collectKnockMetaWarnings(o *options, metaWarnings []hosts.MetaWarning) []string {
	out := make([]string, 0, len(metaWarnings))
	for _, mw := range metaWarnings {
		msg := hostMessages[mw.Code]
		out = append(out, fmt.Sprintf("%s: %s [%s]", mw.Pos.String(), o.local(msg.en, msg.zh), mw.Code))
	}
	return out
}

func writeKnockWarnings(stderr io.Writer, o *options, warnings []string) {
	for _, warn := range warnings {
		if o.errTheme != nil {
			_, _ = fmt.Fprintln(stderr, o.errTheme.WarnText(warn))
		} else {
			_, _ = fmt.Fprintln(stderr, "! "+warn)
		}
	}
}

func writeColoredDiff(w io.Writer, o *options, diff string) {
	for line := range strings.SplitAfterSeq(diff, "\n") {
		body := strings.TrimSuffix(line, "\n")
		ending := line[len(body):]
		if o.outTheme != nil {
			switch {
			case strings.HasPrefix(body, "+") && !strings.HasPrefix(body, "+++"):
				body = o.outTheme.DiffAddLine(body)
			case strings.HasPrefix(body, "-") && !strings.HasPrefix(body, "---"):
				body = o.outTheme.DiffDelLine(body)
			}
		}
		_, _ = fmt.Fprint(w, body, ending)
	}
}
