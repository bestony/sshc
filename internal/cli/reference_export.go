package cli

import (
	"errors"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/bestony/sshc/internal/schema"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// FlagDoc holds read-only, bilingual metadata for one visible CLI flag.
type FlagDoc struct {
	Name      string
	Shorthand string
	Type      string
	Default   string
	DescEN    string
	DescZH    string
}

// CommandDoc holds read-only, bilingual metadata for one visible CLI command or subcommand.
type CommandDoc struct {
	Name           string
	CommandPath    string
	Use            string
	UsageEN        string
	UsageZH        string
	ShortEN        string
	ShortZH        string
	LongEN         string
	LongZH         string
	Example        string
	LocalFlags     []FlagDoc
	InheritedFlags []FlagDoc
	Subcommands    []CommandDoc
	SupportsJSON   bool
	SchemaKey      string
}

// ReferenceCatalog is the deterministic, read-only snapshot of sshc's visible CLI tree.
type ReferenceCatalog struct {
	Root        CommandDoc
	GlobalFlags []FlagDoc
	Commands    []CommandDoc
}

// ExportReferenceCatalog builds sshc's Cobra command tree using isolated in-memory stubs
// (never reading ~/.ssh, ~/.config/sshc, ~/.local/state/sshc, or invoking system ssh)
// and exports bilingual reference metadata for every visible command and flag.
func ExportReferenceCatalog() ReferenceCatalog {
	var captured *cobra.Command
	rc := runConfig{
		getenv: func(string) string { return "" },
		userHomeDir: func() (string, error) {
			return "", errors.New("home directory disabled during reference export")
		},
		lookPath: func(string) (string, error) {
			return "", errors.New("lookPath disabled during reference export")
		},
		verifyLookPath: func(string) (string, error) {
			return "", errors.New("verifyLookPath disabled during reference export")
		},
		inspectOnly: true,
		onCommandTree: func(root *cobra.Command) {
			captured = root
		},
	}
	_ = runWithConfig(nil, io.Discard, io.Discard, rc)
	if captured == nil {
		return ReferenceCatalog{}
	}

	globalSet := make(map[string]bool)
	var globalFlags []FlagDoc
	captured.PersistentFlags().VisitAll(func(f *pflag.Flag) {
		if f.Hidden {
			return
		}
		globalSet[f.Name] = true
		globalFlags = append(globalFlags, buildFlagDoc(captured, f))
	})
	sort.Slice(globalFlags, func(i, j int) bool { return globalFlags[i].Name < globalFlags[j].Name })

	rootDoc := buildCommandDoc(captured, globalSet)
	return ReferenceCatalog{
		Root:        rootDoc,
		GlobalFlags: globalFlags,
		Commands:    rootDoc.Subcommands,
	}
}

func buildCommandDoc(cmd *cobra.Command, globalSet map[string]bool) CommandDoc {
	cmd.InitDefaultHelpFlag()
	shortEN, shortZH := commandReferenceSummary(cmd)
	longEN := strings.TrimSpace(cmd.Long)
	longZH := strings.TrimSpace(cmd.Annotations["long_zh"])

	subs := visibleSubcommands(cmd)
	subDocs := make([]CommandDoc, 0, len(subs))
	for _, sub := range subs {
		if isHiddenInternalCommand(sub) || sub.Hidden {
			continue
		}
		subDocs = append(subDocs, buildCommandDoc(sub, globalSet))
	}

	var usageEN, usageZH string
	if cmd.Parent() == nil {
		usageEN = cmd.Name() + " [command] [flags]"
		usageZH = cmd.Name() + " [命令] [选项]"
	} else {
		usageEN = cmd.Parent().CommandPath() + " " + cmd.Use + " [flags]"
		usageZH = cmd.Parent().CommandPath() + " " + cmd.Use + " [选项]"
	}

	visibleFlags := collectVisibleFlags(cmd)
	var localFlags, inheritedFlags []FlagDoc
	for _, f := range visibleFlags {
		fd := buildFlagDoc(cmd, f)
		if cmd.Parent() == nil {
			if globalSet[f.Name] {
				inheritedFlags = append(inheritedFlags, fd)
			} else {
				localFlags = append(localFlags, fd)
			}
		} else {
			if globalSet[f.Name] || f.Name == "help" {
				inheritedFlags = append(inheritedFlags, fd)
			} else {
				localFlags = append(localFlags, fd)
			}
		}
	}

	schemaKey := ""
	supportsJSON := false
	if cmd.Parent() != nil {
		candidate := strings.TrimPrefix(cmd.CommandPath(), "sshc ")
		if _, ok, err := schema.Get(schema.VersionV1, candidate); err == nil && ok {
			schemaKey = candidate
			supportsJSON = true
		}
	}

	return CommandDoc{
		Name:           cmd.Name(),
		CommandPath:    cmd.CommandPath(),
		Use:            cmd.Use,
		UsageEN:        usageEN,
		UsageZH:        usageZH,
		ShortEN:        shortEN,
		ShortZH:        shortZH,
		LongEN:         longEN,
		LongZH:         longZH,
		Example:        strings.TrimSpace(cmd.Example),
		LocalFlags:     localFlags,
		InheritedFlags: inheritedFlags,
		Subcommands:    subDocs,
		SupportsJSON:   supportsJSON,
		SchemaKey:      schemaKey,
	}
}

func commandReferenceSummary(cmd *cobra.Command) (en, zh string) {
	if cmd.Parent() == nil {
		return "Manage SSH configuration.", "管理 SSH 配置。"
	}
	if cmd.Name() == "version" {
		return "Show version information", "显示版本信息"
	}
	en = strings.TrimSpace(cmd.Short)
	zh = strings.TrimSpace(cmd.Annotations["zh"])
	return en, zh
}

func buildFlagDoc(cmd *cobra.Command, f *pflag.Flag) FlagDoc {
	defVal := f.DefValue
	if f.Value.Type() == "bool" && defVal == "false" {
		defVal = ""
	}
	if slices.Contains([]string{"stringArray", "stringSlice"}, f.Value.Type()) && defVal == "[]" {
		defVal = ""
	}
	return FlagDoc{
		Name:      f.Name,
		Shorthand: f.Shorthand,
		Type:      f.Value.Type(),
		Default:   defVal,
		DescEN:    strings.TrimSpace(f.Usage),
		DescZH:    strings.TrimSpace(flagDescriptionZH(cmd, f)),
	}
}

func flagDescriptionZH(cmd *cobra.Command, f *pflag.Flag) string {
	descriptions := map[string]string{
		"all":           "显示模式块",
		"check":         "检查 GitHub 上的最新正式发布（不自动升级）",
		"config":        "只读命令和连接使用的 SSH 配置",
		"expand":        "展开显式 SSH 选项",
		"allow-exec":    "允许 OpenSSH 计算 Match exec",
		"no-effective":  "仅查看配置文件中写入的选项，不调用 ssh",
		"no-verify":     "跳过写后 ssh -G 校验",
		"delay":         "敲门间隔时长",
		"dir":           "生成 man 手册页的目标根目录（包含 man1 和 man5）",
		"dry-run":       "预览差异",
		"store":         "序列存储位置 (config, keyring)",
		"strict":        "将 warn 级诊断也视为失败（退出码 1）",
		"yes":           "免询问确认",
		"replace":       "替换该主机的旧指纹条目",
		"type":          "密钥算法 (ed25519, rsa, ecdsa)",
		"out":           "私钥输出路径",
		"no-passphrase": "使用空口令生成密钥",
		"key":           "待部署的公钥 (.pub) 路径",
		"bind":          "安装并验证成功后向主机写入 IdentityFile",
		"host":          "目标主机别名",
		"global":        "写入 ~/.ssh/config 的全局 Host * 块",
		"hostname":      "主机名",
		"parallel":      "最大并发主机数（默认 8）",
		"port":          "端口",
		"timeout":       "超时时长",
		"user":          "登录用户",
		"add":           "添加主机标签（可重复）",
		"rm":            "移除主机标签（可重复）",
		"unset":         "清除主机分组",
		"tag":           "标签",
		"group":         "分组",
		"desc":          "主机说明",
		"file":          "目标配置文件路径",
		"from":          "源主机别名",
		"template":      "套用内置或自定义命名模板",
		"like":          "复制已有主机的选项",
		"local":         "本地端口转发 ([bind_address:]port:host:hostport)",
		"remote":        "远端端口转发 ([bind_address:]port:host:hostport)",
		"dynamic":       "动态 SOCKS 端口转发 ([bind_address:]port)",
		"force":         "强制覆盖或允许超出范围的值",
		"overwrite":     "在原文件原位置覆盖已存在的同名主机",
		"option":        "设置 Key=Value",
		"split":         "拆分当前别名",
		"all-aliases":   "编辑整个共享块",
		"tui":           "浏览、检查、连接和编辑主机",
		"color":         "颜色输出 (auto, always, never)",
		"help":          "显示帮助",
		"json":          "输出 JSON",
		"lang":          "语言 (en, zh-CN)",
		"output":        "输出格式 (text, json)",
		"schema":        "JSON schema 版本 (v1)",
		"shell":         "目标 shell 类型 (bash, zsh, fish, powershell)",
		"version":       "显示版本",
	}

	zhDesc := descriptions[f.Name]
	if cmd.CommandPath() == "sshc knock set" && f.Name == "force" {
		zhDesc = "覆盖已有的 ProxyCommand（ProxyJump 一律拒绝）"
	}
	if cmd.CommandPath() == "sshc man" && f.Name == "dry-run" {
		zhDesc = "预览将生成的文件而不写入磁盘"
	}
	if cmd.CommandPath() == "sshc template save" && f.Name == "force" {
		zhDesc = "覆盖已存在的同名模板"
	}
	if cmd.CommandPath() == "sshc tunnel add" && f.Name == "force" {
		zhDesc = "覆盖已存在的同名端口转发预设"
	}
	if cmd.CommandPath() == "sshc set" {
		if f.Name == "template" {
			zhDesc = "套用内置或自定义命名模板（默认仅补齐缺失选项，传 --force 覆盖冲突项）"
		}
		if f.Name == "force" {
			zhDesc = "覆盖冲突的模板选项或允许写入超出范围的值"
		}
	}
	if cmd.CommandPath() == "sshc add" && f.Name == "file" {
		zhDesc = "Include 树中的目标配置文件路径"
	}
	if cmd.CommandPath() == "sshc include add" && f.Name == "file" {
		zhDesc = "目标配置文件（须已在 Include 树中）"
	}
	if cmd.CommandPath() == "sshc import json" {
		switch f.Name {
		case "file":
			zhDesc = "新增主机的目标配置文件（须位于 Include 树内）"
		case "overwrite":
			zhDesc = "在原文件原位置覆盖已存在的同名主机"
		case "dry-run":
			zhDesc = "预览导入差异，不写入文件"
		}
	}
	if cmd.CommandPath() == "sshc mv" {
		switch f.Name {
		case "file":
			zhDesc = "Include 树中的目标配置文件路径"
		case "from":
			zhDesc = "多处定义时指定源配置文件路径"
		case "split":
			zhDesc = "从多别名块中仅拆移当前别名"
		}
	}
	if cmd.CommandPath() == "sshc connect" {
		if f.Name == "tag" {
			zhDesc = "按标签预筛选交互列表主机（可重复，取交集；仅无别名时生效）"
		}
		if f.Name == "group" {
			zhDesc = "按分组预筛选交互列表主机（仅无别名时生效）"
		}
	}
	if cmd.CommandPath() == "sshc key copy" {
		switch f.Name {
		case "tag":
			zhDesc = "按标签批量选择配置主机（可重复，取交集）"
		case "group":
			zhDesc = "按分组批量选择配置主机"
		case "port":
			zhDesc = "临时覆盖 SSH 端口（1-65535，不修改配置）"
		case "split":
			zhDesc = "从共享块中仅拆分绑定当前别名（需配合 --bind）"
		case "all-aliases":
			zhDesc = "对整个共享块写入 IdentityFile（需配合 --bind）"
		case "force":
			zhDesc = "覆盖主机块已有的 IdentityFile（需配合 --bind）"
		case "dry-run":
			zhDesc = "预览待安装公钥与配置差异，不执行 ssh 或写入文件"
		case "no-verify":
			zhDesc = "跳过写后 ssh -G 校验（需配合 --bind）"
		}
	}
	if cmd.CommandPath() == "sshc ls" || cmd.CommandPath() == "sshc export" {
		if f.Name == "tag" {
			zhDesc = "按标签筛选主机（可重复，取交集）"
		}
		if f.Name == "group" {
			zhDesc = "按分组筛选主机"
		}
	}
	if cmd.CommandPath() == "sshc exec" {
		switch f.Name {
		case "tag":
			zhDesc = "按标签筛选主机（可重复，取交集）"
		case "group":
			zhDesc = "按分组筛选主机"
		case "parallel":
			zhDesc = "最大并发主机数（默认 8）"
		case "timeout":
			zhDesc = "单机执行超时时长（如 30s、5s）"
		case "yes":
			zhDesc = "跳过多主机执行前的交互确认"
		}
	}
	if cmd.CommandPath() == "sshc backup restore" {
		if f.Name == "yes" {
			zhDesc = "免询问确认恢复"
		}
		if f.Name == "dry-run" {
			zhDesc = "预览恢复差异，不写入文件"
		}
	}
	if cmd.CommandPath() == "sshc pass set" && f.Name == "dry-run" {
		zhDesc = "预览 auth=password 差异，不询问密码也不写入"
	}
	if cmd.CommandPath() == "sshc pass rm" && f.Name == "dry-run" {
		zhDesc = "预览删除差异，不修改凭据库或配置文件"
	}
	if cmd.Parent() == nil && f.Name == "tag" {
		zhDesc = "按标签预筛选 TUI 主机（可重复，取交集；需配合 --tui）"
	}
	if cmd.Parent() == nil && f.Name == "group" {
		zhDesc = "按分组预筛选 TUI 主机（需配合 --tui）"
	}
	return zhDesc
}
