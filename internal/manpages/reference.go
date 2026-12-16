package manpages

import (
	"fmt"
	"time"
)

const (
	// SectionCommands is man section 1 for user commands.
	SectionCommands = "1"
	// SectionFileFormats is man section 5 for file formats and conventions.
	SectionFileFormats = "5"
)

// ExitCodeEntry describes one row in sshc's standard exit status table.
type ExitCodeEntry struct {
	Code       int      `json:"code"`
	Meaning    string   `json:"meaning"`
	MeaningZH  string   `json:"meaning_zh,omitempty"`
	ErrorCodes []string `json:"error_codes,omitempty"`
}

// EnvEntry describes an environment variable honored by sshc.
type EnvEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	DescZH      string `json:"description_zh,omitempty"`
}

// FileEntry describes a configuration or state file path used by sshc.
type FileEntry struct {
	Path        string `json:"path"`
	Description string `json:"description"`
	DescZH      string `json:"description_zh,omitempty"`
}

// TopicItem describes one term/definition pair inside a structured reference section.
type TopicItem struct {
	Term        string `json:"term"`
	Description string `json:"description"`
	DescZH      string `json:"description_zh,omitempty"`
}

// TopicExample describes a captioned example block in a reference section.
type TopicExample struct {
	Title   string `json:"title,omitempty"`
	TitleZH string `json:"title_zh,omitempty"`
	Body    string `json:"body"`
}

// TopicSection describes a logical section of a structured reference document.
type TopicSection struct {
	Heading      string         `json:"heading"`
	HeadingZH    string         `json:"heading_zh,omitempty"`
	Paragraphs   []string       `json:"paragraphs,omitempty"`
	ParagraphsZH []string       `json:"paragraphs_zh,omitempty"`
	Examples     []TopicExample `json:"examples,omitempty"`
	Items        []TopicItem    `json:"items,omitempty"`
}

// TopicDoc is the shared structured source for section-5 man pages, CLI topic help, and future GUI views.
type TopicDoc struct {
	Name      string         `json:"name"`
	Section   string         `json:"section"`
	Summary   string         `json:"summary"`
	SummaryZH string         `json:"summary_zh,omitempty"`
	Sections  []TopicSection `json:"sections"`
	SeeAlso   []string       `json:"see_also"`
}

// Options configures man page planning and rendering.
type Options struct {
	Dir     string
	Version string
	Date    time.Time
}

// Page holds a single planned or rendered man page.
type Page struct {
	Name     string
	Section  string
	Subdir   string
	Filename string
	AbsPath  string
	Content  []byte
}

// PlanResult contains the deterministic set of man pages for a target directory.
type PlanResult struct {
	Dir      string
	Sections []string
	Pages    []Page
}

// WriteError reports a filesystem failure while creating directories or writing man pages.
type WriteError struct {
	Path string
	Op   string
	Err  error
}

func (e *WriteError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
	}
	return fmt.Sprintf("%s: %v", e.Op, e.Err)
}

func (e *WriteError) Unwrap() error { return e.Err }

// ExitCodes returns the canonical exit code table documented in sshc(1).
func ExitCodes() []ExitCodeEntry {
	return []ExitCodeEntry{
		{
			Code:      0,
			Meaning:   "Success, including no-op edits where changed is false.",
			MeaningZH: "成功（包括 changed 为 false 的无变更操作）。",
		},
		{
			Code:      1,
			Meaning:   "Execution failure: host, template, or key not found, no hosts matched, key generation, copy, test login, revoke, or rotate step failure, credential store unavailable or unlock failed, conflict, interactive selection cancelled, confirmation or interactive terminal required, remote command failed during exec, release check response failure during version --check, external terminal or VS Code launch failed, post-write SSH verification rejected the modified config (rolled back), read/write or permission error, internal error, batch key copy with one or more failed hosts (with ok still true in JSON), or doctor found error-level diagnostics (or warnings with --strict, while ok remains true).",
			MeaningZH: "执行失败：找不到主机、模板或密钥、筛选结果为空、密钥生成、部署、试登录、撤销或轮换步骤失败、凭据库不可用或主密码解锁失败、冲突、交互选择被取消、需要确认或交互终端、exec 远端命令失败、version --check 发布响应异常或解析失败、外部终端或 VS Code 启动失败、写后 ssh 校验拒绝新配置（已自动回滚）、读写或权限问题、内部错误、批量 key copy 存在失败主机（JSON 中 ok 仍为 true），或 doctor 检出 error 级诊断（--strict 下含 warn 级，此时 ok 仍为 true）。",
			ErrorCodes: []string{
				"host_not_found",
				"no_hosts_matched",
				"ambiguous_host",
				"host_exists",
				"backup_not_found",
				"template_not_found",
				"template_exists",
				"template_readonly",
				"unsupported_platform",
				"tunnel_not_found",
				"tunnel_exists",
				"multi_alias_block",
				"file_exists",
				"identity_conflict",
				"key_not_found",
				"key_copy_failed",
				"test_login_failed",
				"self_lockout",
				"key_revoke_failed",
				"secret_store_unavailable",
				"unlock_failed",
				"concurrent_modification",
				"config_rejected",
				"confirmation_required",
				"remote_command_failed",
				"update_check_failed",
				"launch_failed",
				"cancelled",
				"tty_required",
				"read_failed",
				"write_failed",
				"internal_error",
			},
		},
		{
			Code:      2,
			Meaning:   "Invalid command usage (including non-interactive stdin or Git Bash mintty/Cygwin when no-echo password input is required), invalid option value, or disallowed deprecated option.",
			MeaningZH: "用法错误（含需要无回显读取密码时的非交互终端或 Git Bash mintty/Cygwin）、取值非法或策略禁止的已弃用选项。",
			ErrorCodes: []string{
				"invalid_usage",
				"invalid_value",
				"deprecated_option",
			},
		},
		{
			Code:      3,
			Meaning:   "Reserved exclusively for invalid sshc settings files (such as TOML syntax or structure errors during settings set/unset) or invalid environment variable values such as SSHC_OUTPUT.",
			MeaningZH: "仅保留给 sshc 自身配置文件（如 settings set/unset 遇到 TOML 语法或结构错误）或环境变量的值不合法（如 SSHC_OUTPUT）。",
			ErrorCodes: []string{
				"invalid_config",
			},
		},
		{
			Code:      10,
			Meaning:   "One or more hosts were unreachable during check or key revoke (with ok still true), all target hosts were unreachable during exec, the port remained unreachable after knock, a single-target key copy or key rotate could not reach the remote host, or version --check could not reach the release endpoint.",
			MeaningZH: "check 或 key revoke 有主机不可达（ok 仍为 true）、exec 全部目标主机不可达、knock 敲门后端口仍不可达、单目标 key copy 或 key rotate 无法连接远端主机，或 version --check 无法访问发布接口。",
			ErrorCodes: []string{
				"knock_failed",
				"unreachable",
			},
		},
		{
			Code:      127,
			Meaning:   "Required OpenSSH executable (ssh, ssh-keygen, or ssh-keyscan), custom ssh binary configured in config.toml, requested or system default terminal emulator, or VS Code code command could not be found.",
			MeaningZH: "找不到所需的系统 OpenSSH 可执行文件（ssh、ssh-keygen 或 ssh-keyscan）、config.toml 中 ssh 设置指定的程序、指定或系统默认终端程序，或 VS Code 的 code 命令。",
			ErrorCodes: []string{
				"ssh_not_found",
				"ssh_keygen_not_found",
				"ssh_keyscan_not_found",
				"terminal_not_found",
				"code_not_found",
			},
		},
	}
}

// ExitStatusNote returns the additional exit status note for text/JSON parity and connect/tunnel passthrough.
func ExitStatusNote() (en, zh string) {
	return "Text mode and JSON mode share the same exit codes. Once sshc connect (in the current terminal) or sshc tunnel launches system ssh, it returns the exit code from ssh verbatim.",
		"文本模式和 JSON 模式共用同一套退出码。sshc connect（当前终端直连）与 sshc tunnel 启动系统 ssh 后，退出码原样透传自 ssh。"
}

// EnvironmentVars returns the environment variables documented in sshc(1).
func EnvironmentVars() []EnvEntry {
	return []EnvEntry{
		{
			Name:        "SSHC_CONFIG",
			Description: "Override the default SSH configuration path for all commands, connections, and child helpers (askpass, proxy). Precedence: --config > SSHC_CONFIG > config.toml > ~/.ssh/config.",
			DescZH:      "覆盖所有命令、连接与子进程（askpass、proxy）使用的默认 SSH 配置路径。优先级：--config > SSHC_CONFIG > config.toml > ~/.ssh/config。",
		},
		{
			Name:        "SSHC_OUTPUT",
			Description: "Set the default output format (text or json). Precedence: --json / --output > SSHC_OUTPUT > config.toml > text.",
			DescZH:      "设置默认输出格式（text 或 json）。优先级：--json / --output > SSHC_OUTPUT > config.toml > text。",
		},
		{
			Name:        "SSHC_LANG",
			Description: "Set the UI language (auto, en, or zh-CN; also accepts aliases such as zh, zh_CN, zh-Hans, and en_US). Precedence: --lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en.",
			DescZH:      "设置界面语言（auto、en 或 zh-CN；兼容 zh、zh_CN、zh-Hans、en_US 等写法）。优先级：--lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en。",
		},
		{
			Name:        "NO_COLOR",
			Description: "When set to any non-empty value, disables ANSI color output unless explicitly overridden by --color=always.",
			DescZH:      "设为非空值时禁用 ANSI 颜色输出（可被 --color=always 覆盖）。",
		},
		{
			Name:        "CLICOLOR_FORCE",
			Description: "When set to a non-zero value and NO_COLOR is unset, forces ANSI color output in text mode unless --color=never is passed.",
			DescZH:      "在未设置 NO_COLOR 时设为非零值以强制启用文本模式着色（可被 --color=never 覆盖）。",
		},
		{
			Name:        "SSHC_DEPRECATED",
			Description: "Override the deprecated CLI option policy (warn, silent, or error). Overrides config.toml.",
			DescZH:      "覆盖弃用参数处理策略（warn、silent 或 error），优先级高于 config.toml。",
		},
		{
			Name:        "SSHC_COMPAT",
			Description: "Override the major-version compatibility layer setting (0 or 1). Overrides config.toml.",
			DescZH:      "覆盖大版本兼容层开关（0 或 1），优先级高于 config.toml。",
		},
		{
			Name:        "SSHC_SECRET_STORE",
			Description: "Override the credential store backend used by sshc pass (auto, keyring, file, or pass). Overrides config.toml.",
			DescZH:      "覆盖 sshc pass 使用的凭据存储后端（auto、keyring、file 或 pass），优先级高于 config.toml。",
		},
		{
			Name:        "SSHC_NO_UPDATE_CHECK",
			Description: "Disable background update checks and stderr update reminders when set to any non-empty value other than 0 or false (for example 1). Overrides config.toml. Explicit sshc version --check is unaffected.",
			DescZH:      "设为非空且非 0、非 false 的值（如 1）时禁用后台更新检查与 stderr 升级提醒，优先级高于 config.toml；显式执行的 sshc version --check 不受影响。",
		},
		{
			Name:        "XDG_CONFIG_HOME",
			Description: "Base directory for sshc configuration and named templates ($XDG_CONFIG_HOME/sshc/config.toml and templates.toml). Defaults to ~/.config across Linux, macOS, and Windows.",
			DescZH:      "sshc 配置与命名模板根目录（$XDG_CONFIG_HOME/sshc/config.toml 与 templates.toml），在 Linux、macOS 和 Windows 上均默认使用 ~/.config。",
		},
		{
			Name:        "XDG_STATE_HOME",
			Description: "Base directory for sshc state, write backups ($XDG_STATE_HOME/sshc/backups), single-response askpass markers ($XDG_STATE_HOME/sshc/askpass), daily update check cache ($XDG_STATE_HOME/sshc/update-check.json), and one-line installer record ($XDG_STATE_HOME/sshc/install.json). Defaults to ~/.local/state across Linux, macOS, and Windows.",
			DescZH:      "sshc 状态、写入备份（$XDG_STATE_HOME/sshc/backups）、askpass 单次应答标记（$XDG_STATE_HOME/sshc/askpass）、每日更新检查缓存（$XDG_STATE_HOME/sshc/update-check.json）与一键安装记录（$XDG_STATE_HOME/sshc/install.json）根目录，在 Linux、macOS 和 Windows 上均默认使用 ~/.local/state。",
		},
		{
			Name:        "SSH_ASKPASS",
			Description: "OpenSSH askpass program path (printed by sshc askpass init and injected by sshc connect for auth=password hosts on OpenSSH 8.4+).",
			DescZH:      "OpenSSH 密码提示程序路径（由 sshc askpass init 输出，并在 OpenSSH 8.4+ 上由 sshc connect 对 auth=password 主机自动注入）。",
		},
		{
			Name:        "SSH_ASKPASS_REQUIRE",
			Description: "OpenSSH 8.4+ askpass policy set to force by sshc askpass init and sshc connect so SSH_ASKPASS works even without DISPLAY.",
			DescZH:      "OpenSSH 8.4+ 的 askpass 触发策略，由 sshc askpass init 与 sshc connect 设为 force，使无 DISPLAY 环境也能可靠触发。",
		},
		{
			Name:        "SSHC_ASKPASS_SESSION",
			Description: "Per-connection nonce injected by sshc connect into child ssh processes so askpass auto-fills a password at most once per connection.",
			DescZH:      "由 sshc connect 向子进程 ssh 注入的单次连接会话标识，用于确保 askpass 每次连接至多自动填充一次密码。",
		},
	}
}

// RelatedFiles returns the file paths documented in sshc(1).
func RelatedFiles() []FileEntry {
	return []FileEntry{
		{
			Path:        "~/.ssh/config",
			Description: "Default OpenSSH user configuration file (%USERPROFILE%\\.ssh\\config on Windows) and the single source of truth for hosts and # sshc: metadata, including recursive Include targets.",
			DescZH:      "默认的 OpenSSH 用户配置文件（Windows 为 %USERPROFILE%\\.ssh\\config），是主机与 # sshc: 元数据的唯一数据源（含递归 Include 文件）。",
		},
		{
			Path:        "$XDG_CONFIG_HOME/sshc/config.toml",
			Description: "Optional sshc settings file, modifiable losslessly via sshc settings set/unset (defaults to ~/.config/sshc/config.toml uniformly on Linux, macOS, and Windows; read-only commands never create it; Windows AppData and macOS Application Support are never used).",
			DescZH:      "可选的 sshc 配置文件，可通过 sshc settings set/unset 无损修改（在 Linux、macOS 与 Windows 上统一默认使用 ~/.config/sshc/config.toml；只读命令绝不自动创建；不使用 Windows AppData 或 macOS Application Support）。",
		},
		{
			Path:        "$XDG_CONFIG_HOME/sshc/templates.toml",
			Description: "Named host option templates file (defaults to ~/.config/sshc/templates.toml uniformly on Linux, macOS, and Windows; Windows AppData and macOS Application Support are never used; private 0600 permissions / current-user ACL).",
			DescZH:      "命名主机模板文件（在 Linux、macOS 与 Windows 上统一默认使用 ~/.config/sshc/templates.toml，不使用 Windows AppData 或 macOS Application Support，默认仅当前用户可读写）。",
		},
		{
			Path:        "$XDG_CONFIG_HOME/sshc/identity.age",
			Description: "Master-password-encrypted post-quantum hybrid age identity (age1pq1) used by the file credential store backend (defaults to ~/.config/sshc/identity.age uniformly on Linux, macOS, and Windows; strict 0600 / current-user ACL; compatible with the age CLI).",
			DescZH:      "file 凭据后端使用的主密码加密抗量子混合身份文件（age1pq1，三平台统一默认 ~/.config/sshc/identity.age，严格 0600 / 当前用户 ACL，兼容标准 age 命令行）。",
		},
		{
			Path:        "$XDG_CONFIG_HOME/sshc/secrets.age",
			Description: "Encrypted host password store encrypted to the age1pq1 identity (defaults to ~/.config/sshc/secrets.age uniformly on Linux, macOS, and Windows; strict 0600 / current-user ACL; never plaintext; compatible with the age CLI).",
			DescZH:      "加密给 age1pq1 身份的主机密码库文件（三平台统一默认 ~/.config/sshc/secrets.age，严格 0600 / 当前用户 ACL，绝无明文，兼容标准 age 命令行）。",
		},
		{
			Path:        "$XDG_STATE_HOME/sshc/backups/",
			Description: "Write-safety backup directory retaining the most recent backups per file according to the backup setting (default 10, range 1-100; defaults to ~/.local/state/sshc/backups/ uniformly on Linux, macOS, and Windows; inspect and restore via sshc backup). Backups are never stored inside ~/.ssh or alongside any Include directory.",
			DescZH:      "写入安全备份目录，按单文件保留份数由 backup 设置控制（默认 10 份，允许 1–100；在 Linux、macOS 与 Windows 上统一默认使用 ~/.local/state/sshc/backups/，可通过 sshc backup 查看与恢复）。备份绝不存放在 ~/.ssh 或任何 Include 目录旁。",
		},
		{
			Path:        "$XDG_STATE_HOME/sshc/askpass/",
			Description: "Single-response SSH_ASKPASS marker directory (defaults to ~/.local/state/sshc/askpass/ uniformly on Linux, macOS, and Windows; 0700 directory / 0600 marker files or current-user Windows ACL; 60-second TTL with lazy cleanup).",
			DescZH:      "SSH_ASKPASS 单次应答状态标记目录（在 Linux、macOS 与 Windows 上统一默认使用 ~/.local/state/sshc/askpass/；目录 0700 / 标记文件 0600 或 Windows 当前用户私有 ACL；有效 60 秒并自动清理过期标记）。",
		},
		{
			Path:        "$XDG_STATE_HOME/sshc/update-check.json",
			Description: "Daily background update check cache (defaults to ~/.local/state/sshc/update-check.json uniformly on Linux, macOS, and Windows; private 0600 permissions or current-user Windows ACL; refreshed asynchronously at most once every 24 hours without blocking commands).",
			DescZH:      "每日后台更新检查缓存文件（在 Linux、macOS 与 Windows 上统一默认使用 ~/.local/state/sshc/update-check.json；私有 0600 权限或 Windows 当前用户私有 ACL；最多每 24 小时异步刷新一次且不阻塞命令）。",
		},
		{
			Path:        "$XDG_STATE_HOME/sshc/install.json",
			Description: "Installation metadata record written by install.sh / install.ps1 for clean uninstall and read-only upgrade hints (defaults to ~/.local/state/sshc/install.json uniformly on Linux, macOS, and Windows; private 0600 permissions or current-user Windows ACL; never stored under Windows AppData or macOS Application Support).",
			DescZH:      "由一键安装脚本 install.sh / install.ps1 写入的安装元数据记录，供卸载与更新提醒只读识别（在 Linux、macOS 与 Windows 上统一默认使用 ~/.local/state/sshc/install.json；私有 0600 权限或 Windows 当前用户私有 ACL；不使用 Windows AppData 或 macOS Application Support）。",
		},
	}
}

// MetaReference returns the shared reference document for sshc-meta(5) and `sshc help meta`.
func MetaReference() TopicDoc {
	return TopicDoc{
		Name:      "sshc-meta",
		Section:   SectionFileFormats,
		Summary:   "Format of # sshc: host metadata and ~/.config/sshc/config.toml",
		SummaryZH: "# sshc: 主机元数据注释行与 ~/.config/sshc/config.toml 配置文件格式",
		Sections: []TopicSection{
			{
				Heading:   "HOST METADATA COMMENTS",
				HeadingZH: "主机元数据注释（# sshc:）",
				Paragraphs: []string{
					"Host metadata is stored directly in OpenSSH config files as a single comment line starting with # sshc: so ssh ignores it and ssh_config remains the single source of truth.",
					"Syntax: # sshc: must be followed by at least one ASCII space or tab, then horizontal-whitespace-separated key=value fields.",
					"Keys are case-sensitive, start with an ASCII letter, and continue with ASCII letters, digits, hyphens (-), or underscores (_), with optional single dot-separated non-empty segments (for example tunnel.db or x.team.owner).",
					"Values containing spaces, tabs, double quotes, or backslashes must be wrapped in double quotes with \\\" for a double quote and \\\\ for a backslash.",
					"The tags value is split on commas and preserves item order; empty tag entries are invalid.",
				},
				ParagraphsZH: []string{
					"主机元数据直接以单行注释 # sshc: 写在 OpenSSH 配置文件中，系统 ssh 会将其当作普通注释忽略，确保 ssh_config 始终是主机信息的唯一数据源。",
					"语法：# sshc: 前缀后必须紧跟至少一个空格或制表符，随后以空格或制表符分隔多个 key=value 字段。",
					"键名区分大小写，以 ASCII 字母开头，后续允许 ASCII 字母、数字、短横线（-）或下划线（_），并允许以单个点号（.）分隔后续非空分段（例如 tunnel.db 或 x.team.owner）。",
					"含空格、制表符、双引号或反斜线的值必须使用双引号包裹，引号内用 \\\" 表示双引号、用 \\\\ 表示反斜线。",
					"tags 值按逗号分项并保持原有顺序，不允许出现空标签项。",
				},
			},
			{
				Heading:   "OWNERSHIP AND CONFLICTS",
				HeadingZH: "归属规则与冲突处理",
				Paragraphs: []string{
					"Ownership is determined independently per physical file by scanning upward from each Host line through contiguous whole-line comments (allowing leading horizontal whitespace and interleaved regular comments).",
					"Scanning stops at the first blank line, any non-comment directive, or the start of the file; # sshc: lines outside a Host prelude are ignored as regular comments.",
					"When a Host prelude contains multiple # sshc: lines, only the line closest to the Host directive takes effect and sshc emits a duplicate_meta warning.",
					"If the effective line has duplicate keys, missing equals signs, unclosed quotes, invalid escapes, empty tag items, or no fields, the entire line is ignored without falling back to earlier candidates and sshc emits an invalid_meta warning.",
					"Metadata applies to the owning Host block (shared by all aliases in a multi-alias block) and wildcard pattern blocks do not inherit metadata onto other Host definitions.",
				},
				ParagraphsZH: []string{
					"归属规则按物理文件独立判定：从 Host 行向上逐行扫描连续整行注释（允许行首空白以及夹杂用户普通注释）。",
					"遇到空白行、任何非注释指令或文件边界即终止扫描；不紧邻 Host 前置注释段的 # sshc: 行按普通注释处理。",
					"同一前置注释段中出现多行 # sshc: 时，仅最靠近 Host 的那一行生效，并输出 duplicate_meta 警告。",
					"若生效行存在重复键、缺少等号、未闭合引号、非法转义、空标签项或缺少字段，整行失效且不回退到更远的候选行，同时输出 invalid_meta 警告。",
					"元数据归属于所在 Host 定义块（多别名块共享同一元数据），通配模式块的元数据不会继承到其他主机定义。",
				},
			},
			{
				Heading:   "METADATA KEYS",
				HeadingZH: "元数据键分类与编辑语义",
				Paragraphs: []string{
					"Standard keys are divided into organizational metadata and behavioral metadata; unknown custom keys are preserved verbatim when editing.",
					"Updating metadata rewrites only the effective # sshc: line while preserving adjacent comments and untouched bytes.",
					"Removing a host with sshc rm deletes all candidate # sshc: lines in its prelude while keeping regular user comments.",
					"Splitting a multi-alias block with --split copies only organizational metadata (tags, group, desc) to the split Host block.",
				},
				ParagraphsZH: []string{
					"正式键分为组织元数据与行为元数据两层；未识别的自定义键在编辑时原样保留、不会删除。",
					"修改元数据时仅原地重写生效的 # sshc: 行，保留其上下的普通注释与未改动字节。",
					"使用 sshc rm 删除主机时会清理该块前置注释段中的所有 # sshc: 候选行，并保留用户手写的普通注释。",
					"使用 --split 拆分多别名块时，仅向新拆出的块复制组织元数据（tags、group、desc）。",
				},
				Items: []TopicItem{
					{
						Term:        "tags",
						Description: "Organizational metadata: comma-separated list of host tags (for example tags=prod,db).",
						DescZH:      "组织元数据：逗号分隔的主机标签列表（例如 tags=prod,db）。",
					},
					{
						Term:        "group",
						Description: "Organizational metadata: single host group name (for example group=work or group=\"work team\").",
						DescZH:      "组织元数据：单个主机分组名（例如 group=work 或 group=\"work team\"）。",
					},
					{
						Term:        "desc",
						Description: "Organizational metadata: short human-readable host description.",
						DescZH:      "组织元数据：简短的主机说明文字。",
					},
					{
						Term:        "auth",
						Description: "Behavioral metadata: authentication helper marker (for example auth=password, managed automatically by sshc pass set and sshc pass rm; secrets are never stored in ssh_config).",
						DescZH:      "行为元数据：认证辅助标记（例如由 sshc pass set / rm 联动维护的 auth=password；密码本身绝不写入 ssh_config）。",
					},
					{
						Term:        "knock",
						Description: "Behavioral metadata: port knocking sequence (for example tcp:7000,udp:8000,tcp:9000) or keyring marker.",
						DescZH:      "行为元数据：端口敲门序列（例如 tcp:7000,udp:8000,tcp:9000）或 keyring 标记。",
					},
					{
						Term:        "knock-delay",
						Description: "Behavioral metadata: delay between port knocking steps (for example 200ms).",
						DescZH:      "行为元数据：敲门步骤之间的时间间隔（例如 200ms）。",
					},
					{
						Term:        "tunnel.<name>",
						Description: "Behavioral metadata: named SSH port forwarding preset stored as L:<spec>, R:<spec>, or D:<spec> (for example tunnel.db=L:5432:localhost:5432 or tunnel.socks=D:1080); ignored by plain ssh logins and launched on demand via sshc tunnel.",
						DescZH:      "行为元数据：命名 SSH 端口转发预设，格式为 L:<spec>、R:<spec> 或 D:<spec>（例如 tunnel.db=L:5432:localhost:5432 或 tunnel.socks=D:1080）；普通 ssh 登录会忽略该注释，按需通过 sshc tunnel 启动。",
					},
					{
						Term:        "<custom>",
						Description: "Any other valid key name (such as x-owner=ops) is kept untouched during lossless round-trips.",
						DescZH:      "其他合法键名（如 x-owner=ops）在无损编辑与回写过程中原样保留。",
					},
				},
			},
			{
				Heading:   "APPLICATION CONFIGURATION",
				HeadingZH: "应用配置文件（~/.config/sshc/config.toml）",
				Paragraphs: []string{
					"sshc reads its own settings from $XDG_CONFIG_HOME/sshc/config.toml, or ~/.config/sshc/config.toml when XDG_CONFIG_HOME is unset.",
					"This path is uniform across Linux, macOS, and Windows; Windows AppData and macOS Application Support are never used.",
					"The configuration file is optional; read-only commands never create ~/.config/sshc when absent, and settings can be modified losslessly via sshc settings set and sshc settings unset.",
					"Both LF and CRLF line endings as well as an optional leading UTF-8 BOM are accepted without modifying disk bytes.",
					"Precedence is: CLI flags > environment variables > config.toml > built-in defaults (for lang: --lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en).",
					"~/.config/sshc holds only sshc settings (config.toml), named templates (templates.toml), and optional file-backend encrypted credentials (identity.age and secrets.age with 0600 permissions), never a shadow host database.",
				},
				ParagraphsZH: []string{
					"sshc 从 $XDG_CONFIG_HOME/sshc/config.toml 读取自身设置；未设置 XDG_CONFIG_HOME 时统一使用 ~/.config/sshc/config.toml。",
					"该路径在 Linux、macOS 与 Windows 上完全一致，绝不使用 Windows AppData 或 macOS Application Support。",
					"该配置文件可选；文件不存在时只读命令使用默认值且不会自动创建 ~/.config/sshc 目录，可通过 sshc settings set 与 sshc settings unset 无损修改设置。",
					"支持 LF 与 CRLF 换行以及可选的 UTF-8 BOM，读取过程绝不改写原文件字节。",
					"配置优先级：命令行参数 > 环境变量 > config.toml > 内置默认值（其中 lang 为 --lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en）。",
					"~/.config/sshc 仅存放 sshc 自身配置（config.toml）、命名模板（templates.toml）与可选 file 后端加密凭据文件（identity.age、secrets.age，0600 权限），绝不维护主机影子数据库。",
				},
				Items: []TopicItem{
					{
						Term:        "color",
						Description: "Default terminal color mode: auto (default), always, or never. Overridden by --color, NO_COLOR, and CLICOLOR_FORCE.",
						DescZH:      "默认终端颜色策略：auto（默认）、always 或 never；可被 --color、NO_COLOR 与 CLICOLOR_FORCE 覆盖。",
					},
					{
						Term:        "deprecated",
						Description: "Policy when deprecated CLI options are used: warn (default), silent, or error. Overridden by SSHC_DEPRECATED.",
						DescZH:      "使用已弃用 CLI 参数时的策略：warn（默认）、silent 或 error；可被 SSHC_DEPRECATED 覆盖。",
					},
					{
						Term:        "compat",
						Description: "Major-version compatibility layer toggle: 0 (default, disabled) or 1 (enable v1 compatibility layer in v2.x). Overridden by SSHC_COMPAT.",
						DescZH:      "大版本兼容层开关：0（默认关闭）或 1（在 v2.x 中启用 v1 兼容层）；可被 SSHC_COMPAT 覆盖。",
					},
					{
						Term:        "secret_store",
						Description: "Credential store backend for sshc pass: auto (default: OS keyring, falling back to post-quantum age file on headless Linux), keyring, file (secrets.age / identity.age), or pass. Overridden by SSHC_SECRET_STORE.",
						DescZH:      "sshc pass 使用的凭据存储后端：auto（默认：系统凭据库，无 Secret Service 的 Linux 自动回退至抗量子 age 加密文件）、keyring、file（secrets.age / identity.age）或 pass；可被 SSHC_SECRET_STORE 覆盖。",
					},
					{
						Term:        "backup",
						Description: "Number of write-safety backups retained per file across ssh_config, known_hosts, and config.toml: integer 1-100 (default 10). Lowering the count prunes excess backups per file on the next write.",
						DescZH:      "按单文件保留的写入备份份数（统一作用于 ssh_config、known_hosts 与 config.toml）：整数 1–100（默认 10）；调小后在下次写入时按文件裁剪多余备份。",
					},
					{
						Term:        "ssh",
						Description: "Name or path of the ssh executable used by sshc connect, tunnel, exec, show, doctor, key copy, key revoke, cmd, and post-write verification: non-empty string without control characters (default \"ssh\").",
						DescZH:      "供 sshc connect、tunnel、exec、show、doctor、key copy、key revoke、cmd 与写后校验调用的 ssh 程序名或路径：非空且不含控制字符的字符串（默认 \"ssh\"）。",
					},
					{
						Term:        "confirm_rm",
						Description: "Whether sshc rm prompts [y/N] in an interactive text terminal: true (default) or false. Non-interactive and --json invocations of sshc rm still require --yes.",
						DescZH:      "交互文本终端执行 sshc rm 时是否询问 [y/N] 确认：true（默认）或 false。非交互与 --json 模式下的 sshc rm 仍要求显式传入 --yes。",
					},
					{
						Term:        "verify_write",
						Description: "Verify modified ssh_config files with ssh -G after every write and roll back automatically on error: true (default) or false. Overridden per command by --no-verify.",
						DescZH:      "每次修改 ssh_config 后是否执行 ssh -G 校验并在失败时自动回滚：true（默认）或 false；单次写入可用 --no-verify 跳过。",
					},
					{
						Term:        "allow_exec",
						Description: "Allow invoking ssh -G when the SSH configuration tree contains Match exec directives: false (default) or true. Shared by post-write verification and sshc show (overridden by show --allow-exec; ignored when show --no-effective is set).",
						DescZH:      "当 SSH 配置树包含 Match exec 指令时是否允许调用 ssh -G：false（默认）或 true；由写后校验与 sshc show 共享（show --allow-exec 可覆盖；show --no-effective 仍优先跳过）。",
					},
					{
						Term:        "lang",
						Description: "Default UI language: auto (default, follow system locale LC_ALL > LC_MESSAGES > LANG > en), en, or zh-CN (also accepts aliases such as zh, zh_CN, zh-Hans, and en_US, normalized in sshc settings). Precedence: --lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en.",
						DescZH:      "默认界面语言：auto（默认，跟随系统 locale：LC_ALL > LC_MESSAGES > LANG > en）、en 或 zh-CN（兼容 zh、zh_CN、zh-Hans、en_US 等写法，在 sshc settings 中统一规范显示）。优先级：--lang > SSHC_LANG > config.toml > LC_ALL > LC_MESSAGES > LANG > en。",
					},
					{
						Term:        "output",
						Description: "Default output format for JSON-capable commands: text (default) or json. Overridden by --json, --output, and SSHC_OUTPUT. Interactive non-JSON commands (connect, --tui, foreground tunnel, and hidden proxy) ignore output = \"json\" from config.toml and continue in text mode unless JSON is requested via CLI flag or SSHC_OUTPUT=json.",
						DescZH:      "支持 JSON 输出命令的默认输出格式：text（默认）或 json；可被 --json、--output 与 SSHC_OUTPUT 覆盖。需要终端交互或透传的非 JSON 命令（connect、--tui、前台 tunnel 与隐藏 proxy）会忽略 config.toml 中的 output = \"json\" 并照常按文本运行，仅在显式传入 --json、--output json 或 SSHC_OUTPUT=json 时拒绝。",
					},
					{
						Term:        "update_check",
						Description: "Enable daily detached background GitHub Releases update checks and one-line stderr reminders: true (default, overridable to false at build time for distribution packages) or false. Overridden by SSHC_NO_UPDATE_CHECK=1; explicit sshc version --check is unaffected.",
						DescZH:      "是否启用每日脱离后台 GitHub Releases 更新检查与 stderr 单行提醒：true（默认，发行版打包可通过编译参数改为 false）或 false；可被 SSHC_NO_UPDATE_CHECK=1 禁用；显式 sshc version --check 不受影响。",
					},
					{
						Term:        "config",
						Description: "Default SSH configuration file path for all commands, connections, doctor, TUI, and child helpers (askpass, proxy): non-empty string without control characters (default \"~/.ssh/config\"). Supports ~ expansion; relative paths resolve against the directory containing config.toml. Precedence: --config > SSHC_CONFIG > config.toml > ~/.ssh/config.",
						DescZH:      "所有命令、连接、doctor、TUI 与子进程（askpass、proxy）默认使用的 SSH 配置文件路径：非空且不含控制字符的字符串（默认 \"~/.ssh/config\"）。支持 ~ 展开，相对路径按 config.toml 所在目录解析。优先级：--config > SSHC_CONFIG > config.toml > ~/.ssh/config。",
					},
				},
			},
			{
				Heading:   "EXAMPLES",
				HeadingZH: "示例",
				Examples: []TopicExample{
					{
						Title:   "Host metadata comment in ~/.ssh/config:",
						TitleZH: "~/.ssh/config 中的主机元数据注释示例：",
						Body:    "# sshc: tags=prod,db group=\"work team\" desc=\"Primary database\" tunnel.db=L:5432:localhost:5432 x-owner=ops\n# Regular user comment kept verbatim\nHost db-main\n    HostName db.internal\n    User admin\n    Port 2222",
					},
					{
						Title:   "Application configuration in ~/.config/sshc/config.toml:",
						TitleZH: "~/.config/sshc/config.toml 应用配置示例：",
						Body:    "# ~/.config/sshc/config.toml\ncolor = \"auto\"\ndeprecated = \"warn\"\ncompat = 0\nsecret_store = \"auto\"\nbackup = 10\nssh = \"ssh\"\nconfirm_rm = true\nverify_write = true\nallow_exec = false\nlang = \"auto\"\noutput = \"text\"\nupdate_check = true\nconfig = \"~/.ssh/config\"",
					},
				},
			},
		},
		SeeAlso: []string{"sshc(1)", "ssh_config(5)"},
	}
}
