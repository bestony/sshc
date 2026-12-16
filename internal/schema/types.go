// Package schema defines the canonical sshc/v1 JSON envelope, typed command
// payload structs, and deterministic JSON Schema Draft 2020-12 generation and
// embedded lookup APIs. It is intentionally decoupled from CLI/TUI layers so
// GUI and automation consumers can reuse it directly.
package schema

import (
	"encoding/json"
	"reflect"

	"github.com/bestony/sshc/internal/hostexec"
	"github.com/bestony/sshc/internal/hosts"
	"github.com/bestony/sshc/internal/knownhosts"
	"github.com/bestony/sshc/internal/netprobe"
	"github.com/bestony/sshc/internal/sshagent"
	"github.com/bestony/sshc/internal/sshkey"
	"github.com/bestony/sshc/internal/templates"
	"github.com/bestony/sshc/internal/version"
)

const (
	// Draft202012 is the JSON Schema dialect URI emitted in every command schema.
	Draft202012 = "https://json-schema.org/draft/2020-12/schema"
	// VersionV1 is the CLI --schema selector value for sshc/v1.
	VersionV1 = "v1"
	// EnvelopeV1 is the top-level schema field value emitted in sshc/v1 responses.
	EnvelopeV1 = version.SchemaVersion
)

// ErrorDetail is the shared structured error object used across all JSON commands.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// WarningItem is the shared structured warning element used across all JSON commands.
type WarningItem struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Envelope is the unified sshc/v1 JSON response wrapper for all JSON-capable commands.
type Envelope[T any] struct {
	Schema   string        `json:"schema"`
	Command  string        `json:"command"`
	OK       bool          `json:"ok"`
	Data     *T            `json:"data"`
	Error    *ErrorDetail  `json:"error,omitempty"`
	Warnings []WarningItem `json:"warnings"`
}

// Nullable wraps a pointer value so that a pointer field *Nullable[T] with omitempty
// distinguishes three JSON states: omitted (nil *Nullable[T]), explicit null
// (&Nullable[T]{Value: nil}), and a non-null value (&Nullable[T]{Value: &v}).
type Nullable[T any] struct {
	Value *T
}

// Null returns a non-nil Nullable representing an explicit JSON null.
func Null[T any]() *Nullable[T] {
	return &Nullable[T]{Value: nil}
}

// Some returns a non-nil Nullable representing a non-null JSON value.
func Some[T any](v T) *Nullable[T] {
	return &Nullable[T]{Value: &v}
}

// FromPtr converts a *T into an explicit Nullable[T] (never nil; emits JSON null if p == nil).
func FromPtr[T any](p *T) *Nullable[T] {
	return &Nullable[T]{Value: p}
}

// MarshalJSON encodes Value as JSON null when nil, or as the underlying value otherwise.
func (n Nullable[T]) MarshalJSON() ([]byte, error) {
	if n.Value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(*n.Value)
}

// UnmarshalJSON decodes JSON null into a nil Value, or decodes into a new T otherwise.
func (n *Nullable[T]) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		n.Value = nil
		return nil
	}
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	n.Value = &v
	return nil
}

// nullableElemType is an internal reflection hook implemented by Nullable[T] so the
// schema generator can inspect T without external dependencies.
func (Nullable[T]) nullableElemType() reflect.Type {
	return reflect.TypeFor[T]()
}

type nullableReflector interface {
	nullableElemType() reflect.Type
}

// SettingValue represents a scalar setting value in sshc settings (string, integer, or boolean).
type SettingValue any

// NonNilSlice returns an empty non-nil slice when s is nil so JSON encodes [] rather than null.
func NonNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

// ListData is the data payload for `sshc ls --json`.
type ListData struct {
	Hosts               []hosts.HostRecord `json:"hosts"`
	HiddenPatternBlocks int                `json:"hidden_pattern_blocks"`
	Patterns            [][]string         `json:"patterns"`
}

// ExportData is the data payload for `sshc export`.
type ExportData struct {
	Hosts []hosts.HostRecord `json:"hosts"`
}

// ImportFileResult describes one modified file in `sshc import json --json`.
type ImportFileResult struct {
	File   string  `json:"file"`
	Backup *string `json:"backup"`
	Diff   *string `json:"diff,omitempty"`
}

// ImportJSONData is the data payload for `sshc import json --json`.
type ImportJSONData struct {
	File        string             `json:"file"`
	Added       []string           `json:"added"`
	Overwritten []string           `json:"overwritten"`
	Skipped     []string           `json:"skipped"`
	Changed     bool               `json:"changed"`
	DryRun      bool               `json:"dry_run"`
	Backup      *string            `json:"backup"`
	Diff        *string            `json:"diff,omitempty"`
	Files       []ImportFileResult `json:"files"`
}

// ShowData is the data payload for `sshc show --json`.
type ShowData struct {
	Alias         string             `json:"alias"`
	File          string             `json:"file"`
	Line          int                `json:"line"`
	Tags          []string           `json:"tags"`
	Group         string             `json:"group"`
	Knock         *hosts.KnockMeta   `json:"knock"`
	KnockDelay    *string            `json:"knock_delay"`
	Tunnels       []hosts.TunnelMeta `json:"tunnels"`
	JumpChain     []string           `json:"jump_chain"`
	EffectiveMode string             `json:"effectiveMode"`
	Reason        string             `json:"reason"`
	Options       []*hosts.Option    `json:"options"`
}

// TagsData is the data payload for `sshc tags --json`.
type TagsData struct {
	Tags []hosts.TagCount `json:"tags"`
}

// EditData is the data payload for `add`, `set`, `unset`, `rm`, `rename`, and `cp`.
type EditData struct {
	Alias   string  `json:"alias"`
	File    string  `json:"file"`
	Changed bool    `json:"changed"`
	Backup  *string `json:"backup"`
	Diff    *string `json:"diff,omitempty"`
}

// TagData is the data payload for `sshc tag --json` (both read-only and write modes).
type TagData struct {
	Alias   string            `json:"alias"`
	File    string            `json:"file"`
	Tags    []string          `json:"tags"`
	Changed *bool             `json:"changed,omitempty"`
	Backup  *Nullable[string] `json:"backup,omitempty"`
	Diff    *string           `json:"diff,omitempty"`
}

// GroupData is the data payload for `sshc group --json`.
type GroupData struct {
	Alias   string  `json:"alias"`
	File    string  `json:"file"`
	Changed bool    `json:"changed"`
	Backup  *string `json:"backup"`
	Group   string  `json:"group"`
	Diff    *string `json:"diff,omitempty"`
}

// UndoFileResult describes one restored file in a multi-file `sshc undo` transaction.
type UndoFileResult struct {
	Role   string  `json:"role"`
	File   string  `json:"file"`
	Backup *string `json:"backup"`
	Diff   *string `json:"diff,omitempty"`
}

// UndoData is the data payload for `sshc undo --json`.
type UndoData struct {
	Alias   *string          `json:"alias"`
	File    string           `json:"file"`
	Changed bool             `json:"changed"`
	Backup  *string          `json:"backup"`
	Diff    *string          `json:"diff,omitempty"`
	Files   []UndoFileResult `json:"files,omitempty"`
}

// BackupItem describes one committed SSH config backup snapshot in `sshc backup ls --json`.
type BackupItem struct {
	ID        string  `json:"id"`
	CreatedAt string  `json:"created_at"`
	Size      int64   `json:"size"`
	Existed   bool    `json:"existed"`
	File      string  `json:"file"`
	Command   string  `json:"command"`
	Alias     *string `json:"alias"`
}

// BackupListData is the data payload for `sshc backup ls --json`.
type BackupListData struct {
	Dir     string       `json:"dir"`
	File    *string      `json:"file"`
	Backups []BackupItem `json:"backups"`
}

// BackupShowData is the data payload for `sshc backup show --json`.
type BackupShowData struct {
	ID            string  `json:"id"`
	CreatedAt     string  `json:"created_at"`
	Size          int64   `json:"size"`
	Existed       bool    `json:"existed"`
	CurrentExists bool    `json:"current_exists"`
	File          string  `json:"file"`
	Command       string  `json:"command"`
	Alias         *string `json:"alias"`
	Identical     bool    `json:"identical"`
	Diff          string  `json:"diff"`
}

// BackupRestoreData is the data payload for `sshc backup restore --json`.
type BackupRestoreData struct {
	ID       string  `json:"id"`
	File     string  `json:"file"`
	Changed  bool    `json:"changed"`
	DryRun   bool    `json:"dry_run"`
	Backup   *string `json:"backup"`
	BackupID *string `json:"backup_id"`
	Diff     *string `json:"diff,omitempty"`
}

// MVFileResult describes one modified file (source or target) in `sshc mv --json`.
type MVFileResult struct {
	Role    string           `json:"role"`
	File    string           `json:"file"`
	Backup  *string          `json:"backup"`
	Changes []hosts.ChangeOp `json:"changes"`
	Diff    *string          `json:"diff,omitempty"`
}

// MVData is the data payload for `sshc mv --json`.
type MVData struct {
	Alias   string         `json:"alias"`
	From    string         `json:"from"`
	To      string         `json:"to"`
	Changed bool           `json:"changed"`
	DryRun  bool           `json:"dry_run"`
	Files   []MVFileResult `json:"files"`
}

// IncludeAddData is the data payload for `sshc include add --json`.
type IncludeAddData struct {
	File    string                `json:"file"`
	Changed bool                  `json:"changed"`
	DryRun  bool                  `json:"dry_run"`
	Backup  *string               `json:"backup"`
	Diff    *string               `json:"diff,omitempty"`
	Changes []hosts.IncludeChange `json:"changes"`
}

// CmdData is the data payload for `sshc cmd --json`.
type CmdData struct {
	Alias    string   `json:"alias"`
	Expanded bool     `json:"expanded"`
	Command  string   `json:"command"`
	Argv     []string `json:"argv"`
}

// CodeData is the data payload for `sshc code --json`.
type CodeData struct {
	Alias      string   `json:"alias"`
	Remote     string   `json:"remote"`
	Path       *string  `json:"path"`
	Executable string   `json:"executable"`
	Argv       []string `json:"argv"`
	Command    string   `json:"command"`
}

// CheckData is the data payload for `sshc check --json`.
type CheckData struct {
	Results []netprobe.Result `json:"results"`
	Summary netprobe.Summary  `json:"summary"`
}

// ExecData is the data payload for `sshc exec --json`.
type ExecData struct {
	Command []string          `json:"command"`
	Results []hostexec.Result `json:"results"`
	Summary hostexec.Summary  `json:"summary"`
}

// KnockData is the data payload for `sshc knock --json`.
type KnockData struct {
	Alias      string           `json:"alias"`
	Host       string           `json:"host"`
	IP         string           `json:"ip"`
	Port       int              `json:"port"`
	Knock      *hosts.KnockMeta `json:"knock"`
	KnockDelay string           `json:"knock_delay"`
	Open       bool             `json:"open"`
}

// KnockSetData is the data payload for `sshc knock set --json`.
type KnockSetData struct {
	Alias      string           `json:"alias"`
	File       string           `json:"file"`
	Changed    bool             `json:"changed"`
	DryRun     bool             `json:"dry_run"`
	Backup     *string          `json:"backup"`
	Diff       *string          `json:"diff,omitempty"`
	Knock      *hosts.KnockMeta `json:"knock"`
	KnockDelay *string          `json:"knock_delay"`
}

// KnockUnsetData is the data payload for `sshc knock unset --json`.
type KnockUnsetData struct {
	Alias   string  `json:"alias"`
	File    string  `json:"file"`
	Changed bool    `json:"changed"`
	DryRun  bool    `json:"dry_run"`
	Backup  *string `json:"backup"`
	Diff    *string `json:"diff,omitempty"`
}

// KnownRemoveData is the data payload for `sshc known rm --json`.
type KnownRemoveData struct {
	Alias   string   `json:"alias"`
	Target  string   `json:"target"`
	Files   []string `json:"files"`
	Removed int      `json:"removed"`
	Changed bool     `json:"changed"`
	DryRun  bool     `json:"dry_run"`
	Backup  *string  `json:"backup"`
	Diff    string   `json:"diff"`
}

// KnownScanData is the data payload for `sshc known scan --json`.
type KnownScanData struct {
	Alias    string                  `json:"alias"`
	Target   string                  `json:"target"`
	File     string                  `json:"file"`
	Hashed   bool                    `json:"hashed"`
	Fetched  []knownhosts.ScannedKey `json:"fetched"`
	Added    int                     `json:"added"`
	Skipped  int                     `json:"skipped"`
	Replaced int                     `json:"replaced"`
	Changed  bool                    `json:"changed"`
	DryRun   bool                    `json:"dry_run"`
	Backup   *string                 `json:"backup"`
	Diff     string                  `json:"diff"`
}

// TemplateSaveData is the data payload for `sshc template save --json`.
type TemplateSaveData struct {
	Name        string             `json:"name"`
	From        string             `json:"from"`
	File        string             `json:"file"`
	Options     []templates.Option `json:"options"`
	Overwritten bool               `json:"overwritten"`
	Changed     bool               `json:"changed"`
	DryRun      bool               `json:"dry_run"`
	Diff        string             `json:"diff"`
}

// TemplateListData is the data payload for `sshc template ls --json`.
type TemplateListData struct {
	File      string               `json:"file"`
	Exists    bool                 `json:"exists"`
	Templates []templates.Template `json:"templates"`
}

// TemplateShowData is the data payload for `sshc template show --json`.
type TemplateShowData struct {
	Name    string             `json:"name"`
	File    string             `json:"file"`
	Builtin bool               `json:"builtin"`
	Options []templates.Option `json:"options"`
}

// TemplateRemoveData is the data payload for `sshc template rm --json`.
type TemplateRemoveData struct {
	Name    string `json:"name"`
	File    string `json:"file"`
	Changed bool   `json:"changed"`
	DryRun  bool   `json:"dry_run"`
	Diff    string `json:"diff"`
}

// PassEntry describes one saved credential entry in `sshc pass ls --json`.
// It intentionally contains NO password or secret field.
type PassEntry struct {
	Aliases  []string `json:"aliases"`
	Account  string   `json:"account"`
	Store    string   `json:"store"`
	Location string   `json:"location"`
}

// PassSetData is the data payload for `sshc pass set --json`.
// It intentionally contains NO password or secret field.
type PassSetData struct {
	Alias    string  `json:"alias"`
	Account  string  `json:"account"`
	Store    string  `json:"store"`
	Location string  `json:"location"`
	File     string  `json:"file"`
	Changed  bool    `json:"changed"`
	DryRun   bool    `json:"dry_run"`
	Backup   *string `json:"backup"`
	Diff     *string `json:"diff,omitempty"`
}

// PassListData is the data payload for `sshc pass ls --json`.
// It intentionally contains NO password or secret field.
type PassListData struct {
	Store    string      `json:"store"`
	Location string      `json:"location"`
	Entries  []PassEntry `json:"entries"`
}

// PassRemoveData is the data payload for `sshc pass rm --json`.
type PassRemoveData struct {
	Alias         string  `json:"alias"`
	Account       string  `json:"account"`
	Store         string  `json:"store"`
	Location      string  `json:"location"`
	File          string  `json:"file"`
	RemovedSecret bool    `json:"removed_secret"`
	RemovedAuth   bool    `json:"removed_auth"`
	Changed       bool    `json:"changed"`
	DryRun        bool    `json:"dry_run"`
	Backup        *string `json:"backup"`
	Diff          *string `json:"diff,omitempty"`
}

// TunnelAddData is the data payload for `sshc tunnel add --json`.
type TunnelAddData struct {
	Alias       string           `json:"alias"`
	Name        string           `json:"name"`
	Type        hosts.TunnelType `json:"type"`
	Spec        string           `json:"spec"`
	File        string           `json:"file"`
	Overwritten bool             `json:"overwritten"`
	Changed     bool             `json:"changed"`
	DryRun      bool             `json:"dry_run"`
	Backup      *string          `json:"backup"`
	Diff        *string          `json:"diff,omitempty"`
}

// TunnelListData is the data payload for `sshc tunnel ls --json`.
type TunnelListData struct {
	Alias   *string             `json:"alias"`
	Tunnels []hosts.TunnelEntry `json:"tunnels"`
}

// TunnelRemoveData is the data payload for `sshc tunnel rm --json`.
type TunnelRemoveData struct {
	Alias   string  `json:"alias"`
	Name    string  `json:"name"`
	File    string  `json:"file"`
	Changed bool    `json:"changed"`
	DryRun  bool    `json:"dry_run"`
	Backup  *string `json:"backup"`
	Diff    *string `json:"diff,omitempty"`
}

// CompletionData is the data payload for `sshc completion --json`.
type CompletionData struct {
	Shell  string `json:"shell"`
	Script string `json:"script"`
}

// SettingsItem represents one resolved setting entry in `sshc settings --json`.
type SettingsItem struct {
	Key        string       `json:"key"`
	Value      SettingValue `json:"value"`
	Default    SettingValue `json:"default"`
	Source     string       `json:"source"`
	SourceType string       `json:"source_type"`
	Invalid    bool         `json:"invalid"`
}

// SettingsData is the data payload for `sshc settings --json`.
type SettingsData struct {
	ConfigFile   *string        `json:"config_file"`
	ConfigExists bool           `json:"config_exists"`
	Items        []SettingsItem `json:"items"`
	UnknownKeys  []string       `json:"unknown_keys"`
}

// SettingsEditData is the data payload for `sshc settings set --json` and `sshc settings unset --json`.
type SettingsEditData struct {
	Key     string       `json:"key"`
	Old     SettingValue `json:"old" jsonschema:"nullable"`
	New     SettingValue `json:"new" jsonschema:"nullable"`
	File    string       `json:"file"`
	Changed bool         `json:"changed"`
	DryRun  bool         `json:"dry_run"`
	Backup  *string      `json:"backup"`
	Diff    *string      `json:"diff,omitempty"`
}

// ManData is the data payload for `sshc man --json`.
type ManData struct {
	Dir      string   `json:"dir"`
	DryRun   bool     `json:"dry_run"`
	Count    int      `json:"count"`
	Sections []string `json:"sections"`
	Files    []string `json:"files"`
}

// VersionData is the data payload for `sshc version --json`, `sshc --version --json`,
// and `sshc version --check --json`.
type VersionData struct {
	Name            string          `json:"name"`
	Version         string          `json:"version"`
	Latest          string          `json:"latest,omitempty"`
	UpdateAvailable *Nullable[bool] `json:"update_available,omitempty"`
	ReleaseURL      string          `json:"release_url,omitempty"`
}

// CommandHelpData is the data payload for command/root help in JSON mode.
type CommandHelpData struct {
	Name         string            `json:"name"`
	Usage        string            `json:"usage"`
	Commands     []string          `json:"commands,omitempty"`
	Flags        []string          `json:"flags"`
	ConfigFile   *Nullable[string] `json:"config_file,omitempty"`
	ConfigSource string            `json:"config_source,omitempty"`
}

// MetaHelpItem describes one term/description pair in `sshc help meta --json`.
type MetaHelpItem struct {
	Term        string `json:"term"`
	Description string `json:"description"`
}

// MetaHelpSection describes one section in `sshc help meta --json`.
type MetaHelpSection struct {
	Heading    string         `json:"heading"`
	Paragraphs []string       `json:"paragraphs,omitempty"`
	Items      []MetaHelpItem `json:"items,omitempty"`
	Examples   []string       `json:"examples,omitempty"`
}

// MetaHelpData is the data payload for `sshc help meta --json`.
type MetaHelpData struct {
	Name     string            `json:"name"`
	Section  string            `json:"section"`
	Summary  string            `json:"summary"`
	Sections []MetaHelpSection `json:"sections"`
	SeeAlso  []string          `json:"see_also"`
}

// AskpassEnvData holds the environment variables emitted by `sshc askpass init --json`.
type AskpassEnvData struct {
	SSHAskpass        string `json:"SSH_ASKPASS"`
	SSHAskpassRequire string `json:"SSH_ASKPASS_REQUIRE"`
}

// AskpassInitData is the data payload for `sshc askpass init --json`.
type AskpassInitData struct {
	Shell      string         `json:"shell"`
	Executable string         `json:"executable"`
	Env        AskpassEnvData `json:"env"`
	Lines      []string       `json:"lines"`
	Script     string         `json:"script"`
}

// CommandSpec registers one JSON-capable command and its Go data struct(s).
type CommandSpec struct {
	Name             string
	DataType         reflect.Type
	UnionTypes       []reflect.Type
	AllowDataOnError bool
}

// V1Registry returns the authoritative, sorted list of all v1 commands that
// produce sshc/v1 JSON envelopes.
func V1Registry() []CommandSpec {
	return []CommandSpec{
		{Name: "add", DataType: reflect.TypeFor[EditData]()},
		{Name: "agent ls", DataType: reflect.TypeFor[sshagent.ListResult]()},
		{Name: "agent use", DataType: reflect.TypeFor[sshagent.UseResult]()},
		{Name: "askpass init", DataType: reflect.TypeFor[AskpassInitData]()},
		{Name: "backup ls", DataType: reflect.TypeFor[BackupListData]()},
		{Name: "backup restore", DataType: reflect.TypeFor[BackupRestoreData]()},
		{Name: "backup show", DataType: reflect.TypeFor[BackupShowData]()},
		{Name: "check", DataType: reflect.TypeFor[CheckData]()},
		{Name: "cmd", DataType: reflect.TypeFor[CmdData]()},
		{Name: "code", DataType: reflect.TypeFor[CodeData]()},
		{Name: "completion", DataType: reflect.TypeFor[CompletionData]()},
		{Name: "cp", DataType: reflect.TypeFor[EditData]()},
		{Name: "doctor", DataType: reflect.TypeFor[hosts.DoctorReport]()},
		{Name: "exec", DataType: reflect.TypeFor[ExecData](), AllowDataOnError: true},
		{Name: "export", DataType: reflect.TypeFor[ExportData]()},
		{Name: "files", DataType: reflect.TypeFor[hosts.FileTree]()},
		{Name: "group", DataType: reflect.TypeFor[GroupData]()},
		{Name: "help", UnionTypes: []reflect.Type{
			reflect.TypeFor[CommandHelpData](),
			reflect.TypeFor[MetaHelpData](),
		}},
		{Name: "import json", DataType: reflect.TypeFor[ImportJSONData]()},
		{Name: "include add", DataType: reflect.TypeFor[IncludeAddData]()},
		{Name: "key copy", UnionTypes: []reflect.Type{
			reflect.TypeFor[sshkey.CopyResult](),
			reflect.TypeFor[sshkey.CopyBatchResult](),
		}},
		{Name: "key gen", DataType: reflect.TypeFor[sshkey.GenResult]()},
		{Name: "key ls", DataType: reflect.TypeFor[sshkey.ListResult]()},
		{Name: "key revoke", DataType: reflect.TypeFor[sshkey.RevokeResult]()},
		{Name: "key rotate", DataType: reflect.TypeFor[sshkey.RotateResult](), AllowDataOnError: true},
		{Name: "knock", DataType: reflect.TypeFor[KnockData]()},
		{Name: "knock set", DataType: reflect.TypeFor[KnockSetData]()},
		{Name: "knock unset", DataType: reflect.TypeFor[KnockUnsetData]()},
		{Name: "known ls", DataType: reflect.TypeFor[knownhosts.ListResult]()},
		{Name: "known rm", DataType: reflect.TypeFor[KnownRemoveData]()},
		{Name: "known scan", DataType: reflect.TypeFor[KnownScanData]()},
		{Name: "ls", DataType: reflect.TypeFor[ListData]()},
		{Name: "man", DataType: reflect.TypeFor[ManData]()},
		{Name: "mv", DataType: reflect.TypeFor[MVData]()},
		{Name: "pass ls", DataType: reflect.TypeFor[PassListData]()},
		{Name: "pass rm", DataType: reflect.TypeFor[PassRemoveData]()},
		{Name: "pass set", DataType: reflect.TypeFor[PassSetData]()},
		{Name: "rename", DataType: reflect.TypeFor[EditData]()},
		{Name: "rm", DataType: reflect.TypeFor[EditData]()},
		{Name: "set", DataType: reflect.TypeFor[EditData]()},
		{Name: "settings", DataType: reflect.TypeFor[SettingsData]()},
		{Name: "settings set", DataType: reflect.TypeFor[SettingsEditData]()},
		{Name: "settings unset", DataType: reflect.TypeFor[SettingsEditData]()},
		{Name: "show", DataType: reflect.TypeFor[ShowData]()},
		{Name: "tag", DataType: reflect.TypeFor[TagData]()},
		{Name: "tags", DataType: reflect.TypeFor[TagsData]()},
		{Name: "template ls", DataType: reflect.TypeFor[TemplateListData]()},
		{Name: "template rm", DataType: reflect.TypeFor[TemplateRemoveData]()},
		{Name: "template save", DataType: reflect.TypeFor[TemplateSaveData]()},
		{Name: "template show", DataType: reflect.TypeFor[TemplateShowData]()},
		{Name: "tunnel add", DataType: reflect.TypeFor[TunnelAddData]()},
		{Name: "tunnel ls", DataType: reflect.TypeFor[TunnelListData]()},
		{Name: "tunnel rm", DataType: reflect.TypeFor[TunnelRemoveData]()},
		{Name: "undo", DataType: reflect.TypeFor[UndoData]()},
		{Name: "unset", DataType: reflect.TypeFor[EditData]()},
		{Name: "version", DataType: reflect.TypeFor[VersionData]()},
	}
}
