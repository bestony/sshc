package sshconfig

import "bytes"

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// Document represents a single parsed ssh_config file as a lossless concrete syntax tree (CST).
type Document struct {
	Path               string
	Canonical          string
	HasBOM             bool
	HasMatchExec       bool
	MatchExecLocations []SourcePos
	Sections           []*Section
	Diagnostics        []Diagnostic
}

// Bytes reconstructs the exact original byte sequence of the unmodified document,
// preserving UTF-8 BOM, line endings (LF/CRLF/mixed/missing EOF newline),
// indentation, separators, quoting, comments, and unknown directives.
func (d *Document) Bytes() []byte {
	if d == nil {
		return nil
	}
	var buf bytes.Buffer
	if d.HasBOM {
		buf.Write(utf8BOM)
	}
	for _, sec := range d.Sections {
		if sec.Header != nil {
			buf.WriteString(sec.Header.RawLine())
		}
		for _, node := range sec.Nodes {
			buf.WriteString(node.RawLine())
		}
	}
	return buf.Bytes()
}

// AllDirectives returns every directive in document order, including section headers.
func (d *Document) AllDirectives() []*Directive {
	if d == nil {
		return nil
	}
	var out []*Directive
	for _, sec := range d.Sections {
		if sec.Header != nil {
			out = append(out, sec.Header)
		}
		for _, node := range sec.Nodes {
			if dir, ok := node.(*Directive); ok {
				out = append(out, dir)
			}
		}
	}
	return out
}

// SectionKind identifies the scope of a configuration section.
type SectionKind uint8

const (
	SectionGlobal SectionKind = iota
	SectionHost
	SectionMatch
)

func (k SectionKind) String() string {
	switch k {
	case SectionGlobal:
		return "global"
	case SectionHost:
		return "host"
	case SectionMatch:
		return "match"
	default:
		return "unknown"
	}
}

// Section represents either the implicit preamble before the first Host/Match
// or an explicit Host/Match block.
type Section struct {
	Kind     SectionKind
	Header   *Directive // nil for SectionGlobal
	Patterns []HostPattern
	Criteria []MatchCriterion
	Nodes    []Node
}

// Node is a single line node inside a Section.
type Node interface {
	Pos() SourcePos
	RawFormat() RawFormat
	RawLine() string
	isNode()
}

// RawFormat captures formatting details of a single source line so unmodified lines
// round-trip byte-for-byte and future edits can preserve style.
type RawFormat struct {
	Indent     string // Leading spaces/tabs
	Separator  string // Original delimiter between keyword and value (whitespace and optional '=')
	TrailingWS string // Whitespace preceding an inline comment or line ending
	LineEnding string // "\n", "\r\n", "\r", or "" (EOF without newline)
	RawText    string // Exact original line text excluding BOM and LineEnding
}

// RawLine returns RawText + LineEnding.
func (f RawFormat) RawLine() string {
	return f.RawText + f.LineEnding
}

// BlankLine represents an empty or whitespace-only line.
type BlankLine struct {
	Position SourcePos
	Format   RawFormat
}

func (b *BlankLine) Pos() SourcePos       { return b.Position }
func (b *BlankLine) RawFormat() RawFormat { return b.Format }
func (b *BlankLine) RawLine() string      { return b.Format.RawLine() }
func (*BlankLine) isNode()                {}

// CommentLine represents a full-line comment starting with optional indentation and '#'.
type CommentLine struct {
	Position SourcePos
	Text     string // Comment body starting with '#'
	Format   RawFormat
}

func (c *CommentLine) Pos() SourcePos       { return c.Position }
func (c *CommentLine) RawFormat() RawFormat { return c.Format }
func (c *CommentLine) RawLine() string      { return c.Format.RawLine() }
func (*CommentLine) isNode()                {}

// Arg represents a single tokenized argument of a directive.
type Arg struct {
	Raw    string // Original token text as written (including quotes/escapes)
	Value  string // Unquoted, unescaped logical value
	Quoted byte   // '"', '\'', or 0 if not wrapped in a single outer quote pair
}

// Directive represents a single keyword-argument line (or a malformed non-blank, non-comment line).
type Directive struct {
	Position       SourcePos
	RawKeyword     string
	CanonicalKey   string
	Spec           DirectiveSpec
	Args           []Arg
	RawValue       string // Raw argument text (full remainder for rest-of-line commands)
	InlineComment  string // Trailing '#' comment when preceded by whitespace on standard directives
	Unknown        bool
	IgnoredUnknown bool
	Invalid        bool
	Include        *IncludeRef
	Format         RawFormat
}

func (d *Directive) Pos() SourcePos       { return d.Position }
func (d *Directive) RawFormat() RawFormat { return d.Format }
func (d *Directive) RawLine() string      { return d.Format.RawLine() }
func (*Directive) isNode()                {}

// Values returns the logical unquoted values of Args.
func (d *Directive) Values() []string {
	if len(d.Args) == 0 {
		return nil
	}
	vals := make([]string, len(d.Args))
	for i, a := range d.Args {
		vals[i] = a.Value
	}
	return vals
}

// HostPattern represents one entry in a Host directive or a comma-separated Match pattern-list.
type HostPattern struct {
	Raw         string // Original pattern including optional leading '!'
	Pattern     string // Pattern without leading '!'
	Negated     bool
	HasWildcard bool
}

// MatchCriterion represents a single criterion inside a Match block header.
type MatchCriterion struct {
	Keyword   string // Lowercase criterion name: all, canonical, final, host, originalhost, user, localuser, exec, tagged, localnetwork
	RawName   string // Original criterion spelling (without '!')
	Negated   bool
	RawArg    string        // Logical argument value (empty for all/canonical/final)
	Patterns  []HostPattern // Parsed comma-separated patterns for pattern-list criteria
	Separator string        // "=" or " "
}

// IncludeStatus describes the outcome of expanding one Include pattern argument.
type IncludeStatus string

const (
	IncludeLoaded        IncludeStatus = "loaded"
	IncludeNotFound      IncludeStatus = "not_found"
	IncludeNoMatch       IncludeStatus = "no_match"
	IncludeCycle         IncludeStatus = "cycle"
	IncludeDepthExceeded IncludeStatus = "depth_exceeded"
	IncludeError         IncludeStatus = "error"
)

// IncludeTarget records the per-file expansion outcome for one matched or literal Include target.
type IncludeTarget struct {
	Path      string
	Canonical string
	Status    IncludeStatus
	Document  *Document
	ErrorCode ErrorCode
	Message   string
}

// IncludeEntry records expansion results for a single pattern argument of an Include directive.
type IncludeEntry struct {
	Pattern   string
	Resolved  string // Expanded absolute/cleaned pattern
	Status    IncludeStatus
	Documents []*Document
	Targets   []IncludeTarget
	ErrorCode ErrorCode
}

// IncludeRef attaches Include expansion state to an Include Directive node.
type IncludeRef struct {
	Patterns []string
	Entries  []IncludeEntry
}

// ConfigTree aggregates the root ssh_config Document and all recursively included Documents.
type ConfigTree struct {
	RootPath           string
	Exists             bool
	Root               *Document
	Files              []*Document
	HasMatchExec       bool
	MatchExecLocations []SourcePos
	Diagnostics        []Diagnostic
}
