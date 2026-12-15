package hosts

import (
	"path"
	"path/filepath"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// FileTree represents the full Include tree starting from a root ssh_config file.
type FileTree struct {
	Exists bool      `json:"exists"`
	Root   *FileNode `json:"root"`
}

// FileNode represents a single configuration file (root or included target) in the tree.
type FileNode struct {
	Path      string        `json:"path"`
	Exists    bool          `json:"exists"`
	Status    string        `json:"status"`
	Hosts     int           `json:"hosts"`
	Empty     bool          `json:"empty"`
	ErrorCode *string       `json:"error_code"`
	Includes  []IncludeNode `json:"includes"`
}

// IncludeNode represents one pattern argument of an Include directive inside a FileNode.
type IncludeNode struct {
	Pattern     string     `json:"pattern"`
	Resolved    string     `json:"resolved"`
	Line        int        `json:"line"`
	Conditional bool       `json:"conditional"`
	Status      string     `json:"status"`
	ErrorCode   *string    `json:"error_code"`
	Files       []FileNode `json:"files"`
}

// BuildFileTree constructs a presentation-independent Include file tree from a loaded ConfigTree.
// All paths in the returned structure are normalized to expanded absolute paths and all slice
// fields are non-nil so JSON output always encodes arrays as [] rather than null.
func BuildFileTree(tree *sc.ConfigTree) *FileTree {
	if tree == nil {
		return &FileTree{
			Exists: false,
			Root: &FileNode{
				Path:     "",
				Exists:   false,
				Status:   string(sc.IncludeNotFound),
				Includes: []IncludeNode{},
			},
		}
	}
	if !tree.Exists || tree.Root == nil {
		return &FileTree{
			Exists: false,
			Root: &FileNode{
				Path:     absCleanPath(tree.RootPath),
				Exists:   false,
				Status:   string(sc.IncludeNotFound),
				Includes: []IncludeNode{},
			},
		}
	}
	root := buildDocumentNode(tree.Root)
	return &FileTree{
		Exists: true,
		Root:   &root,
	}
}

func buildDocumentNode(doc *sc.Document) FileNode {
	node := FileNode{
		Path:     absCleanPath(doc.Path),
		Exists:   true,
		Status:   string(sc.IncludeLoaded),
		Hosts:    countConcreteHosts(doc),
		Empty:    isEmptyDocument(doc),
		Includes: []IncludeNode{},
	}

	for _, sec := range doc.Sections {
		conditional := sec.Kind != sc.SectionGlobal
		for _, n := range sec.Nodes {
			dir, ok := n.(*sc.Directive)
			if !ok || dir.CanonicalKey != "Include" || dir.Include == nil {
				continue
			}
			for _, entry := range dir.Include.Entries {
				var errCode *string
				if entry.Status != sc.IncludeLoaded {
					errCode = optionalErrorCode(entry.ErrorCode)
				}
				incNode := IncludeNode{
					Pattern:     entry.Pattern,
					Resolved:    absCleanPath(entry.Resolved),
					Line:        dir.Position.Line,
					Conditional: conditional,
					Status:      string(entry.Status),
					ErrorCode:   errCode,
					Files:       []FileNode{},
				}
				if len(entry.Targets) > 0 {
					for _, tgt := range entry.Targets {
						if tgt.Status == sc.IncludeLoaded && tgt.Document != nil {
							incNode.Files = append(incNode.Files, buildDocumentNode(tgt.Document))
							continue
						}
						incNode.Files = append(incNode.Files, FileNode{
							Path:      absCleanPath(tgt.Path),
							Exists:    true,
							Status:    string(tgt.Status),
							ErrorCode: optionalErrorCode(tgt.ErrorCode),
							Includes:  []IncludeNode{},
						})
					}
				} else if len(entry.Documents) > 0 {
					for _, childDoc := range entry.Documents {
						if childDoc != nil {
							incNode.Files = append(incNode.Files, buildDocumentNode(childDoc))
						}
					}
				}
				node.Includes = append(node.Includes, incNode)
			}
		}
	}

	return node
}

func countConcreteHosts(doc *sc.Document) int {
	if doc == nil {
		return 0
	}
	count := 0
	for _, sec := range doc.Sections {
		if sec.Kind != sc.SectionHost {
			continue
		}
		seen := make(map[string]bool, len(sec.Patterns))
		for _, p := range sec.Patterns {
			if !p.Negated && !p.HasWildcard && !seen[p.Pattern] {
				seen[p.Pattern] = true
				count++
			}
		}
	}
	return count
}

func isEmptyDocument(doc *sc.Document) bool {
	if doc == nil {
		return false
	}
	for _, sec := range doc.Sections {
		if sec.Kind != sc.SectionGlobal || sec.Header != nil {
			return false
		}
		for _, n := range sec.Nodes {
			if _, ok := n.(*sc.BlankLine); !ok {
				return false
			}
		}
	}
	return true
}

func optionalErrorCode(code sc.ErrorCode) *string {
	if code == "" {
		return nil
	}
	s := string(code)
	return &s
}

func absCleanPath(p string) string {
	if p == "" {
		return ""
	}
	if isWindowsDriveAbs(p) {
		norm := strings.ReplaceAll(p, `\`, `/`)
		cleaned := path.Clean(norm)
		if len(cleaned) == 2 && cleaned[1] == ':' {
			cleaned += "/"
		}
		return strings.ReplaceAll(cleaned, "/", `\`)
	}
	if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, "//") {
		rest := strings.ReplaceAll(p[2:], `\`, `/`)
		return `\\` + strings.ReplaceAll(path.Clean(rest), "/", `\`)
	}
	if strings.HasPrefix(p, "/") {
		return path.Clean(p)
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return filepath.Clean(p)
}

func isWindowsDriveAbs(p string) bool {
	if len(p) < 3 {
		return false
	}
	c := p[0]
	alpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return alpha && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}
