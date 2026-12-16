package safewrite

import (
	"io/fs"
	"path/filepath"
	"strings"
)

// PermissionKind identifies whether an audited SSH path is a configuration file or directory.
type PermissionKind string

const (
	PermKindFile PermissionKind = "file"
	PermKindDir  PermissionKind = "dir"
)

// PermissionIssue describes an overly permissive SSH configuration file or directory
// discovered by a strictly read-only permission audit.
type PermissionIssue struct {
	Path     string
	Target   string
	Kind     PermissionKind
	Mode     fs.FileMode
	BadOwner bool
	FixCmd   string
}

// AuditSSHPermissions performs a strictly read-only audit of sshDir (if present) and
// configPath (if present), following symlinks and never creating or modifying any files,
// directories, permissions, or ACLs.
func AuditSSHPermissions(configPath, sshDir, homeDir string) []PermissionIssue {
	var files []string
	if configPath != "" {
		files = []string{configPath}
	}
	return AuditSSHPaths(sshDir, files, homeDir)
}

// AuditSSHPaths performs a strictly read-only audit of sshDir (if present) and all
// given SSH configuration files (such as root config and recursively Included files),
// following symlinks to their real targets and deduplicating by canonical target path.
func AuditSSHPaths(sshDir string, files []string, homeDir string) []PermissionIssue {
	var issues []PermissionIssue
	seen := make(map[string]bool)
	check := func(p string, wantDir bool) {
		if p == "" {
			return
		}
		if issue, ok := auditPathPermission(p, wantDir, homeDir, seen); ok {
			issues = append(issues, issue)
		}
	}
	check(sshDir, true)
	for _, f := range files {
		check(f, false)
	}
	return issues
}

func shortenHomeUnix(p, homeDir string) (string, bool) {
	if p == "" || homeDir == "" {
		return "", false
	}
	rel, err := filepath.Rel(homeDir, p)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		if rel == "." {
			return "~", true
		}
		return "~/" + filepath.ToSlash(rel), true
	}
	if resolvedHome, err := filepath.EvalSymlinks(homeDir); err == nil && resolvedHome != "" && resolvedHome != homeDir {
		rel, err := filepath.Rel(resolvedHome, p)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return "~", true
			}
			return "~/" + filepath.ToSlash(rel), true
		}
	}
	return "", false
}

func formatUnixFixPath(p, homeDir string) string {
	if short, ok := shortenHomeUnix(p, homeDir); ok && isSafeUnquotedUnixPath(short) {
		return short
	}
	if isSafeUnquotedUnixPath(p) {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func isSafeUnquotedUnixPath(p string) bool {
	if p == "" {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '/', '.', '_', '-', '~', '@', '+', ':':
			continue
		default:
			return false
		}
	}
	return true
}
