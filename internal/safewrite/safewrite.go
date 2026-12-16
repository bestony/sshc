// Package safewrite provides cross-platform atomic file replacement, symlink-preserving
// canonical path resolution, Unix mode / Windows ACL preservation, private directory and
// file creation, backup-directory safety validation, and unified diff formatting.
package safewrite

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

// Canonical resolves symlinks along path (or along its existing parent chain if path does
// not yet exist) and returns an absolute path suitable for safe target replacement without
// overwriting symlinks themselves.
func Canonical(path string) (string, error) {
	p, err := filepath.EvalSymlinks(path)
	if err == nil {
		return filepath.Abs(p)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	info, lerr := os.Lstat(path)
	if lerr == nil && info.Mode()&os.ModeSymlink == 0 {
		if p, err = filepath.EvalSymlinks(path); err == nil {
			return filepath.Abs(p)
		}
	}
	if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("unresolved path %q", path)
	}
	parent := filepath.Dir(path)
	if parent == path {
		return "", err
	}
	parent, err = Canonical(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

// SamePath reports whether a and b refer to the exact same path.
func SamePath(a, b string) bool {
	r, err := filepath.Rel(a, b)
	return err == nil && r == "."
}

// Under reports whether p is equal to dir or located beneath dir.
func Under(dir, p string) bool {
	r, err := filepath.Rel(dir, p)
	return err == nil && (r == "." || filepath.IsLocal(r))
}

// ValidateBackupDir resolves $XDG_STATE_HOME/sshc/backups (or ~/.local/state/sshc/backups
// uniformly across Windows, macOS, and Linux) and rejects any path located under ~/.ssh
// or any Include directory referenced by tree.
func ValidateBackupDir(tree *sc.ConfigTree, getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	return ValidateBackupDirWithExtra(tree, nil, getenv, userHomeDir)
}

// ValidateBackupDirWithExtra behaves like ValidateBackupDir and additionally rejects any
// backup directory conflicting with extraForbidden. ~/.ssh and all Include directories are
// strictly rejected via Under(dest, dir); non-Include custom root or shared ancestor directories
// (such as $HOME when a custom config lives at ~/work_ssh_config) are rejected via SamePath so
// default ~/.local/state/sshc/backups is not falsely rejected.
func ValidateBackupDirWithExtra(tree *sc.ConfigTree, extraForbidden []string, getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	home, err := userHomeDir()
	if err != nil {
		return "", err
	}
	homeCanon, err := Canonical(home)
	if err != nil {
		return "", err
	}
	base := getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		base = filepath.Join(home, ".local", "state")
	}
	dir, err := Canonical(filepath.Join(base, "sshc", "backups"))
	if err != nil {
		return "", err
	}

	strictForbidden := []string{filepath.Join(home, ".ssh")}
	var rootDirCanon string
	if tree != nil {
		if tree.RootPath != "" {
			if rd, rerr := Canonical(filepath.Dir(tree.RootPath)); rerr == nil {
				rootDirCanon = rd
			}
		}
		for _, d := range tree.Files {
			for _, v := range d.AllDirectives() {
				if v.Include == nil {
					continue
				}
				for _, entry := range v.Include.Entries {
					// A glob may currently have no children. Protect the static directory prefix.
					p := filepath.Dir(entry.Resolved)
					for strings.ContainsAny(p, "*?[") {
						p = filepath.Dir(p)
					}
					strictForbidden = append(strictForbidden, p)
					for _, child := range entry.Documents {
						strictForbidden = append(strictForbidden, filepath.Dir(child.Canonical))
					}
				}
			}
		}
	}

	var sameDirForbidden []string
	if rootDirCanon != "" {
		sameDirForbidden = append(sameDirForbidden, rootDirCanon)
	}
	for _, p := range extraForbidden {
		if p == "" {
			continue
		}
		dest, err := Canonical(p)
		if err != nil {
			return "", err
		}
		if Under(dest, homeCanon) || (rootDirCanon != "" && SamePath(dest, rootDirCanon)) {
			sameDirForbidden = append(sameDirForbidden, dest)
		} else {
			strictForbidden = append(strictForbidden, dest)
		}
	}

	for _, p := range strictForbidden {
		dest, err := Canonical(p)
		if err != nil {
			return "", err
		}
		if Under(dest, dir) {
			return "", fmt.Errorf("backup path overlaps SSH configuration: %s", dir)
		}
	}
	for _, dest := range sameDirForbidden {
		if SamePath(dest, dir) {
			return "", fmt.Errorf("backup path overlaps SSH configuration: %s", dir)
		}
	}
	return dir, nil
}

// EnsurePrivateDir creates any missing parent directories and secures dir with private
// user-only permissions (0700 on Unix, protected current-user DACL on Windows).
func EnsurePrivateDir(dir string) error {
	parent := filepath.Dir(dir)
	if parent != "" && parent != dir {
		if err := os.MkdirAll(parent, 0700); err != nil {
			return err
		}
	}
	return PrivateDir(dir)
}

// Stage writes data into a dot-prefixed temporary file (.sshc-*) inside dir, preserves
// permissions/ACLs from info/source when info is non-nil (or applies private user-only
// permissions when info is nil and privateNew is true), syncs to disk, and closes it.
func Stage(dir string, data []byte, info os.FileInfo, source string) (name string, err error) {
	return stageFile(dir, data, info, source, false)
}

// StagePrivate writes data into a dot-prefixed temporary file (.sshc-*) inside dir with
// private user-only permissions (0600 on Unix, protected current-user DACL on Windows),
// syncs to disk, and closes it.
func StagePrivate(dir string, data []byte) (name string, err error) {
	return stageFile(dir, data, nil, "", true)
}

func stageFile(dir string, data []byte, info os.FileInfo, source string, privateNew bool) (name string, err error) {
	f, err := os.CreateTemp(dir, ".sshc-")
	if err != nil {
		return "", err
	}
	name = f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(name)
		}
	}()
	if info != nil {
		err = Preserve(f, info, source)
	} else if privateNew {
		err = PrivateFileHandle(f)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	return name, err
}

// UnifiedDiff emits a minimal unified diff hunk between before and after for path.
// It returns an empty string when there is no effective change.
func UnifiedDiff(path string, before, after []byte, existed, del bool) string {
	if bytes.Equal(before, after) && existed != del {
		return ""
	}
	split := func(b []byte) []string {
		if len(b) == 0 {
			return nil
		}
		s := strings.SplitAfter(string(b), "\n")
		if s[len(s)-1] == "" {
			s = s[:len(s)-1]
		}
		return s
	}
	a, b := split(before), split(after)
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	a = a[i:]
	b = b[i:]
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a = a[:len(a)-1]
		b = b[:len(b)-1]
	}
	span := func(n int) string {
		if n == 0 {
			return fmt.Sprintf("%d,0", i)
		}
		if n == 1 {
			return strconv.Itoa(i + 1)
		}
		return fmt.Sprintf("%d,%d", i+1, n)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s (after)\n@@ -%s +%s @@\n", path, path, span(len(a)), span(len(b)))
	emit := func(sign string, items []string) {
		for _, s := range items {
			out.WriteString(sign + s)
			if !strings.HasSuffix(s, "\n") {
				out.WriteString("\n\\ No newline at end of file\n")
			}
		}
	}
	emit("-", a)
	emit("+", b)
	return out.String()
}
