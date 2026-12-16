package knownhosts

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	"github.com/bestony/sshc/internal/settings"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

func effectiveBackupKeep(keep int) int {
	if keep < settings.MinBackupCount || keep > settings.MaxBackupCount {
		return settings.DefaultBackupCount
	}
	return keep
}

// FileEdit describes a planned lossless mutation of a single user known_hosts file.
type FileEdit struct {
	File        string
	Canonical   string
	Before      []byte
	After       []byte
	Existed     bool
	Removed     int
	Added       int
	Skipped     int
	Replaced    int
	Info        os.FileInfo
	Permissions string
}

// Changed reports whether this file edit modifies bytes or creates a file.
func (e *FileEdit) Changed() bool {
	if e == nil {
		return false
	}
	return !bytes.Equal(e.Before, e.After) || (!e.Existed && len(e.After) > 0)
}

// EditPlan coordinates lossless preview, concurrency checking, backup isolation, and
// atomic commit across one or more user known_hosts files.
type EditPlan struct {
	Command     string
	Alias       string
	Target      string
	Hashed      bool
	Edits       []*FileEdit
	Warnings    []Warning
	Tree        *sc.ConfigTree
	Getenv      func(string) string
	UserHomeDir func() (string, error)
	BackupKeep  int
}

// CommitResult summarizes the outcome of EditPlan.Commit.
type CommitResult struct {
	Changed bool
	Files   []string
	Backups []string
	Backup  string
}

// Changed reports whether any file in the plan has effective changes.
func (p *EditPlan) Changed() bool {
	if p == nil {
		return false
	}
	for _, e := range p.Edits {
		if e.Changed() {
			return true
		}
	}
	return false
}

// Totals aggregates removed, added, skipped, and replaced entry counts across all edits.
func (p *EditPlan) Totals() (removed, added, skipped, replaced int) {
	if p == nil {
		return 0, 0, 0, 0
	}
	for _, e := range p.Edits {
		removed += e.Removed
		added += e.Added
		skipped += e.Skipped
		replaced += e.Replaced
	}
	return removed, added, skipped, replaced
}

// Diff returns the combined unified diff across all modified files.
func (p *EditPlan) Diff() string {
	if p == nil {
		return ""
	}
	var b strings.Builder
	for _, e := range p.Edits {
		if d := safewrite.UnifiedDiff(e.File, e.Before, e.After, e.Existed, false); d != "" {
			b.WriteString(d)
		}
	}
	return b.String()
}

// Capture records canonical paths, file stats, and permission/ACL snapshots before preview
// or interactive confirmation so Commit can detect external concurrent modifications.
func (p *EditPlan) Capture() error {
	if p == nil {
		return nil
	}
	for _, e := range p.Edits {
		dest, err := safewrite.Canonical(e.File)
		if err != nil {
			return classifyReadErr(e.File, err)
		}
		if e.Canonical != "" && !safewrite.SamePath(dest, e.Canonical) {
			return &Error{Code: "concurrent_modification", Detail: e.File}
		}
		e.Canonical = dest
		if e.Existed {
			e.Permissions, err = safewrite.Permissions(dest)
			if err != nil {
				return classifyReadErr(e.File, err)
			}
			e.Info, err = os.Stat(dest)
			if err != nil {
				return classifyReadErr(e.File, err)
			}
		}
		if err := checkFileEdit(e, false); err != nil {
			return err
		}
	}
	return nil
}

func readFileMaybe(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, err == nil, err
}

func checkFileEdit(e *FileEdit, writing bool) error {
	ioErr := classifyReadErr
	if writing {
		ioErr = classifyWriteErr
	}
	dest, err := safewrite.Canonical(e.File)
	if err != nil {
		return ioErr(e.File, err)
	}
	if e.Canonical != "" && !safewrite.SamePath(dest, e.Canonical) {
		return &Error{Code: "concurrent_modification", Detail: e.File}
	}
	data, exists, err := readFileMaybe(dest)
	if err != nil {
		return ioErr(e.File, err)
	}
	if exists != e.Existed || !bytes.Equal(data, e.Before) {
		return &Error{Code: "concurrent_modification", Detail: e.File}
	}
	if e.Existed && e.Info != nil {
		perm, err := safewrite.Permissions(dest)
		if err != nil || perm != e.Permissions {
			return &Error{Code: "concurrent_modification", Detail: e.File}
		}
		info, err := os.Stat(dest)
		if err != nil || !os.SameFile(info, e.Info) || info.Mode() != e.Info.Mode() {
			return &Error{Code: "concurrent_modification", Detail: e.File}
		}
	}
	return nil
}

// Commit atomically applies all changed FileEdits after verifying no concurrent modifications
// occurred and saving backups strictly under $XDG_STATE_HOME/sshc/backups/known_hosts/.
func (p *EditPlan) Commit() (*CommitResult, error) {
	res := &CommitResult{Files: []string{}, Backups: []string{}}
	if p == nil || !p.Changed() {
		return res, nil
	}

	backupBase, err := safewrite.ValidateBackupDir(p.Tree, p.Getenv, p.UserHomeDir)
	if err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	khBackupDir := filepath.Join(backupBase, "known_hosts")
	if err := safewrite.EnsurePrivateDir(khBackupDir); err != nil {
		return nil, classifyWriteErr(khBackupDir, err)
	}

	lock, err := os.OpenFile(filepath.Join(khBackupDir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, classifyWriteErr(khBackupDir, err)
	}
	defer lock.Close()
	if err := safewrite.LockFile(lock); err != nil {
		return nil, classifyWriteErr(khBackupDir, err)
	}

	// Verify all edits before mutating anything.
	for _, e := range p.Edits {
		if !e.Changed() {
			continue
		}
		if err := checkFileEdit(e, true); err != nil {
			return nil, err
		}
	}

	for _, e := range p.Edits {
		if !e.Changed() {
			continue
		}
		dest, err := safewrite.Canonical(e.File)
		if err != nil {
			return nil, classifyWriteErr(e.File, err)
		}
		parentDir := filepath.Dir(dest)
		if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
			if err := safewrite.EnsurePrivateDir(parentDir); err != nil {
				return nil, classifyWriteErr(parentDir, err)
			}
		}

		var backupPath string
		if e.Existed {
			backupPath, err = saveKnownHostsBackup(khBackupDir, dest, e.Before, effectiveBackupKeep(p.BackupKeep))
			if err != nil {
				return nil, classifyWriteErr(khBackupDir, err)
			}
		}

		var temp string
		if e.Existed {
			temp, err = safewrite.Stage(parentDir, e.After, e.Info, dest)
		} else {
			temp, err = safewrite.StagePrivate(parentDir, e.After)
		}
		if err != nil {
			return nil, classifyWriteErr(e.File, err)
		}
		cleanupTemp := true
		defer func(path string, active *bool) {
			if *active {
				_ = os.Remove(path)
			}
		}(temp, &cleanupTemp)

		if err := checkFileEdit(e, true); err != nil {
			return nil, err
		}
		if err := safewrite.ReplaceFile(temp, dest, e.Existed); err != nil {
			return nil, classifyWriteErr(e.File, err)
		}
		cleanupTemp = false
		_ = safewrite.SyncDir(parentDir)

		res.Changed = true
		res.Files = append(res.Files, e.File)
		if backupPath != "" {
			res.Backups = append(res.Backups, backupPath)
			if res.Backup == "" {
				res.Backup = backupPath
			}
		}
	}

	return res, nil
}

func sanitizeBackupPrefix(absPath string) string {
	cleaned := filepath.ToSlash(filepath.Clean(absPath))
	cleaned = strings.TrimLeft(cleaned, "/")
	var b strings.Builder
	for _, r := range cleaned {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "known_hosts"
	}
	return b.String()
}

func saveKnownHostsBackup(backupDir, dest string, data []byte, keep int) (string, error) {
	prefix := sanitizeBackupPrefix(dest) + "."
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	finalPath := filepath.Join(backupDir, prefix+stamp)

	temp, err := safewrite.StagePrivate(backupDir, data)
	if err != nil {
		return "", err
	}
	if err := safewrite.ReplaceFile(temp, finalPath, false); err != nil {
		_ = os.Remove(temp)
		return "", err
	}
	_ = safewrite.SyncDir(backupDir)
	pruneKnownHostsBackups(backupDir, prefix, keep)
	return finalPath, nil
}

func pruneKnownHostsBackups(backupDir, prefix string, keep int) {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) {
			names = append(names, entry.Name())
		}
	}
	if len(names) <= keep {
		return
	}
	sort.Strings(names)
	for _, old := range names[:len(names)-keep] {
		_ = os.Remove(filepath.Join(backupDir, old))
	}
}
