package settings

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
)

// Snapshot captures the read-only pre-edit state of config.toml for concurrency detection
// and symlink/permission preservation.
type Snapshot struct {
	Path        string // Expanded absolute path to config.toml
	Canonical   string // Symlink-resolved physical target path
	Existed     bool
	Raw         []byte
	Info        os.FileInfo
	Permissions string
}

// OverrideInfo describes a higher-priority CLI flag or environment variable that still
// determines the effective value of a setting after updating config.toml.
type OverrideInfo struct {
	Key        string
	Value      any
	Source     string     // e.g., "--color", "--lang", "NO_COLOR", "CLICOLOR_FORCE", "FORCE_COLOR", "SSHC_DEPRECATED", "SSHC_COMPAT", "SSHC_SECRET_STORE", "SSHC_LANG"
	SourceType SourceType // SourceFlag or SourceEnv
}

// Plan represents a validated, in-memory lossless edit to config.toml with zero disk side effects
// until Commit is called. It is decoupled from CLI presentation so GUI callers can reuse it directly.
type Plan struct {
	Action      string // "set" or "unset"
	Key         string
	Old         any
	New         any
	Snapshot    *Snapshot
	After       []byte
	Changed     bool
	Override    *OverrideInfo
	getenv      func(string) string
	userHomeDir func() (string, error)
}

// CommitResult summarizes the outcome of Plan.Commit.
type CommitResult struct {
	Changed bool
	Backup  string // Absolute path to the pre-edit backup file, or "" if no prior file existed / !Changed
}

// PlanSet validates key and rawValue strictly against the active key registry, reads config.toml
// strictly read-only, and prepares an in-memory lossless edit plan without writing to disk.
func PlanSet(
	key, rawValue string,
	getenv func(string) string,
	userHomeDir func() (string, error),
	cli CLIOverrides,
) (*Plan, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	desc, ok := LookupDescriptor(key)
	if !ok {
		return nil, &Error{
			Code:    "invalid_value",
			Key:     key,
			Allowed: ActiveKeys(),
			Detail:  fmt.Sprintf("unknown setting key %q", key),
		}
	}
	parsedVal, ok := desc.ParseCLI(rawValue)
	if !ok {
		return nil, &Error{
			Code:    "invalid_value",
			Key:     desc.Key,
			Value:   rawValue,
			Allowed: desc.Allowed,
			Detail:  fmt.Sprintf("invalid value %q for %q", rawValue, desc.Key),
		}
	}

	snap, err := captureSnapshot(getenv, userHomeDir)
	if err != nil {
		return nil, err
	}

	outcome, err := editTopLevelTOML(snap.Raw, snap.Existed, snap.Path, desc, false, parsedVal)
	if err != nil {
		return nil, err
	}

	override := detectOverride(snap.Path, true, outcome.After, desc.Key, getenv, userHomeDir, cli)
	return &Plan{
		Action:      "set",
		Key:         desc.Key,
		Old:         outcome.Old,
		New:         parsedVal,
		Snapshot:    snap,
		After:       outcome.After,
		Changed:     outcome.Changed,
		Override:    override,
		getenv:      getenv,
		userHomeDir: userHomeDir,
	}, nil
}

// PlanUnset validates key strictly against the active key registry, reads config.toml strictly
// read-only, and prepares an in-memory lossless removal plan without writing to disk.
func PlanUnset(
	key string,
	getenv func(string) string,
	userHomeDir func() (string, error),
	cli CLIOverrides,
) (*Plan, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	desc, ok := LookupDescriptor(key)
	if !ok {
		return nil, &Error{
			Code:    "invalid_value",
			Key:     key,
			Allowed: ActiveKeys(),
			Detail:  fmt.Sprintf("unknown setting key %q", key),
		}
	}

	snap, err := captureSnapshot(getenv, userHomeDir)
	if err != nil {
		return nil, err
	}

	outcome, err := editTopLevelTOML(snap.Raw, snap.Existed, snap.Path, desc, true, nil)
	if err != nil {
		return nil, err
	}

	override := detectOverride(snap.Path, snap.Existed, outcome.After, desc.Key, getenv, userHomeDir, cli)
	return &Plan{
		Action:      "unset",
		Key:         desc.Key,
		Old:         outcome.Old,
		New:         nil,
		Snapshot:    snap,
		After:       outcome.After,
		Changed:     outcome.Changed,
		Override:    override,
		getenv:      getenv,
		userHomeDir: userHomeDir,
	}, nil
}

// Diff returns a unified diff between the pre-edit snapshot and the planned file bytes.
func (p *Plan) Diff() string {
	if p == nil || p.Snapshot == nil || !p.Changed {
		return ""
	}
	return safewrite.UnifiedDiff(p.Snapshot.Path, p.Snapshot.Raw, p.After, p.Snapshot.Existed, false)
}

// Commit safely writes the planned config.toml to disk:
//   - No-op plans perform zero writes and create no directories, locks, or backups.
//   - Existing files are backed up verbatim under $XDG_STATE_HOME/sshc/backups/settings/.
//   - Target directories and newly created files enforce private permissions (0700 / 0600 on Unix,
//     protected current-user DACL on Windows); existing files preserve symlinks and permissions/ACLs.
//   - External concurrent modifications between snapshot capture and replacement fail with
//     concurrent_modification without overwriting external changes.
func (p *Plan) Commit() (CommitResult, error) {
	if p == nil || p.Snapshot == nil || !p.Changed {
		return CommitResult{Changed: false}, nil
	}

	if err := p.check(); err != nil {
		return CommitResult{}, err
	}

	backupBase, err := safewrite.ValidateBackupDirWithExtra(
		nil,
		[]string{filepath.Dir(p.Snapshot.Canonical)},
		p.getenv,
		p.userHomeDir,
	)
	if err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: p.Snapshot.Path, Detail: err.Error(), Err: err}
	}
	settingsBackupDir := filepath.Join(backupBase, "settings")
	if err := safewrite.EnsurePrivateDir(settingsBackupDir); err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: settingsBackupDir, Detail: err.Error(), Err: err}
	}

	lockPath := filepath.Join(settingsBackupDir, ".lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: lockPath, Detail: err.Error(), Err: err}
	}
	defer lock.Close()
	if err := safewrite.LockFile(lock); err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: lockPath, Detail: err.Error(), Err: err}
	}

	if err := p.check(); err != nil {
		return CommitResult{}, err
	}

	dest, err := safewrite.Canonical(p.Snapshot.Path)
	if err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: p.Snapshot.Path, Detail: err.Error(), Err: err}
	}
	parentDir := filepath.Dir(dest)
	if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
		if err := safewrite.EnsurePrivateDir(parentDir); err != nil {
			return CommitResult{}, &Error{Code: "write_failed", Path: parentDir, Detail: err.Error(), Err: err}
		}
	} else if statErr != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: parentDir, Detail: statErr.Error(), Err: statErr}
	}

	// Stage the new target file first so any staging/permission-preservation failure
	// happens before creating a backup or touching the live config.toml.
	var temp string
	if p.Snapshot.Existed {
		temp, err = safewrite.Stage(parentDir, p.After, p.Snapshot.Info, dest)
	} else {
		temp, err = safewrite.StagePrivate(parentDir, p.After)
	}
	if err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: p.Snapshot.Path, Detail: err.Error(), Err: err}
	}
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			_ = os.Remove(temp)
		}
	}()

	if err := p.check(); err != nil {
		return CommitResult{}, err
	}

	var backupPath string
	if p.Snapshot.Existed {
		keep := effectiveBackupCountFromBytes(p.Snapshot.Path, p.After, p.getenv)
		backupPath, err = saveSettingsBackup(settingsBackupDir, p.Snapshot.Raw, keep)
		if err != nil {
			return CommitResult{}, &Error{Code: "write_failed", Path: settingsBackupDir, Detail: err.Error(), Err: err}
		}
	}

	if err := safewrite.ReplaceFile(temp, dest, p.Snapshot.Existed); err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: p.Snapshot.Path, Detail: err.Error(), Err: err}
	}
	cleanupTemp = false
	if err := safewrite.SyncDir(parentDir); err != nil {
		return CommitResult{}, &Error{Code: "write_failed", Path: parentDir, Detail: err.Error(), Err: err}
	}

	return CommitResult{
		Changed: true,
		Backup:  backupPath,
	}, nil
}

func captureSnapshot(getenv func(string) string, userHomeDir func() (string, error)) (*Snapshot, error) {
	path, err := ConfigPath(getenv, userHomeDir)
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, &Error{Code: "read_failed", Path: path, Detail: err.Error(), Err: err}
	}

	// Explicitly detect dangling symlinks before Canonical resolution.
	if linfo, lerr := os.Lstat(abs); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if _, serr := os.Stat(abs); errors.Is(serr, os.ErrNotExist) {
			return nil, &Error{
				Code:   "read_failed",
				Path:   abs,
				Detail: fmt.Sprintf("dangling symlink %q", abs),
				Err:    serr,
			}
		}
	}

	dest, err := safewrite.Canonical(abs)
	if err != nil {
		return nil, &Error{
			Code:   "read_failed",
			Path:   abs,
			Detail: fmt.Sprintf("unable to resolve %q: %v", abs, err),
			Err:    err,
		}
	}

	snap := &Snapshot{
		Path:      abs,
		Canonical: dest,
	}

	info, err := os.Stat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return snap, nil
		}
		return nil, &Error{
			Code:   "read_failed",
			Path:   abs,
			Detail: fmt.Sprintf("unable to stat %q: %v", abs, err),
			Err:    err,
		}
	}
	if info.IsDir() {
		return nil, &Error{
			Code:   "read_failed",
			Path:   abs,
			Detail: fmt.Sprintf("%q is a directory", abs),
		}
	}

	raw, err := os.ReadFile(dest)
	if err != nil {
		return nil, &Error{
			Code:   "read_failed",
			Path:   abs,
			Detail: fmt.Sprintf("unable to read %q: %v", abs, err),
			Err:    err,
		}
	}
	perms, err := safewrite.Permissions(dest)
	if err != nil {
		return nil, &Error{
			Code:   "read_failed",
			Path:   abs,
			Detail: fmt.Sprintf("unable to read permissions for %q: %v", abs, err),
			Err:    err,
		}
	}

	snap.Existed = true
	snap.Raw = raw
	snap.Info = info
	snap.Permissions = perms
	return snap, nil
}

func (p *Plan) check() error {
	dest, err := safewrite.Canonical(p.Snapshot.Path)
	if err != nil {
		return &Error{Code: "concurrent_modification", Path: p.Snapshot.Path, Detail: p.Snapshot.Path, Err: err}
	}
	if p.Snapshot.Canonical != "" && !safewrite.SamePath(dest, p.Snapshot.Canonical) {
		return &Error{Code: "concurrent_modification", Path: p.Snapshot.Path, Detail: p.Snapshot.Path}
	}

	cur, err := os.ReadFile(dest)
	exists := true
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			exists = false
			cur = nil
		} else {
			return &Error{Code: "write_failed", Path: p.Snapshot.Path, Detail: err.Error(), Err: err}
		}
	}
	if exists != p.Snapshot.Existed || !bytes.Equal(cur, p.Snapshot.Raw) {
		return &Error{Code: "concurrent_modification", Path: p.Snapshot.Path, Detail: p.Snapshot.Path}
	}
	if p.Snapshot.Existed {
		perms, err := safewrite.Permissions(dest)
		if err != nil || perms != p.Snapshot.Permissions {
			return &Error{Code: "concurrent_modification", Path: p.Snapshot.Path, Detail: p.Snapshot.Path}
		}
		info, err := os.Stat(dest)
		if err != nil || !os.SameFile(info, p.Snapshot.Info) || info.Mode() != p.Snapshot.Info.Mode() {
			return &Error{Code: "concurrent_modification", Path: p.Snapshot.Path, Detail: p.Snapshot.Path}
		}
	}
	return nil
}

func detectOverride(
	displayPath string,
	afterExists bool,
	afterBytes []byte,
	key string,
	getenv func(string) string,
	userHomeDir func() (string, error),
	cli CLIOverrides,
) *OverrideInfo {
	res := resolveFromBytes(displayPath, afterExists, afterBytes, nil, getenv, resolveHomeDir(userHomeDir), cli)
	for _, it := range res.Items {
		if it.Key != key {
			continue
		}
		if it.SourceType == SourceFlag || it.SourceType == SourceEnv {
			return &OverrideInfo{
				Key:        it.Key,
				Value:      it.Value,
				Source:     it.Source,
				SourceType: it.SourceType,
			}
		}
		return nil
	}
	return nil
}

func effectiveBackupCountFromBytes(displayPath string, after []byte, getenv func(string) string) int {
	res := resolveFromBytes(displayPath, true, after, nil, getenv, "", CLIOverrides{})
	if res.Settings.Backup < MinBackupCount || res.Settings.Backup > MaxBackupCount {
		return DefaultBackupCount
	}
	return res.Settings.Backup
}

func saveSettingsBackup(backupDir string, data []byte, keep int) (string, error) {
	if keep < MinBackupCount || keep > MaxBackupCount {
		keep = DefaultBackupCount
	}
	const prefix = "config.toml."
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	finalPath := filepath.Join(backupDir, prefix+stamp)
	for suffix := 1; ; suffix++ {
		if _, err := os.Lstat(finalPath); errors.Is(err, os.ErrNotExist) {
			break
		}
		finalPath = filepath.Join(backupDir, fmt.Sprintf("%s%s-%d", prefix, stamp, suffix))
	}

	temp, err := safewrite.StagePrivate(backupDir, data)
	if err != nil {
		return "", err
	}
	if err := safewrite.ReplaceFile(temp, finalPath, false); err != nil {
		_ = os.Remove(temp)
		return "", err
	}
	if err := safewrite.SyncDir(backupDir); err != nil {
		return "", err
	}
	pruneSettingsBackups(backupDir, prefix, keep)
	return finalPath, nil
}

func pruneSettingsBackups(backupDir, prefix string, keep int) {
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
