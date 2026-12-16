package hosts

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

const maxBackupSeq = 9999999999999999

// BackupOptions configures environment, clock, and post-write verification for backup operations.
// Zero values default to os.Getenv, os.UserHomeDir, time.Now, and enabled post-write verification.
type BackupOptions struct {
	Getenv      func(string) string
	UserHomeDir func() (string, error)
	Now         func() time.Time
	Verify      VerifyOptions
	BackupKeep  int
	RootConfig  string
}

func (o BackupOptions) getenv() func(string) string {
	if o.Getenv != nil {
		return o.Getenv
	}
	return os.Getenv
}

func (o BackupOptions) userHomeDir() func() (string, error) {
	if o.UserHomeDir != nil {
		return o.UserHomeDir
	}
	return os.UserHomeDir
}

func (o BackupOptions) now() func() time.Time {
	if o.Now != nil {
		return o.Now
	}
	return time.Now
}

// BackupSummary describes a single committed SSH config backup snapshot.
type BackupSummary struct {
	ID        string
	Seq       int
	CreatedAt time.Time
	Size      int64
	Existed   bool
	File      string
	Canonical string
	Command   string
	Alias     string
}

// BackupListResult is the read-only listing returned by ListBackups.
type BackupListResult struct {
	Dir     string
	File    string
	Backups []BackupSummary
}

// BackupShowResult is the read-only inspection and diff returned by ShowBackup.
type BackupShowResult struct {
	Summary       BackupSummary
	CurrentExists bool
	Identical     bool
	Diff          string
}

// BackupRestoreResult summarizes the outcome of BackupRestorePlan.Commit.
type BackupRestoreResult struct {
	Changed        bool
	BackupPath     string
	BackupID       string
	VerifyWarnings []VerifyWarning
}

// BackupRestorePlan captures the pre-restore state of a target file so callers can
// preview diffs, request interactive confirmation, and commit atomically with
// concurrent-modification protection.
type BackupRestorePlan struct {
	summary BackupSummary
	plan    *Plan
}

// Summary returns metadata for the backup snapshot to be restored.
func (p *BackupRestorePlan) Summary() BackupSummary {
	if p == nil {
		return BackupSummary{}
	}
	return p.summary
}

// Changed reports whether restoring this backup would modify or create/delete the target file.
func (p *BackupRestorePlan) Changed() bool {
	if p == nil || p.plan == nil {
		return false
	}
	return !(bytes.Equal(p.plan.Before, p.plan.After) && p.plan.Existed != p.plan.Delete)
}

// Diff returns the unified diff from the current target file to the backup snapshot.
func (p *BackupRestorePlan) Diff() string {
	if p == nil || p.plan == nil {
		return ""
	}
	return p.plan.Diff()
}

// Commit backs up the current target file onto the undo stack, atomically restores the
// backup snapshot, and prunes per-file history to the 10 most recent entries.
func (p *BackupRestorePlan) Commit() (BackupRestoreResult, error) {
	if p == nil || p.plan == nil || !p.Changed() {
		return BackupRestoreResult{Changed: false}, nil
	}
	backupPath, err := p.plan.Commit()
	if err != nil {
		return BackupRestoreResult{}, err
	}
	if backupPath == "" {
		return BackupRestoreResult{Changed: false}, nil
	}
	base := filepath.Base(backupPath)
	rawID := strings.TrimSuffix(strings.TrimSuffix(base, ".json"), ".pending")
	_, canonID, _, parseErr := ParseBackupID(rawID)
	if parseErr != nil {
		canonID = rawID
	}
	return BackupRestoreResult{
		Changed:        true,
		BackupPath:     backupPath,
		BackupID:       canonID,
		VerifyWarnings: p.plan.VerifyWarnings,
	}, nil
}

// ParseBackupID parses a positive decimal backup ID (accepting optional leading zeros)
// and returns its numeric sequence, canonical decimal string, and 16-digit filename key.
func ParseBackupID(raw string) (seq int, canonicalID string, fileID string, err error) {
	if raw == "" {
		return 0, "", "", &Error{Code: "invalid_value", Detail: raw}
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, "", "", &Error{Code: "invalid_value", Detail: raw}
		}
	}
	val, parseErr := strconv.ParseInt(raw, 10, 64)
	if parseErr != nil || val <= 0 || val > maxBackupSeq || val > int64(math.MaxInt) {
		return 0, "", "", &Error{Code: "invalid_value", Detail: raw}
	}
	return int(val), strconv.FormatInt(val, 10), fmt.Sprintf("%016d", val), nil
}

func resolveBackupDirReadOnly(opts BackupOptions) (string, error) {
	getenv := opts.getenv()
	userHomeDir := opts.userHomeDir()
	base := getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		home, err := userHomeDir()
		if err != nil {
			return "", &Error{Code: "read_failed", Detail: err.Error()}
		}
		base = filepath.Join(home, ".local", "state")
	}
	dir, err := safewrite.Canonical(filepath.Join(base, "sshc", "backups"))
	if err != nil {
		return "", &Error{Code: "read_failed", Detail: err.Error()}
	}
	return dir, nil
}

func expandUserPath(raw string, userHomeDir func() (string, error)) (string, error) {
	if raw == "~" || strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		home, err := userHomeDir()
		if err != nil {
			return "", &Error{Code: "read_failed", Detail: err.Error()}
		}
		if raw == "~" {
			return home, nil
		}
		rest := filepath.FromSlash(strings.ReplaceAll(raw[2:], `\`, "/"))
		return filepath.Join(home, rest), nil
	}
	return raw, nil
}

func resolveFilterPath(raw string, userHomeDir func() (string, error)) (absPath, canonPath string, err error) {
	if strings.TrimSpace(raw) == "" {
		return "", "", &Error{Code: "invalid_value", Detail: raw}
	}
	expanded, err := expandUserPath(raw, userHomeDir)
	if err != nil {
		return "", "", err
	}
	absPath, err = filepath.Abs(expanded)
	if err != nil {
		return "", "", &Error{Code: "read_failed", Detail: err.Error()}
	}
	canonPath, err = safewrite.Canonical(absPath)
	if err != nil {
		canonPath = absPath
	}
	return absPath, canonPath, nil
}

func sameTargetFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if canonicalFileKey(a) == canonicalFileKey(b) {
		return true
	}
	return safewrite.SamePath(a, b)
}

func matchesFilterFile(rec record, filterAbs, filterCanon string) bool {
	candidates := []string{rec.Canonical, rec.File}
	if rec.File != "" {
		if c, err := safewrite.Canonical(rec.File); err == nil && c != "" {
			candidates = append(candidates, c)
		}
	}
	for _, cand := range candidates {
		if sameTargetFile(cand, filterCanon) || sameTargetFile(cand, filterAbs) {
			return true
		}
	}
	return false
}

func recordCreatedAt(rec record, modTime time.Time) time.Time {
	if rec.CreatedAt != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, rec.CreatedAt); err == nil {
			return parsed.UTC()
		}
	}
	return modTime.UTC()
}

func makeBackupSummary(fileID string, rec record, modTime time.Time) (BackupSummary, error) {
	seq, canonID, _, err := ParseBackupID(fileID)
	if err != nil {
		return BackupSummary{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("invalid backup ID %q", fileID)}
	}
	var size int64
	if rec.BeforeExists {
		size = int64(len(rec.Before))
	}
	return BackupSummary{
		ID:        canonID,
		Seq:       seq,
		CreatedAt: recordCreatedAt(rec, modTime),
		Size:      size,
		Existed:   rec.BeforeExists,
		File:      rec.File,
		Canonical: rec.Canonical,
		Command:   rec.Command,
		Alias:     rec.Alias,
	}, nil
}

func openHistoryReadOnly(dir string) (*history, error) {
	h, err := openHistory(dir, false)
	if err != nil {
		var he *Error
		if errors.As(err, &he) {
			return nil, he
		}
		return nil, &Error{Code: "read_failed", Detail: err.Error()}
	}
	return h, nil
}

func readTargetState(filePath string) (dest string, data []byte, exists bool, err error) {
	if linfo, lerr := os.Lstat(filePath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if _, serr := os.Stat(filePath); errors.Is(serr, os.ErrNotExist) {
			return "", nil, false, &Error{Code: "read_failed", Detail: fmt.Sprintf("dangling symlink %q", filePath)}
		}
	}
	dest, err = safewrite.Canonical(filePath)
	if err != nil {
		return "", nil, false, &Error{Code: "read_failed", Detail: err.Error()}
	}
	info, err := os.Stat(dest)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return dest, nil, false, nil
		}
		return "", nil, false, &Error{Code: "read_failed", Detail: err.Error()}
	}
	if info.IsDir() {
		return "", nil, false, &Error{Code: "read_failed", Detail: fmt.Sprintf("%q is a directory", filePath)}
	}
	data, err = os.ReadFile(dest)
	if err != nil {
		return "", nil, false, &Error{Code: "read_failed", Detail: err.Error()}
	}
	return dest, data, true, nil
}

// ListBackups reads committed SSH configuration backup records from
// $XDG_STATE_HOME/sshc/backups strictly read-only, sorted newest-first by stable ID.
// When filterFile is non-empty, only backups targeting that file are returned.
func ListBackups(filterFile string, opts BackupOptions) (*BackupListResult, error) {
	var (
		filterAbs   string
		filterCanon string
	)
	if filterFile != "" {
		var err error
		filterAbs, filterCanon, err = resolveFilterPath(filterFile, opts.userHomeDir())
		if err != nil {
			return nil, err
		}
	}
	dir, err := resolveBackupDirReadOnly(opts)
	if err != nil {
		return nil, err
	}
	h, err := openHistoryReadOnly(dir)
	if err != nil {
		return nil, err
	}
	backups := make([]BackupSummary, 0, len(h.records))
	for fileID, rec := range h.records {
		if filterAbs != "" && !matchesFilterFile(rec, filterAbs, filterCanon) {
			continue
		}
		summary, err := makeBackupSummary(fileID, rec, h.modTimes[fileID])
		if err != nil {
			return nil, err
		}
		backups = append(backups, summary)
	}
	sort.Slice(backups, func(i, j int) bool { return backups[i].Seq > backups[j].Seq })
	return &BackupListResult{
		Dir:     dir,
		File:    filterAbs,
		Backups: backups,
	}, nil
}

// ShowBackup loads the specified backup record and computes the read-only unified diff
// from the current target file to the backup snapshot without writing anything to disk.
func ShowBackup(rawID string, opts BackupOptions) (*BackupShowResult, error) {
	_, canonID, fileID, err := ParseBackupID(rawID)
	if err != nil {
		return nil, err
	}
	dir, err := resolveBackupDirReadOnly(opts)
	if err != nil {
		return nil, err
	}
	h, err := openHistoryReadOnly(dir)
	if err != nil {
		return nil, err
	}
	rec, ok := h.records[fileID]
	if !ok {
		return nil, &Error{Code: "backup_not_found", Detail: canonID}
	}
	summary, err := makeBackupSummary(fileID, rec, h.modTimes[fileID])
	if err != nil {
		return nil, err
	}
	_, curData, curExists, err := readTargetState(rec.File)
	if err != nil {
		return nil, err
	}
	identical := curExists == rec.BeforeExists && bytes.Equal(curData, rec.Before)
	diff := ""
	if !identical {
		diff = safewrite.UnifiedDiff(rec.File, curData, rec.Before, curExists, !rec.BeforeExists)
	}
	return &BackupShowResult{
		Summary:       summary,
		CurrentExists: curExists,
		Identical:     identical,
		Diff:          diff,
	}, nil
}

// PlanRestoreBackup prepares a lossless, concurrent-modification-safe restore plan for
// backup rawID without modifying any files or creating any directories.
func PlanRestoreBackup(rawID string, opts BackupOptions) (*BackupRestorePlan, error) {
	_, canonID, fileID, err := ParseBackupID(rawID)
	if err != nil {
		return nil, err
	}
	dir, err := resolveBackupDirReadOnly(opts)
	if err != nil {
		return nil, err
	}
	h, err := openHistoryReadOnly(dir)
	if err != nil {
		return nil, err
	}
	rec, ok := h.records[fileID]
	if !ok {
		return nil, &Error{Code: "backup_not_found", Detail: canonID}
	}
	summary, err := makeBackupSummary(fileID, rec, h.modTimes[fileID])
	if err != nil {
		return nil, err
	}
	dest, curData, curExists, err := readTargetState(rec.File)
	if err != nil {
		return nil, err
	}

	// Resolve the backup's originating SSH config root so Include-dir safety checks,
	// post-write ssh -G verification, and the pre-restore undo record all target the
	// snapshot's own profile rather than an unrelated currently selected profile.
	var bestEffortTree *sc.ConfigTree
	var loadOpts []sc.LoadOption
	if home, herr := opts.userHomeDir()(); herr == nil && home != "" {
		loadOpts = append(loadOpts, sc.WithHomeDir(home))
	}
	restoreRoot := rec.RootConfig
	if restoreRoot == "" {
		// Legacy backups created before RootConfig existed originated from the default
		// ~/.ssh/config; preserve default ownership (including for shared Include files)
		// unless rec.File itself is the explicit custom root file.
		if opts.RootConfig != "" && !sameRootConfig(opts.RootConfig, "", opts.userHomeDir()) && samePath(rec.File, opts.RootConfig) {
			restoreRoot = opts.RootConfig
		}
	}
	if bestEffortTree == nil {
		if restoreRoot != "" {
			if tree, terr := sc.LoadFileAllowMissing(restoreRoot, loadOpts...); terr == nil && tree != nil {
				bestEffortTree = tree
			}
		} else if tree, terr := sc.LoadDefault(loadOpts...); terr == nil && tree != nil {
			bestEffortTree = tree
		}
	}

	verifyOpts := opts.Verify
	verifyOpts.RootConfig = restoreRoot

	p := &Plan{
		Command:         "backup restore",
		Alias:           "",
		File:            rec.File,
		Canonical:       dest,
		Before:          curData,
		After:           slices.Clone(rec.Before),
		Existed:         curExists,
		Delete:          !rec.BeforeExists,
		Verify:          verifyOpts,
		BackupKeep:      opts.BackupKeep,
		tree:            nil,
		backupCheckTree: bestEffortTree,
		rootConfig:      restoreRoot,
		loadOpts:        loadOpts,
		getenv:          opts.getenv(),
		userHomeDir:     opts.userHomeDir(),
		now:             opts.now(),
	}
	if err := p.Capture(); err != nil {
		return nil, err
	}
	return &BackupRestorePlan{
		summary: summary,
		plan:    p,
	}, nil
}
