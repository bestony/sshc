package hosts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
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

type record struct {
	Version                                 int
	Command, Alias, File, Canonical, UndoOf string
	CreatedAt                               string `json:"CreatedAt,omitempty"`
	Before                                  []byte
	BeforeExists, AfterExists               bool
	BeforePermissions, AfterPermissions     string
	AfterHash                               [32]byte
	TxID                                    string `json:",omitempty"`
	Role                                    string `json:",omitempty"`
	TxLen                                   int    `json:",omitempty"`
	RootConfig                              string `json:"RootConfig,omitempty"`
}

type txEntry struct {
	id      string
	records []string
}

type history struct {
	seq      int
	active   []txEntry
	records  map[string]record
	modTimes map[string]time.Time
}

// Test hooks for simulating step-level I/O failures during commits and rollbacks.
// Production code always uses safewrite.ReplaceFile and os.Remove.
var (
	replaceFileFn         = safewrite.ReplaceFile
	removeFileFn          = os.Remove
	rollbackReplaceFileFn = safewrite.ReplaceFile
	rollbackRemoveFileFn  = os.Remove
)

func conflict(path string) error { return &Error{"concurrent_modification", path} }
func writeErr(err error) error {
	var (
		he *Error
		cr *ConfigRejectedError
		rf *RollbackFailedError
	)
	if err == nil || errors.As(err, &he) || errors.As(err, &cr) || errors.As(err, &rf) {
		return err
	}
	return &Error{"write_failed", err.Error()}
}
func canonical(path string) (string, error)   { return safewrite.Canonical(path) }
func permissions(path string) (string, error) { return safewrite.Permissions(path) }
func samePath(a, b string) bool               { return safewrite.SamePath(a, b) }
func historyDirWith(tree *sc.ConfigTree, getenv func(string) string, userHomeDir func() (string, error), extraForbidden ...string) (string, error) {
	return safewrite.ValidateBackupDirWithExtra(tree, extraForbidden, getenv, userHomeDir)
}
func historyDir(tree *sc.ConfigTree, extraForbidden ...string) (string, error) {
	return historyDirWith(tree, nil, nil, extraForbidden...)
}
func canonicalFileKey(p string) string {
	cleaned := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}

func resolveAncestorsPreservingLeaf(absPath string) string {
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	if dir == "" || dir == absPath {
		return absPath
	}
	var suffix []string
	cur := dir
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil && resolved != "" {
			parts := make([]string, 0, len(suffix)+2)
			parts = append(parts, resolved)
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			parts = append(parts, base)
			return filepath.Join(parts...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func normalizeRootConfig(path string, userHomeDir func() (string, error)) string {
	if path == "" {
		if userHomeDir == nil {
			userHomeDir = os.UserHomeDir
		}
		home, err := userHomeDir()
		if err != nil || home == "" {
			return ""
		}
		path = filepath.Join(home, ".ssh", "config")
	}
	if abs, err := filepath.Abs(path); err == nil && abs != "" {
		path = abs
	}
	path = filepath.Clean(path)
	return resolveAncestorsPreservingLeaf(path)
}

func sameRootConfig(a, b string, userHomeDir func() (string, error)) bool {
	na := normalizeRootConfig(a, userHomeDir)
	nb := normalizeRootConfig(b, userHomeDir)
	if na == "" || nb == "" {
		return na == nb
	}
	return canonicalFileKey(na) == canonicalFileKey(nb) || samePath(na, nb)
}

func fileInConfigTree(filePath string, tree *sc.ConfigTree) bool {
	if tree == nil || filePath == "" {
		return false
	}
	if tree.RootPath != "" && samePath(filePath, tree.RootPath) {
		return true
	}
	for _, f := range tree.Files {
		if f != nil && f.Path != "" && samePath(filePath, f.Path) {
			return true
		}
	}
	return false
}

func txMatchesTree(recs []record, tree *sc.ConfigTree, userHomeDir func() (string, error)) bool {
	if len(recs) == 0 {
		return false
	}
	targetRoot := ""
	if tree != nil {
		targetRoot = tree.RootPath
	}
	for _, r := range recs {
		if r.RootConfig != "" {
			return sameRootConfig(r.RootConfig, targetRoot, userHomeDir)
		}
	}
	// Legacy records without RootConfig originated from the default ~/.ssh/config
	// (or from unit tests targeting tree directly).
	if targetRoot == "" || sameRootConfig(targetRoot, "", userHomeDir) {
		return true
	}
	for _, r := range recs {
		if !fileInConfigTree(r.File, tree) {
			return false
		}
	}
	return true
}
func nowUTC(fn func() time.Time) string {
	if fn == nil {
		fn = time.Now
	}
	return fn().UTC().Format(time.RFC3339Nano)
}
func current(path string) ([]byte, bool, error) {
	b, e := os.ReadFile(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, false, nil
	}
	return b, e == nil, e
}
func matches(r record) (before, after bool, err error) {
	p, e := canonical(r.File)
	if e != nil || !samePath(p, r.Canonical) {
		return false, false, conflict(r.File)
	}
	b, exists, e := current(p)
	if e != nil {
		return false, false, e
	}
	perms := ""
	if exists {
		perms, e = permissions(p)
		if e != nil {
			return false, false, e
		}
	}
	return exists == r.BeforeExists && bytes.Equal(b, r.Before) && perms == r.BeforePermissions,
		exists == r.AfterExists && sha256.Sum256(b) == r.AfterHash && perms == r.AfterPermissions, nil
}

type loadedHistoryItem struct {
	id      string
	seq     int
	ext     string
	path    string
	modTime time.Time
	rec     record
}

type loadedTxGroup struct {
	txID        string
	expectedLen int
	maxSeq      int
	items       []loadedHistoryItem
}

func openHistory(dir string, recoverPending bool) (*history, error) {
	h := &history{
		records:  map[string]record{},
		modTimes: map[string]time.Time{},
	}
	entries, e := os.ReadDir(dir)
	if errors.Is(e, os.ErrNotExist) {
		return h, nil
	}
	if e != nil {
		return nil, e
	}

	var groups []*loadedTxGroup
	byTx := map[string]*loadedTxGroup{}
	seenIDs := map[string]bool{}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := filepath.Ext(entry.Name())
		if ext != ".json" && ext != ".pending" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ext)
		var seq int
		if _, e := fmt.Sscanf(id, "%d", &seq); e != nil || fmt.Sprintf("%016d", seq) != id {
			return nil, fmt.Errorf("invalid backup ID %q", id)
		}
		if seenIDs[id] {
			return nil, fmt.Errorf("duplicate backup ID %q", id)
		}
		seenIDs[id] = true
		h.seq = max(h.seq, seq)
		p := filepath.Join(dir, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("linked backup %q", p)
		}
		info, e := entry.Info()
		if e != nil {
			return nil, e
		}
		data, e := os.ReadFile(p)
		if e != nil {
			return nil, e
		}
		var r record
		if e = json.Unmarshal(data, &r); e != nil || r.Version != 1 {
			return nil, fmt.Errorf("invalid backup %q", p)
		}
		item := loadedHistoryItem{id: id, seq: seq, ext: ext, path: p, modTime: info.ModTime().UTC(), rec: r}
		if r.TxLen <= 1 || r.TxID == "" {
			groups = append(groups, &loadedTxGroup{
				txID:        id,
				expectedLen: 1,
				maxSeq:      seq,
				items:       []loadedHistoryItem{item},
			})
			continue
		}
		g, ok := byTx[r.TxID]
		if !ok {
			g = &loadedTxGroup{txID: r.TxID, expectedLen: r.TxLen, maxSeq: seq}
			byTx[r.TxID] = g
			groups = append(groups, g)
		} else if g.expectedLen != r.TxLen {
			return nil, fmt.Errorf("inconsistent backup transaction %q", r.TxID)
		}
		g.maxSeq = max(g.maxSeq, seq)
		g.items = append(g.items, item)
	}

	pushedActive := map[string]bool{}
	applyTx := func(txID string, items []loadedHistoryItem, allowActive bool) error {
		ids := make([]string, 0, len(items))
		undoOf := items[0].rec.UndoOf
		for _, it := range items {
			if it.rec.UndoOf != undoOf {
				return fmt.Errorf("inconsistent undo history %q", txID)
			}
			h.records[it.id] = it.rec
			h.modTimes[it.id] = it.modTime
			ids = append(ids, it.id)
		}
		if !allowActive {
			return nil
		}
		if undoOf != "" {
			if len(h.active) > 0 && h.active[len(h.active)-1].id == undoOf {
				h.active = h.active[:len(h.active)-1]
				return nil
			}
			// If the undone transaction was already pruned (or skipped because a sibling aged out),
			// keep this undo record as a restorable snapshot without failing history replay.
			if !pushedActive[undoOf] {
				return nil
			}
			return fmt.Errorf("invalid undo history %q", txID)
		}
		h.active = append(h.active, txEntry{id: txID, records: ids})
		pushedActive[txID] = true
		return nil
	}

	for _, g := range groups {
		if g.expectedLen == 1 {
			it := g.items[0]
			if it.ext == ".pending" {
				before, after, e := matches(it.rec)
				if e != nil {
					return nil, e
				}
				if !before && !after {
					return nil, conflict(it.rec.File)
				}
				if before {
					if recoverPending {
						if e = os.Remove(it.path); e != nil {
							return nil, e
						}
					}
					continue
				}
				if recoverPending {
					if e = os.Rename(it.path, filepath.Join(dir, it.id+".json")); e != nil {
						return nil, e
					}
				}
			}
			if e := applyTx(g.txID, g.items, true); e != nil {
				return nil, e
			}
			continue
		}

		pendingCount := 0
		for _, it := range g.items {
			if it.ext == ".pending" {
				pendingCount++
			}
		}

		if pendingCount == 0 {
			if len(g.items) != g.expectedLen {
				// If a multi-file transaction is older than the latest record in dir,
				// one side may have been pruned by the per-file 10-backup retention policy.
				// Retain surviving record(s) for backup ls/show/restore but exclude from undo stack.
				if len(g.items) < g.expectedLen && g.maxSeq < h.seq {
					if e := applyTx(g.txID, g.items, false); e != nil {
						return nil, e
					}
					continue
				}
				return nil, fmt.Errorf("incomplete backup transaction %q", g.txID)
			}
			if e := applyTx(g.txID, g.items, true); e != nil {
				return nil, e
			}
			continue
		}

		if pendingCount == len(g.items) {
			befores := make([]bool, len(g.items))
			afters := make([]bool, len(g.items))
			allBefore := true
			allAfter := len(g.items) == g.expectedLen
			allValidState := true
			var firstBad, firstAfter string
			for i, it := range g.items {
				b, a, e := matches(it.rec)
				if e != nil {
					return nil, e
				}
				befores[i], afters[i] = b, a
				if !b {
					allBefore = false
				}
				if !a {
					allAfter = false
				} else if firstAfter == "" {
					firstAfter = it.rec.File
				}
				if !b && !a {
					allValidState = false
					if firstBad == "" {
						firstBad = it.rec.File
					}
				}
			}
			if !allValidState {
				return nil, conflict(firstBad)
			}
			if allBefore {
				if recoverPending {
					for _, it := range g.items {
						if e := os.Remove(it.path); e != nil {
							return nil, e
						}
					}
					_ = safewrite.SyncDir(dir)
				}
				continue
			}
			if allAfter {
				if recoverPending {
					for _, it := range g.items {
						if e := os.Rename(it.path, filepath.Join(dir, it.id+".json")); e != nil {
							return nil, e
						}
					}
					_ = safewrite.SyncDir(dir)
				}
				if e := applyTx(g.txID, g.items, true); e != nil {
					return nil, e
				}
				continue
			}
			// Partial pending transaction (interrupted between step 1 and step 2).
			if !recoverPending {
				return nil, conflict(firstAfter)
			}
			for i, it := range g.items {
				if afters[i] && !befores[i] {
					if e := rollbackFromRecord(it.rec); e != nil {
						return nil, e
					}
				}
			}
			for _, it := range g.items {
				if e := os.Remove(it.path); e != nil {
					return nil, e
				}
			}
			_ = safewrite.SyncDir(dir)
			continue
		}

		// Mixed .json and .pending (interrupted during final rename).
		if len(g.items) != g.expectedLen {
			return nil, fmt.Errorf("incomplete backup transaction %q", g.txID)
		}
		for _, it := range g.items {
			if it.ext != ".pending" {
				continue
			}
			_, after, e := matches(it.rec)
			if e != nil {
				return nil, e
			}
			if !after {
				return nil, conflict(it.rec.File)
			}
			if recoverPending {
				if e := os.Rename(it.path, filepath.Join(dir, it.id+".json")); e != nil {
					return nil, e
				}
			}
		}
		if recoverPending {
			_ = safewrite.SyncDir(dir)
		}
		if e := applyTx(g.txID, g.items, true); e != nil {
			return nil, e
		}
	}
	return h, nil
}

func pruneHistory(dir string, keep int) {
	if keep <= 0 {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type item struct {
		seq  int
		path string
	}
	byFile := map[string][]item{}
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		var seq int
		if _, err := fmt.Sscanf(id, "%d", &seq); err != nil || fmt.Sprintf("%016d", seq) != id {
			continue
		}
		p := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec record
		if err := json.Unmarshal(data, &rec); err != nil || rec.Version != 1 {
			continue
		}
		target := rec.Canonical
		if target == "" {
			target = rec.File
		}
		key := canonicalFileKey(target)
		byFile[key] = append(byFile[key], item{seq: seq, path: p})
	}
	removed := false
	for _, list := range byFile {
		if len(list) <= keep {
			continue
		}
		sort.Slice(list, func(i, j int) bool { return list[i].seq < list[j].seq })
		for _, old := range list[:len(list)-keep] {
			if err := os.Remove(old.path); err == nil {
				removed = true
			}
		}
	}
	if removed {
		_ = safewrite.SyncDir(dir)
	}
}

func rollbackFromRecord(r record) error {
	dest, err := canonical(r.File)
	if err != nil {
		return err
	}
	if !r.BeforeExists {
		if err := os.Remove(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return safewrite.SyncDir(filepath.Dir(dest))
	}
	parentDir := filepath.Dir(dest)
	info, statErr := os.Stat(dest)
	var temp string
	if statErr == nil {
		temp, err = safewrite.Stage(parentDir, r.Before, info, dest)
	} else {
		temp, err = safewrite.StagePrivate(parentDir, r.Before)
	}
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	if err := safewrite.ReplaceFile(temp, dest, statErr == nil); err != nil {
		return err
	}
	return safewrite.SyncDir(parentDir)
}

func (c *Catalog) UndoPlan() (*Plan, error) {
	dir, e := historyDir(c.Tree)
	if e != nil {
		return nil, writeErr(e)
	}
	h, e := openHistory(dir, false)
	if e != nil {
		return nil, writeErr(e)
	}
	if len(h.active) == 0 {
		return nil, &Error{"nothing_to_undo", ""}
	}
	var (
		top   txEntry
		found bool
	)
	for i := len(h.active) - 1; i >= 0; i-- {
		cand := h.active[i]
		recs := make([]record, 0, len(cand.records))
		for _, id := range cand.records {
			if r, ok := h.records[id]; ok {
				recs = append(recs, r)
			}
		}
		if txMatchesTree(recs, c.Tree, os.UserHomeDir) {
			top = cand
			found = true
			break
		}
	}
	if !found {
		return nil, &Error{"nothing_to_undo", ""}
	}
	targetRoot := ""
	if c.Tree != nil {
		targetRoot = c.Tree.RootPath
	}
	if len(top.records) == 1 {
		id := top.records[0]
		r := h.records[id]
		_, after, e := matches(r)
		if e != nil {
			return nil, writeErr(e)
		}
		if !after {
			return nil, conflict(r.File)
		}
		b, exists, e := current(r.Canonical)
		if e != nil {
			return nil, writeErr(e)
		}
		if exists != r.AfterExists || sha256.Sum256(b) != r.AfterHash {
			return nil, conflict(r.File)
		}
		return &Plan{
			Command:    "undo",
			Alias:      r.Alias,
			Target:     r.Command,
			File:       r.File,
			Canonical:  r.Canonical,
			Before:     b,
			After:      r.Before,
			Existed:    exists,
			Delete:     !r.BeforeExists,
			BackupKeep: c.BackupKeep,
			tree:       c.Tree,
			rootConfig: targetRoot,
			undoID:     top.id,
		}, nil
	}

	// Multi-file transaction (e.g., mv or multi-file import json): validate every file in deterministic order.
	type checkedRecord struct {
		rec    record
		before []byte
		exists bool
	}
	sortedIDs := slices.Clone(top.records)
	slices.Sort(sortedIDs)
	var sourceRec, targetRec *checkedRecord
	orderedRecs := make([]checkedRecord, 0, len(sortedIDs))
	for _, id := range sortedIDs {
		r := h.records[id]
		_, after, e := matches(r)
		if e != nil {
			return nil, writeErr(e)
		}
		if !after {
			return nil, conflict(r.File)
		}
		b, exists, e := current(r.Canonical)
		if e != nil {
			return nil, writeErr(e)
		}
		if exists != r.AfterExists || sha256.Sum256(b) != r.AfterHash {
			return nil, conflict(r.File)
		}
		cr := checkedRecord{rec: r, before: b, exists: exists}
		switch r.Role {
		case "source":
			sourceRec = &cr
		case "target":
			targetRec = &cr
		default:
			orderedRecs = append(orderedRecs, cr)
		}
	}

	if sourceRec != nil {
		orderedRecs = append([]checkedRecord{*sourceRec}, orderedRecs...)
	}
	if targetRec != nil {
		orderedRecs = append(orderedRecs, *targetRec)
	}
	if len(orderedRecs) == 0 {
		return nil, &Error{"nothing_to_undo", ""}
	}

	undoFiles := make([]FileMovePlan, 0, len(orderedRecs))
	for _, cr := range orderedRecs {
		r := cr.rec
		undoFiles = append(undoFiles, FileMovePlan{
			Role:      r.Role,
			File:      r.File,
			Canonical: r.Canonical,
			Before:    cr.before,
			After:     slices.Clone(r.Before),
			Existed:   cr.exists,
			Delete:    !r.BeforeExists,
		})
	}
	primary := orderedRecs[0].rec
	return &Plan{
		Command:    "undo",
		Alias:      primary.Alias,
		Target:     primary.Command,
		File:       primary.File,
		Canonical:  primary.Canonical,
		UndoFiles:  undoFiles,
		BackupKeep: c.BackupKeep,
		tree:       c.Tree,
		rootConfig: targetRoot,
		undoID:     top.id,
	}, nil
}

func checkTreeUnchanged(tree *sc.ConfigTree, fallbackFile string, opts ...sc.LoadOption) error {
	if tree == nil {
		return nil
	}
	var t *sc.ConfigTree
	var e error
	if tree.RootPath != "" {
		if tree.Exists {
			t, e = sc.LoadFile(tree.RootPath, opts...)
		} else {
			t, e = sc.LoadFileAllowMissing(tree.RootPath, opts...)
		}
	} else {
		t, e = sc.LoadDefault(opts...)
	}
	if e != nil || t.RootPath != tree.RootPath || t.Exists != tree.Exists || len(t.Files) != len(tree.Files) {
		return conflict(fallbackFile)
	}
	for i, d := range t.Files {
		old := tree.Files[i]
		if d.Canonical != old.Canonical || !bytes.Equal(d.Bytes(), old.Bytes()) {
			return conflict(d.Path)
		}
	}
	return nil
}

func captureFileMovePlan(f *FileMovePlan) error {
	dest, e := canonical(f.File)
	if e != nil {
		return e
	}
	if f.Canonical != "" && !samePath(dest, f.Canonical) {
		return conflict(f.File)
	}
	f.Canonical = dest
	if f.Existed {
		f.permissions, e = permissions(dest)
		if e != nil {
			return e
		}
		f.info, e = os.Stat(dest)
		if e != nil {
			return e
		}
	}
	return checkFileMovePlan(*f)
}

func checkFileMovePlan(f FileMovePlan) error {
	path, e := canonical(f.File)
	if e != nil {
		return e
	}
	if f.Canonical != "" && !samePath(path, f.Canonical) {
		return conflict(f.File)
	}
	b, exists, e := current(path)
	if e != nil {
		return e
	}
	if exists != f.Existed || !bytes.Equal(b, f.Before) {
		return conflict(f.File)
	}
	if f.info != nil {
		perm, err := permissions(path)
		if err != nil || perm != f.permissions {
			return conflict(f.File)
		}
		info, e := os.Stat(path)
		if e != nil || !os.SameFile(info, f.info) || info.Mode() != f.info.Mode() {
			return conflict(f.File)
		}
	}
	return nil
}

func (p *Plan) check() error {
	if len(p.UndoFiles) > 0 {
		for _, f := range p.UndoFiles {
			if e := checkFileMovePlan(f); e != nil {
				return e
			}
		}
		return checkTreeUnchanged(p.tree, p.File, p.loadOpts...)
	}
	path, e := canonical(p.File)
	if e != nil {
		return e
	}
	if p.Canonical != "" && !samePath(path, p.Canonical) {
		return conflict(p.File)
	}
	b, exists, e := current(path)
	if e != nil {
		return e
	}
	if exists != p.Existed || !bytes.Equal(b, p.Before) {
		return conflict(p.File)
	}
	if p.info != nil {
		perm, err := permissions(path)
		if err != nil || perm != p.permissions {
			return conflict(p.File)
		}
		info, e := os.Stat(path)
		if e != nil || !os.SameFile(info, p.info) || info.Mode() != p.info.Mode() {
			return conflict(p.File)
		}
	}
	return checkTreeUnchanged(p.tree, p.File, p.loadOpts...)
}

func (p *Plan) Capture() error {
	if len(p.UndoFiles) > 0 {
		for i := range p.UndoFiles {
			if e := captureFileMovePlan(&p.UndoFiles[i]); e != nil {
				return writeErr(e)
			}
		}
		return writeErr(p.check())
	}
	dest, e := canonical(p.File)
	if e != nil {
		return writeErr(e)
	}
	if p.Canonical != "" && !samePath(dest, p.Canonical) {
		return conflict(p.File)
	}
	p.Canonical = dest
	if p.Existed {
		p.permissions, e = permissions(dest)
		if e != nil {
			return writeErr(e)
		}
		p.info, e = os.Stat(dest)
		if e != nil {
			return writeErr(e)
		}
	}
	return writeErr(p.check())
}

// Capture snapshots the pre-write file metadata and permissions of both source and target files.
func (p *MovePlan) Capture() error {
	if p == nil || !p.Changed {
		return nil
	}
	if e := captureFileMovePlan(&p.Target); e != nil {
		return writeErr(e)
	}
	if e := captureFileMovePlan(&p.Source); e != nil {
		return writeErr(e)
	}
	return writeErr(p.check())
}

func (p *MovePlan) check() error {
	if e := checkFileMovePlan(p.Target); e != nil {
		return e
	}
	if e := checkFileMovePlan(p.Source); e != nil {
		return e
	}
	return checkTreeUnchanged(p.tree, p.Source.File)
}

// Commit writes target first and source second with separate backups and automatic rollback on failure.
func (p *MovePlan) Commit() (MoveCommitResult, error) {
	if p == nil || !p.Changed {
		return MoveCommitResult{Changed: false}, nil
	}
	res, err := p.commit()
	return res, writeErr(err)
}

func (p *MovePlan) commit() (MoveCommitResult, error) {
	if e := p.check(); e != nil {
		return MoveCommitResult{}, e
	}
	dir, e := historyDir(p.tree, filepath.Dir(p.Target.Canonical), filepath.Dir(p.Source.Canonical))
	if e != nil {
		return MoveCommitResult{}, e
	}
	if e = safewrite.EnsurePrivateDir(dir); e != nil {
		return MoveCommitResult{}, e
	}
	lock, e := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return MoveCommitResult{}, e
	}
	defer lock.Close()
	if e = safewrite.LockFile(lock); e != nil {
		return MoveCommitResult{}, e
	}
	h, e := openHistory(dir, true)
	if e != nil {
		return MoveCommitResult{}, e
	}
	if e = p.check(); e != nil {
		return MoveCommitResult{}, e
	}

	// Write target first, then source (steps[0] = target, steps[1] = source).
	rootPath := resolveVerifyRootConfig(p.Verify, p.tree, nil, nil)
	vLoadOpts := effectiveVerifyLoadOpts(p.loadOpts, p.Verify, nil)
	backups, verifyWarns, e := commitMultiFile(dir, h.seq, p.Command, p.Alias, "", p.check, []FileMovePlan{p.Target, p.Source}, p.BackupKeep, rootPath, vLoadOpts, p.Verify)
	if e != nil {
		return MoveCommitResult{}, e
	}
	return MoveCommitResult{
		Changed:        true,
		TargetBackup:   backups[0],
		SourceBackup:   backups[1],
		VerifyWarnings: verifyWarns,
	}, nil
}

func effectiveVerifyLoadOpts(loadOpts []sc.LoadOption, verify VerifyOptions, fallbackHome func() (string, error)) []sc.LoadOption {
	if len(loadOpts) > 0 {
		return loadOpts
	}
	homeFn := verify.UserHomeDir
	if homeFn == nil {
		homeFn = fallbackHome
	}
	if homeFn != nil {
		if home, err := homeFn(); err == nil && home != "" {
			return []sc.LoadOption{sc.WithHomeDir(home)}
		}
	}
	return nil
}

func commitMultiFile(
	dir string,
	seq int,
	command, alias, undoOf string,
	checkFn func() error,
	steps []FileMovePlan,
	keep int,
	rootPath string,
	loadOpts []sc.LoadOption,
	verifyOpts VerifyOptions,
) ([]string, []VerifyWarning, error) {
	type preparedStep struct {
		step      FileMovePlan
		dest      string
		parentDir string
		temp      string
		afterPerm string
		base      string
		pending   string
		finalPath string
	}

	prepped := make([]preparedStep, len(steps))
	txID := fmt.Sprintf("%016d", seq+1)

	var temps []string
	defer func() {
		for _, tmp := range temps {
			if tmp != "" {
				_ = os.Remove(tmp)
			}
		}
	}()

	for i, step := range steps {
		dest, err := canonical(step.File)
		if err != nil {
			return nil, nil, err
		}
		parentDir := filepath.Dir(dest)
		var temp string
		afterPerm := step.permissions
		if !step.Delete {
			if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
				if err := safewrite.EnsurePrivateDir(parentDir); err != nil {
					return nil, nil, err
				}
			} else if statErr != nil {
				return nil, nil, statErr
			}
			if step.Existed {
				temp, err = safewrite.Stage(parentDir, step.After, step.info, dest)
			} else {
				temp, err = safewrite.StagePrivate(parentDir, step.After)
			}
			if err != nil {
				return nil, nil, err
			}
			temps = append(temps, temp)
			if !step.Existed {
				afterPerm, err = permissions(temp)
				if err != nil {
					return nil, nil, err
				}
			}
		} else {
			afterPerm = ""
		}

		id := fmt.Sprintf("%016d", seq+1+i)
		base := filepath.Join(dir, id)
		prepped[i] = preparedStep{
			step:      step,
			dest:      dest,
			parentDir: parentDir,
			temp:      temp,
			afterPerm: afterPerm,
			base:      base,
			pending:   base + ".pending",
			finalPath: base + ".json",
		}
	}

	cleanupPendings := func() error {
		var remErr error
		for _, ps := range prepped {
			if err := os.Remove(ps.pending); err != nil && !errors.Is(err, os.ErrNotExist) {
				remErr = errors.Join(remErr, err)
			}
		}
		_ = safewrite.SyncDir(dir)
		return remErr
	}

	// Persist all independent .pending backup records before mutating any config file.
	recRoot := rootPath
	if recRoot == "" {
		recRoot = verifyOpts.RootConfig
	}
	if recRoot != "" {
		recRoot = normalizeRootConfig(recRoot, verifyOpts.UserHomeDir)
	}
	createdAt := nowUTC(nil)
	for _, ps := range prepped {
		rec := record{
			Version:           1,
			Command:           command,
			Alias:             alias,
			File:              ps.step.File,
			Canonical:         ps.dest,
			UndoOf:            undoOf,
			CreatedAt:         createdAt,
			Before:            slices.Clone(ps.step.Before),
			BeforeExists:      ps.step.Existed,
			AfterExists:       !ps.step.Delete,
			BeforePermissions: ps.step.permissions,
			AfterPermissions:  ps.afterPerm,
			AfterHash:         sha256.Sum256(ps.step.After),
			TxID:              txID,
			Role:              ps.step.Role,
			TxLen:             len(prepped),
			RootConfig:        recRoot,
		}
		data, err := json.Marshal(rec)
		if err != nil {
			_ = cleanupPendings()
			return nil, nil, err
		}
		j, err := safewrite.StagePrivate(dir, data)
		if err != nil {
			_ = cleanupPendings()
			return nil, nil, err
		}
		temps = append(temps, j)
		if err := os.Rename(j, ps.pending); err != nil {
			_ = cleanupPendings()
			return nil, nil, err
		}
	}

	if err := safewrite.SyncDir(dir); err != nil {
		return nil, nil, errors.Join(err, cleanupPendings())
	}
	if err := checkFn(); err != nil {
		return nil, nil, errors.Join(err, cleanupPendings())
	}

	// Execute ordered atomic writes; on any failure roll back all already-written files.
	applied := 0
	var writeFailure error
	for i, ps := range prepped {
		var err error
		if ps.step.Delete {
			err = removeFileFn(ps.dest)
		} else {
			err = replaceFileFn(ps.temp, ps.dest, ps.step.Existed)
		}
		if err != nil {
			writeFailure = err
			break
		}
		applied = i + 1
	}

	if writeFailure != nil {
		var rollbackErr error
		// Roll back already-applied steps in reverse order using their before snapshots.
		for i := applied - 1; i >= 0; i-- {
			ps := prepped[i]
			if err := rollbackStep(ps.step, ps.dest, ps.parentDir); err != nil {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		// Also verify the failing step's file wasn't partially altered; restore if needed.
		if applied < len(prepped) {
			ps := prepped[applied]
			b, exists, rerr := current(ps.dest)
			if rerr == nil && (exists != ps.step.Existed || !bytes.Equal(b, ps.step.Before)) {
				if err := rollbackStep(ps.step, ps.dest, ps.parentDir); err != nil {
					rollbackErr = errors.Join(rollbackErr, err)
				}
			}
		}
		if rollbackErr != nil {
			// Preserve .pending backups on catastrophic rollback failure so data is never lost.
			return nil, nil, errors.Join(writeFailure, fmt.Errorf("rollback failed (backups retained in %s): %w", dir, rollbackErr))
		}
		if remErr := cleanupPendings(); remErr != nil {
			return nil, nil, errors.Join(writeFailure, remErr)
		}
		return nil, nil, writeFailure
	}

	// All writes succeeded on disk; flush parent directories and run post-write ssh -G verification
	// once for the whole transaction before finalizing .pending into undo history.
	for _, ps := range prepped {
		_ = safewrite.SyncDir(ps.parentDir)
	}
	verifyWarns, verifyErr := verifyPostWrite(context.Background(), rootPath, loadOpts, verifyOpts)
	if verifyErr != nil {
		var (
			rejected *ConfigRejectedError
			sshOut   string
		)
		if errors.As(verifyErr, &rejected) {
			if len(prepped) > 1 {
				rejected.MultiFile = true
			}
			sshOut = rejected.SSHOutput
		}
		var rollbackErr error
		for i := len(prepped) - 1; i >= 0; i-- {
			ps := prepped[i]
			if err := rollbackStep(ps.step, ps.dest, ps.parentDir); err != nil {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		if rollbackErr != nil {
			_ = safewrite.SyncDir(dir)
			backupPaths := make([]string, len(prepped))
			for i, ps := range prepped {
				backupPaths[i] = ps.pending
			}
			return nil, nil, &RollbackFailedError{
				SSHOutput:   sshOut,
				RollbackErr: rollbackErr,
				BackupPaths: backupPaths,
			}
		}
		_ = cleanupPendings()
		return nil, nil, verifyErr
	}

	// Verification passed or skipped; finalize pending backup records into undo history.
	resultPaths := make([]string, len(prepped))
	for i, ps := range prepped {
		if err := os.Rename(ps.pending, ps.finalPath); err != nil {
			resultPaths[i] = ps.pending
			continue
		}
		resultPaths[i] = ps.finalPath
	}
	_ = safewrite.SyncDir(dir)
	pruneHistory(dir, effectiveBackupKeep(keep))
	return resultPaths, verifyWarns, nil
}

func rollbackStep(step FileMovePlan, dest, parentDir string) error {
	return rollbackFile(step.Existed, step.Before, step.info, dest, parentDir)
}

func rollbackFile(existed bool, before []byte, info os.FileInfo, dest, parentDir string) error {
	if !existed {
		if err := rollbackRemoveFileFn(dest); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return safewrite.SyncDir(parentDir)
	}
	if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
		if err := safewrite.EnsurePrivateDir(parentDir); err != nil {
			return err
		}
	}
	_, destStatErr := os.Stat(dest)
	if destStatErr != nil && !errors.Is(destStatErr, os.ErrNotExist) {
		return destStatErr
	}
	destExists := destStatErr == nil
	var (
		temp string
		err  error
	)
	if destExists && info != nil {
		temp, err = safewrite.Stage(parentDir, before, info, dest)
	} else {
		temp, err = safewrite.StagePrivate(parentDir, before)
		if err == nil && runtime.GOOS != "windows" && info != nil {
			err = os.Chmod(temp, info.Mode())
		}
	}
	if err != nil {
		if temp != "" {
			_ = os.Remove(temp)
		}
		return err
	}
	defer os.Remove(temp)
	if err := rollbackReplaceFileFn(temp, dest, destExists); err != nil {
		return err
	}
	return safewrite.SyncDir(parentDir)
}

func (p *Plan) Commit() (string, error) { path, e := p.commit(); return path, writeErr(e) }
func (p *Plan) commit() (string, error) {
	p.VerifyWarnings = nil
	if len(p.UndoFiles) > 0 {
		return p.commitMultiUndo()
	}
	if e := p.check(); e != nil {
		return "", e
	}
	if bytes.Equal(p.Before, p.After) && p.Existed != p.Delete {
		return "", nil
	}
	var extraForbidden []string
	if p.Canonical != "" && (p.tree == nil || p.tree.RootPath == "" || !samePath(absCleanPath(p.File), absCleanPath(p.tree.RootPath))) {
		extraForbidden = append(extraForbidden, filepath.Dir(p.Canonical))
	}
	dir, e := historyDirWith(p.tree, p.getenv, p.userHomeDir, extraForbidden...)
	if e != nil {
		return "", e
	}
	if p.backupCheckTree != nil {
		if _, e = historyDirWith(p.backupCheckTree, p.getenv, p.userHomeDir); e != nil {
			return "", e
		}
	}
	if e = safewrite.EnsurePrivateDir(dir); e != nil {
		return "", e
	}
	lock, e := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	if e = safewrite.LockFile(lock); e != nil {
		return "", e
	}
	h, e := openHistory(dir, true)
	if e != nil {
		return "", e
	}
	if p.undoID != "" && (len(h.active) == 0 || h.active[len(h.active)-1].id != p.undoID) {
		return "", conflict(p.File)
	}
	if e = p.check(); e != nil {
		return "", e
	}
	dest, e := canonical(p.File)
	if e != nil {
		return "", e
	}
	parentDir := filepath.Dir(dest)
	if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
		if e = safewrite.EnsurePrivateDir(parentDir); e != nil {
			return "", e
		}
	} else if statErr != nil {
		return "", statErr
	}
	var temp string
	if !p.Delete {
		if p.Existed {
			temp, e = safewrite.Stage(parentDir, p.After, p.info, dest)
		} else {
			temp, e = safewrite.StagePrivate(parentDir, p.After)
		}
		if e != nil {
			return "", e
		}
		defer os.Remove(temp)
	}
	afterPerm := p.permissions
	if p.Delete {
		afterPerm = ""
	} else if !p.Existed {
		afterPerm, e = permissions(temp)
		if e != nil {
			return "", e
		}
	}
	recRoot := p.rootConfig
	if recRoot == "" && p.tree != nil {
		recRoot = p.tree.RootPath
	}
	if recRoot == "" {
		recRoot = p.Verify.RootConfig
	}
	if recRoot == "" && p.backupCheckTree != nil {
		recRoot = p.backupCheckTree.RootPath
	}
	if recRoot != "" {
		recRoot = normalizeRootConfig(recRoot, p.userHomeDir)
	}
	r := record{Version: 1, Command: p.Command, Alias: p.Alias, File: p.File, Canonical: dest, UndoOf: p.undoID, CreatedAt: nowUTC(p.now), Before: slices.Clone(p.Before), BeforeExists: p.Existed, AfterExists: !p.Delete, BeforePermissions: p.permissions, AfterPermissions: afterPerm, AfterHash: sha256.Sum256(p.After), RootConfig: recRoot}
	data, e := json.Marshal(r)
	if e != nil {
		return "", e
	}
	j, e := safewrite.StagePrivate(dir, data)
	if e != nil {
		return "", e
	}
	defer os.Remove(j)
	base := filepath.Join(dir, fmt.Sprintf("%016d", h.seq+1))
	pending := base + ".pending"
	if e = os.Rename(j, pending); e != nil {
		return "", e
	}
	if e = safewrite.SyncDir(dir); e == nil {
		e = p.check()
	}
	if e == nil {
		if p.Delete {
			e = removeFileFn(dest)
		} else {
			e = replaceFileFn(temp, dest, p.Existed)
		}
	}
	if e != nil {
		if rem := os.Remove(pending); rem != nil {
			return "", errors.Join(e, rem)
		}
		return "", e
	}
	// Disk replacement succeeded. Flush directory entry, then run post-write ssh -G
	// verification before finalizing .pending into undo history.
	syncErr := safewrite.SyncDir(parentDir)
	rootPath := resolveVerifyRootConfig(p.Verify, p.tree, p.backupCheckTree, p.userHomeDir)
	vLoadOpts := effectiveVerifyLoadOpts(p.loadOpts, p.Verify, p.userHomeDir)
	verifyWarns, verifyErr := verifyPostWrite(context.Background(), rootPath, vLoadOpts, p.Verify)
	if verifyErr != nil {
		var (
			rejected *ConfigRejectedError
			sshOut   string
		)
		if errors.As(verifyErr, &rejected) {
			sshOut = rejected.SSHOutput
		}
		if rbErr := rollbackFile(p.Existed, p.Before, p.info, dest, parentDir); rbErr != nil {
			_ = safewrite.SyncDir(dir)
			return "", &RollbackFailedError{
				SSHOutput:   sshOut,
				RollbackErr: rbErr,
				BackupPaths: []string{pending},
			}
		}
		_ = os.Remove(pending)
		_ = safewrite.SyncDir(dir)
		return "", verifyErr
	}
	p.VerifyWarnings = verifyWarns
	if syncErr != nil {
		return pending, nil
	}
	if e = os.Rename(pending, base+".json"); e != nil {
		return pending, nil
	}
	// Either directory entry is recoverable if power is lost during this flush.
	_ = safewrite.SyncDir(dir)
	pruneHistory(dir, effectiveBackupKeep(p.BackupKeep))
	return base + ".json", nil
}

func (p *Plan) commitMultiUndo() (string, error) {
	if e := p.check(); e != nil {
		return "", e
	}
	extraDirs := make([]string, 0, len(p.UndoFiles))
	for _, f := range p.UndoFiles {
		extraDirs = append(extraDirs, filepath.Dir(f.Canonical))
	}
	dir, e := historyDir(p.tree, extraDirs...)
	if e != nil {
		return "", e
	}
	if e = safewrite.EnsurePrivateDir(dir); e != nil {
		return "", e
	}
	lock, e := os.OpenFile(filepath.Join(dir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	if e = safewrite.LockFile(lock); e != nil {
		return "", e
	}
	h, e := openHistory(dir, true)
	if e != nil {
		return "", e
	}
	if p.undoID != "" && (len(h.active) == 0 || h.active[len(h.active)-1].id != p.undoID) {
		return "", conflict(p.File)
	}
	if e = p.check(); e != nil {
		return "", e
	}

	rootPath := resolveVerifyRootConfig(p.Verify, p.tree, p.backupCheckTree, p.userHomeDir)
	vLoadOpts := effectiveVerifyLoadOpts(p.loadOpts, p.Verify, p.userHomeDir)
	backups, verifyWarns, e := commitMultiFile(dir, h.seq, p.Command, p.Alias, p.undoID, p.check, p.UndoFiles, p.BackupKeep, rootPath, vLoadOpts, p.Verify)
	if e != nil {
		return "", e
	}
	p.VerifyWarnings = verifyWarns
	p.UndoBackups = backups
	if len(backups) > 0 {
		return backups[0], nil
	}
	return "", nil
}
