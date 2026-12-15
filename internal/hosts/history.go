package hosts

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type record struct {
	Version                                 int
	Command, Alias, File, Canonical, UndoOf string
	Before                                  []byte
	BeforeExists, AfterExists               bool
	BeforePermissions, AfterPermissions     string
	AfterHash                               [32]byte
}
type history struct {
	seq     int
	active  []string
	records map[string]record
}

func conflict(path string) error { return &Error{"concurrent_modification", path} }
func writeErr(err error) error {
	var he *Error
	if err == nil || errors.As(err, &he) {
		return err
	}
	return &Error{"write_failed", err.Error()}
}
func canonical(path string) (string, error)   { return safewrite.Canonical(path) }
func permissions(path string) (string, error) { return safewrite.Permissions(path) }
func samePath(a, b string) bool               { return safewrite.SamePath(a, b) }
func historyDir(tree *sc.ConfigTree) (string, error) {
	return safewrite.ValidateBackupDir(tree, nil, nil)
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

func openHistory(dir string, recoverPending bool) (*history, error) {
	h := &history{records: map[string]record{}}
	entries, e := os.ReadDir(dir)
	if errors.Is(e, os.ErrNotExist) {
		return h, nil
	}
	if e != nil {
		return nil, e
	}
	for _, entry := range entries {
		ext := filepath.Ext(entry.Name())
		if ext != ".json" && ext != ".pending" {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ext)
		var seq int
		if _, e := fmt.Sscanf(id, "%d", &seq); e != nil || fmt.Sprintf("%016d", seq) != id {
			return nil, fmt.Errorf("invalid backup ID %q", id)
		}
		h.seq = max(h.seq, seq)
		p := filepath.Join(dir, entry.Name())
		if entry.Type()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("linked backup %q", p)
		}
		data, e := os.ReadFile(p)
		if e != nil {
			return nil, e
		}
		var r record
		if e = json.Unmarshal(data, &r); e != nil || r.Version != 1 {
			return nil, fmt.Errorf("invalid backup %q", p)
		}
		if ext == ".pending" {
			before, after, e := matches(r)
			if e != nil {
				return nil, e
			}
			if !before && !after {
				return nil, conflict(r.File)
			}
			if before {
				if recoverPending {
					if e = os.Remove(p); e != nil {
						return nil, e
					}
				}
				continue
			}
			if recoverPending {
				if e = os.Rename(p, filepath.Join(dir, id+".json")); e != nil {
					return nil, e
				}
			}
		}
		h.records[id] = r
		if r.UndoOf != "" {
			if len(h.active) == 0 || h.active[len(h.active)-1] != r.UndoOf {
				return nil, fmt.Errorf("invalid undo history %q", id)
			}
			h.active = h.active[:len(h.active)-1]
		} else {
			h.active = append(h.active, id)
		}
	}
	return h, nil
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
	id := h.active[len(h.active)-1]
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
	return &Plan{Command: "undo", Alias: r.Alias, Target: r.Command, File: r.File, Canonical: r.Canonical, Before: b, After: r.Before, Existed: exists, Delete: !r.BeforeExists, tree: c.Tree, undoID: id}, nil
}
func (p *Plan) check() error {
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
	if p.tree != nil {
		var t *sc.ConfigTree
		var e error
		if p.tree.Exists && p.tree.RootPath != "" {
			t, e = sc.LoadFile(p.tree.RootPath)
		} else {
			t, e = sc.LoadDefault()
		}
		if e != nil || t.RootPath != p.tree.RootPath || t.Exists != p.tree.Exists || len(t.Files) != len(p.tree.Files) {
			return conflict(p.File)
		}
		for i, d := range t.Files {
			old := p.tree.Files[i]
			if d.Canonical != old.Canonical || !bytes.Equal(d.Bytes(), old.Bytes()) {
				return conflict(d.Path)
			}
		}
	}
	return nil
}
func (p *Plan) Capture() error {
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
func stage(dir string, data []byte, info os.FileInfo, source string) (name string, err error) {
	return safewrite.Stage(dir, data, info, source)
}
func (p *Plan) Commit() (string, error) { path, e := p.commit(); return path, writeErr(e) }
func (p *Plan) commit() (string, error) {
	if e := p.check(); e != nil {
		return "", e
	}
	if bytes.Equal(p.Before, p.After) && p.Existed != p.Delete {
		return "", nil
	}
	dir, e := historyDir(p.tree)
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
	if p.undoID != "" && (len(h.active) == 0 || h.active[len(h.active)-1] != p.undoID) {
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
	r := record{Version: 1, Command: p.Command, Alias: p.Alias, File: p.File, Canonical: dest, UndoOf: p.undoID, Before: slices.Clone(p.Before), BeforeExists: p.Existed, AfterExists: !p.Delete, BeforePermissions: p.permissions, AfterPermissions: afterPerm, AfterHash: sha256.Sum256(p.After)}
	data, e := json.Marshal(r)
	if e != nil {
		return "", e
	}
	j, e := stage(dir, data, nil, "")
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
			e = os.Remove(dest)
		} else {
			e = safewrite.ReplaceFile(temp, dest, p.Existed)
		}
	}
	if e != nil {
		if rem := os.Remove(pending); rem != nil {
			return "", errors.Join(e, rem)
		}
		return "", e
	}
	// Replacement is the commit point. If finalization is interrupted, the
	// durable pending record remains a usable backup for recovery on the next call.
	if e = safewrite.SyncDir(filepath.Dir(dest)); e != nil {
		return pending, nil
	}
	if e = os.Rename(pending, base+".json"); e != nil {
		return pending, nil
	}
	// Either directory entry is recoverable if power is lost during this flush.
	_ = safewrite.SyncDir(dir)
	return base + ".json", nil
}
