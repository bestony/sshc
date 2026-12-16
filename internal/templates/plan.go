package templates

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"

	"github.com/bestony/sshc/internal/safewrite"
)

// PlanSave prepares an in-memory plan to add or (with force) overwrite a named template.
// It performs zero filesystem writes.
func (s *Snapshot) PlanSave(name string, options []Option, force bool) (*Plan, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	if IsBuiltin(name) {
		return nil, &Error{Code: "template_exists", Detail: name}
	}
	validated := make([]Option, 0, len(options))
	for _, opt := range options {
		v, err := ValidateOption(opt)
		if err != nil {
			return nil, err
		}
		validated = append(validated, v)
	}

	_, exists := s.Templates[name]
	if exists && !force {
		return nil, &Error{Code: "template_exists", Detail: name}
	}

	next := make(map[string][]Option, len(s.Templates)+1)
	for k, v := range s.Templates {
		next[k] = cloneOptions(v)
	}
	next[name] = validated

	return &Plan{
		Command:     "save",
		Name:        name,
		Overwritten: exists,
		Snapshot:    s,
		After:       encodeTOML(next, s.HasBOM, s.EOL),
	}, nil
}

// PlanRemove prepares an in-memory plan to delete an existing named template.
// It performs zero filesystem writes.
func (s *Snapshot) PlanRemove(name string) (*Plan, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	if IsBuiltin(name) {
		return nil, &Error{Code: "template_readonly", Detail: name}
	}
	if _, exists := s.Templates[name]; !exists {
		return nil, &Error{Code: "template_not_found", Detail: name}
	}

	next := make(map[string][]Option, len(s.Templates)-1)
	for k, v := range s.Templates {
		if k == name {
			continue
		}
		next[k] = cloneOptions(v)
	}

	return &Plan{
		Command:  "rm",
		Name:     name,
		Snapshot: s,
		After:    encodeTOML(next, s.HasBOM, s.EOL),
	}, nil
}

// Changed reports whether committing this plan will alter disk bytes.
func (p *Plan) Changed() bool {
	return !p.Snapshot.Existed || !bytes.Equal(p.Snapshot.Raw, p.After)
}

// Diff returns a unified diff between the snapshot bytes and the planned bytes.
func (p *Plan) Diff() string {
	return safewrite.UnifiedDiff(p.Snapshot.Path, p.Snapshot.Raw, p.After, p.Snapshot.Existed, false)
}

// Commit atomically writes the planned templates.toml to disk inside the sshc config directory,
// checking for concurrent modifications under an exclusive file lock and preserving symlinks
// and Unix permissions / Windows ACLs. It never writes to ~/.ssh or ~/.local/state/sshc.
func (p *Plan) Commit() (bool, error) {
	if err := p.check(); err != nil {
		return false, err
	}
	if !p.Changed() {
		return false, nil
	}

	configDir := filepath.Dir(p.Snapshot.Path)
	if err := safewrite.EnsurePrivateDir(configDir); err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}

	lockPath := filepath.Join(configDir, ".templates.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}
	defer lock.Close()
	if err := safewrite.LockFile(lock); err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}

	if err := p.check(); err != nil {
		return false, err
	}

	dest, err := safewrite.Canonical(p.Snapshot.Path)
	if err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}
	parentDir := filepath.Dir(dest)
	if _, statErr := os.Stat(parentDir); errors.Is(statErr, os.ErrNotExist) {
		if err := safewrite.EnsurePrivateDir(parentDir); err != nil {
			return false, &Error{Code: "write_failed", Detail: err.Error()}
		}
	}

	var temp string
	if p.Snapshot.Existed {
		temp, err = safewrite.Stage(parentDir, p.After, p.Snapshot.Info, dest)
	} else {
		temp, err = safewrite.StagePrivate(parentDir, p.After)
	}
	if err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}
	defer os.Remove(temp)

	if err := p.check(); err != nil {
		return false, err
	}
	if err := safewrite.ReplaceFile(temp, dest, p.Snapshot.Existed); err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}
	if err := safewrite.SyncDir(parentDir); err != nil {
		return false, &Error{Code: "write_failed", Detail: err.Error()}
	}
	return true, nil
}

func (p *Plan) check() error {
	dest, err := safewrite.Canonical(p.Snapshot.Path)
	if err != nil {
		return &Error{Code: "concurrent_modification", Detail: p.Snapshot.Path}
	}
	if p.Snapshot.Canonical != "" && !safewrite.SamePath(dest, p.Snapshot.Canonical) {
		return &Error{Code: "concurrent_modification", Detail: p.Snapshot.Path}
	}

	cur, err := os.ReadFile(dest)
	exists := true
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			exists = false
			cur = nil
		} else {
			return &Error{Code: "write_failed", Detail: err.Error()}
		}
	}
	if exists != p.Snapshot.Existed || !bytes.Equal(cur, p.Snapshot.Raw) {
		return &Error{Code: "concurrent_modification", Detail: p.Snapshot.Path}
	}
	if p.Snapshot.Existed {
		perms, err := safewrite.Permissions(dest)
		if err != nil || perms != p.Snapshot.Permissions {
			return &Error{Code: "concurrent_modification", Detail: p.Snapshot.Path}
		}
		info, err := os.Stat(dest)
		if err != nil || !os.SameFile(info, p.Snapshot.Info) || info.Mode() != p.Snapshot.Info.Mode() {
			return &Error{Code: "concurrent_modification", Detail: p.Snapshot.Path}
		}
	}
	return nil
}
