package manpages

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Write atomically writes every planned man page under plan.Dir/man1 and plan.Dir/man5.
// Temporary files are created in the target section directory with a leading dot (.)
// and cleaned up automatically on failure.
func Write(plan *PlanResult) error {
	if plan == nil {
		return &WriteError{Op: "write", Err: errors.New("nil man page plan")}
	}

	// Follow symlinks when validating the destination root so a symlink to a writable
	// directory works while keeping the symlink itself intact.
	if info, err := os.Stat(plan.Dir); err == nil {
		if !info.IsDir() {
			return &WriteError{Path: plan.Dir, Op: "stat", Err: errors.New("destination path is not a directory")}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return &WriteError{Path: plan.Dir, Op: "stat", Err: err}
	}

	for _, sec := range plan.Sections {
		secDir := filepath.Join(plan.Dir, sec)
		if info, err := os.Stat(secDir); err == nil {
			if !info.IsDir() {
				return &WriteError{Path: secDir, Op: "mkdir", Err: errors.New("section path is not a directory")}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return &WriteError{Path: secDir, Op: "stat", Err: err}
		}
		if err := os.MkdirAll(secDir, 0o755); err != nil {
			return &WriteError{Path: secDir, Op: "mkdir", Err: err}
		}
	}

	for _, page := range plan.Pages {
		if err := atomicWritePage(page.AbsPath, page.Content); err != nil {
			return err
		}
	}
	return nil
}

func atomicWritePage(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	base := filepath.Base(dst)
	pattern := fmt.Sprintf(".%s.sshc-tmp-*", base)

	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return &WriteError{Path: dst, Op: "create temp", Err: err}
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return &WriteError{Path: dst, Op: "write", Err: err}
	}
	if err := tmp.Sync(); err != nil {
		return &WriteError{Path: dst, Op: "sync", Err: err}
	}
	if err := setManFileMode(tmp); err != nil {
		return &WriteError{Path: dst, Op: "chmod", Err: err}
	}
	if err := tmp.Close(); err != nil {
		return &WriteError{Path: dst, Op: "close", Err: err}
	}
	if err := replaceManFile(tmpPath, dst); err != nil {
		return &WriteError{Path: dst, Op: "replace", Err: err}
	}
	committed = true
	return nil
}
