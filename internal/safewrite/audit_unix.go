//go:build !windows

package safewrite

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

func auditPathPermission(p string, wantDir bool, homeDir string, seen map[string]bool) (PermissionIssue, bool) {
	info, err := os.Stat(p)
	if err != nil {
		return PermissionIssue{}, false
	}
	if wantDir {
		if !info.IsDir() {
			return PermissionIssue{}, false
		}
	} else if !info.Mode().IsRegular() {
		return PermissionIssue{}, false
	}

	target := p
	if realPath, err := filepath.EvalSymlinks(p); err == nil && realPath != "" {
		target = realPath
	} else if abs, err := filepath.Abs(p); err == nil {
		target = abs
	}

	kind := PermKindFile
	modeArg := "600"
	if wantDir {
		kind = PermKindDir
		modeArg = "700"
	}

	dedupKey := string(kind) + ":" + filepath.Clean(target)
	if seen[dedupKey] {
		return PermissionIssue{}, false
	}
	seen[dedupKey] = true

	perm := info.Mode().Perm()
	badMode := perm&0o022 != 0
	badOwner := false
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		uid := os.Getuid()
		if st.Uid != 0 && int(st.Uid) != uid {
			badOwner = true
		}
	}
	if !badMode && !badOwner {
		return PermissionIssue{}, false
	}

	fixTarget := target
	// Preserve symlink path display when symlink itself is in homeDir and target is elsewhere,
	// or show target when symlink points to a different file; on Unix chmod follows symlinks,
	// and pointing at the target makes fixing a symlink target explicit.
	fixPath := formatUnixFixPath(fixTarget, homeDir)
	fixCmd := fmt.Sprintf("chmod %s %s", modeArg, fixPath)
	if badOwner {
		fixCmd = fmt.Sprintf("chown $USER %s && chmod %s %s", fixPath, modeArg, fixPath)
	}
	return PermissionIssue{
		Path:     p,
		Target:   target,
		Kind:     kind,
		Mode:     perm,
		BadOwner: badOwner,
		FixCmd:   fixCmd,
	}, true
}
