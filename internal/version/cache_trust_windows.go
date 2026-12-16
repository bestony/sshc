//go:build windows

package version

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

var getWindowsPathOwner = defaultGetWindowsPathOwner

func defaultGetWindowsPathOwner(target string) (*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	return owner, err
}

func isTrustedWindowsCacheOwner(owner, currentUser *windows.SID) bool {
	if owner == nil || !owner.IsValid() {
		return false
	}
	if currentUser != nil && owner.Equals(currentUser) {
		return true
	}
	return owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		owner.IsWellKnown(windows.WinLocalSystemSid)
}

func verifyCacheFileTrust(_ *os.File, info os.FileInfo, path string) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("update cache %q is not a regular file", path)
	}
	if issues := safewrite.AuditSSHPermissions(path, filepath.Dir(path), ""); len(issues) > 0 {
		return fmt.Errorf("update cache %q or its directory has overly permissive ACL", path)
	}
	if tokUser, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tokUser != nil && tokUser.User.Sid != nil {
		for _, target := range []string{path, filepath.Dir(path)} {
			owner, err := getWindowsPathOwner(target)
			if err != nil || owner == nil {
				continue
			}
			if !isTrustedWindowsCacheOwner(owner, tokUser.User.Sid) {
				return fmt.Errorf("update cache path %q is not owned by a trusted principal", target)
			}
		}
	}
	return nil
}
