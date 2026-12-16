//go:build windows

package version

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/bestony/sshc/internal/safewrite"
	"golang.org/x/sys/windows"
)

func verifyCacheFileTrust(_ *os.File, info os.FileInfo, path string) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("update cache %q is not a regular file", path)
	}
	if issues := safewrite.AuditSSHPermissions(path, filepath.Dir(path), ""); len(issues) > 0 {
		return fmt.Errorf("update cache %q or its directory has overly permissive ACL", path)
	}
	if tokUser, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tokUser != nil && tokUser.User.Sid != nil {
		for _, target := range []string{path, filepath.Dir(path)} {
			sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
			if err != nil || sd == nil {
				continue
			}
			owner, _, err := sd.Owner()
			if err == nil && owner != nil && !owner.Equals(tokUser.User.Sid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
				return fmt.Errorf("update cache path %q is not owned by current user", target)
			}
		}
	}
	return nil
}
