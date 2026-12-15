//go:build windows

package safewrite

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const windowsSpecificWriteMask windows.ACCESS_MASK = windows.FILE_WRITE_DATA |
	windows.FILE_APPEND_DATA |
	windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES |
	windows.WRITE_DAC |
	windows.WRITE_OWNER

func expandWriteBits(mask windows.ACCESS_MASK) windows.ACCESS_MASK {
	out := mask & windowsSpecificWriteMask
	if mask&windows.GENERIC_ALL != 0 {
		out |= windowsSpecificWriteMask
	}
	if mask&windows.GENERIC_WRITE != 0 {
		out |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES
	}
	return out
}

func isAllowedWriteSID(sid, currentUserSID, ownerSID *windows.SID) bool {
	if sid == nil || !sid.IsValid() {
		return true
	}
	if currentUserSID != nil && sid.Equals(currentUserSID) {
		return true
	}
	if ownerSID != nil && sid.Equals(ownerSID) {
		return true
	}
	if sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
		sid.IsWellKnown(windows.WinCreatorOwnerSid) {
		return true
	}
	return false
}

func auditPathPermission(p string, wantDir bool, _ string, seen map[string]bool) (PermissionIssue, bool) {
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
	if wantDir {
		kind = PermKindDir
	}
	dedupKey := string(kind) + ":" + strings.ToLower(filepath.Clean(target))
	if seen[dedupKey] {
		return PermissionIssue{}, false
	}
	seen[dedupKey] = true

	sd, err := windows.GetNamedSecurityInfo(
		target,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return PermissionIssue{}, false
	}

	var currentUserSID *windows.SID
	if tokUser, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tokUser != nil {
		currentUserSID = tokUser.User.Sid
	}
	ownerSID, _, _ := sd.Owner()

	if !hasOverlyPermissiveWriteDACL(sd, currentUserSID, ownerSID) {
		return PermissionIssue{}, false
	}

	var fixCmd string
	if wantDir {
		fixCmd = fmt.Sprintf(`icacls "%s" /inheritance:r /grant:r "%%USERNAME%%:(OI)(CI)(F)"`, target)
	} else {
		fixCmd = fmt.Sprintf(`icacls "%s" /inheritance:r /grant:r "%%USERNAME%%:(F)"`, target)
	}
	return PermissionIssue{
		Path:   p,
		Target: target,
		Kind:   kind,
		FixCmd: fixCmd,
	}, true
}

func hasOverlyPermissiveWriteDACL(sd *windows.SECURITY_DESCRIPTOR, currentUserSID, ownerSID *windows.SID) bool {
	control, _, err := sd.Control()
	if err != nil {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return false
	}
	if control&windows.SE_DACL_PRESENT != 0 && dacl == nil {
		// An explicit NULL DACL grants unrestricted access to Everyone.
		return true
	}
	if dacl == nil {
		return false
	}

	denied := make(map[string]windows.ACCESS_MASK)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			continue
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			continue
		}
		writeBits := expandWriteBits(ace.Mask)
		if writeBits == 0 {
			continue
		}
		sidStr := sid.String()
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			denied[sidStr] |= writeBits
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if isAllowedWriteSID(sid, currentUserSID, ownerSID) {
				continue
			}
			if writeBits&^denied[sidStr] != 0 {
				return true
			}
		}
	}
	return false
}
