//go:build windows

package safewrite

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// LockFile acquires an exclusive lock on f.
func LockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{})
}

// TryLockFile attempts to acquire an exclusive non-blocking lock on f.
// It returns (false, nil) when another handle already holds the lock.
func TryLockFile(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return false, err
}

// ReplaceFile moves temp onto dest within one directory so Windows keeps the staged
// file's exact security descriptor. ReplaceFileW would merge inherited ACEs into its DACL.
func ReplaceFile(temp, dest string, exists bool) error {
	a, err := windows.UTF16PtrFromString(temp)
	if err != nil {
		return err
	}
	b, err := windows.UTF16PtrFromString(dest)
	if err != nil {
		return err
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if exists {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(a, b, flags)
}

const descriptorParts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

// CopyPermissions copies the exact owner, group, and DACL (including protected flag)
// from source onto destination.
func CopyPermissions(source, destination string) error {
	sd, err := windows.GetNamedSecurityInfo(source, windows.SE_FILE_OBJECT, descriptorParts)
	if err != nil {
		return err
	}
	want := sd.String()
	have, err := Permissions(destination)
	if err != nil || have == want {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	group, _, err := sd.Group()
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	flags := windows.SECURITY_INFORMATION(descriptorParts)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		flags |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err = windows.SetNamedSecurityInfo(destination, windows.SE_FILE_OBJECT, flags, owner, group, acl, nil); err != nil {
		return err
	}
	have, err = Permissions(destination)
	if err != nil {
		return err
	}
	if have != want {
		return fmt.Errorf("cannot preserve security descriptor for %s", source)
	}
	return nil
}

// Preserve copies Windows security descriptor and basic mode bits onto f.
func Preserve(f *os.File, info os.FileInfo, source string) error {
	if err := CopyPermissions(source, f.Name()); err != nil {
		return err
	}
	return f.Chmod(info.Mode())
}

// SyncDir is a no-op on Windows (MoveFileEx uses MOVEFILE_WRITE_THROUGH).
func SyncDir(string) error { return nil }

// PrivateDir creates dir (if missing) and enforces a protected DACL granting full
// control exclusively to the current user SID.
func PrivateDir(dir string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	err = windows.CreateDirectory(path, &sa)
	if err == nil {
		return nil
	}
	if !os.IsExist(err) {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return os.ErrPermission
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// PrivateFile enforces a protected DACL granting full control exclusively to the current
// user SID, satisfying OpenSSH 8.1+ private key permission checks on Windows.
func PrivateFile(path string) error {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

// PrivateFileHandle enforces a protected user-only DACL on f's backing path.
func PrivateFileHandle(f *os.File) error {
	return PrivateFile(f.Name())
}

// Permissions returns the SDDL string of path's owner, group, and DACL.
func Permissions(path string) (string, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, descriptorParts)
	if err != nil {
		return "", err
	}
	return sd.String(), nil
}
