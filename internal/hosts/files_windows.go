package hosts

import (
	"golang.org/x/sys/windows"
	"os"
	"unsafe"
)

func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{})
}

// ReplaceFileW merges the destination's ACL with the replacement and fails if
// it cannot preserve security metadata (no ignore-merge-errors flag).
var replace = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

func replaceFile(temp, dest string, exists bool) error {
	a, e := windows.UTF16PtrFromString(temp)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(dest)
	if e != nil {
		return e
	}
	if !exists {
		return windows.MoveFileEx(a, b, windows.MOVEFILE_WRITE_THROUGH)
	}
	ret, _, e := replace.Call(uintptr(unsafe.Pointer(b)), uintptr(unsafe.Pointer(a)), 0, 0, 0, 0)
	if ret == 0 {
		return e
	}
	return nil
}
func preserve(f *os.File, info os.FileInfo) error { return f.Chmod(info.Mode()) }
func syncDir(string) error                        { return nil }
func privateDir(dir string) error {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + u.User.Sid.String() + ")")
	if e != nil {
		return e
	}
	path, e := windows.UTF16PtrFromString(dir)
	if e != nil {
		return e
	}
	sa := windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(sa))
	e = windows.CreateDirectory(path, &sa)
	if e == nil {
		return nil
	}
	if !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	if !st.IsDir() {
		return os.ErrPermission
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func permissions(path string) (string, error) {
	sd, e := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return "", e
	}
	return sd.String(), nil
}
