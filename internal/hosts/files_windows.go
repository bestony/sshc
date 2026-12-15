package hosts

import (
	"fmt"
	"golang.org/x/sys/windows"
	"os"
	"unsafe"
)

func lockFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{})
}

// Move within one directory so that Windows keeps the staged file's exact
// security descriptor. ReplaceFileW would merge inherited ACEs into its DACL.
func replaceFile(temp, dest string, exists bool) error {
	a, e := windows.UTF16PtrFromString(temp)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(dest)
	if e != nil {
		return e
	}
	flags := uint32(windows.MOVEFILE_WRITE_THROUGH)
	if exists {
		flags |= windows.MOVEFILE_REPLACE_EXISTING
	}
	return windows.MoveFileEx(a, b, flags)
}

const descriptorParts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

func copyPermissions(source, destination string) error {
	sd, e := windows.GetNamedSecurityInfo(source, windows.SE_FILE_OBJECT, descriptorParts)
	if e != nil {
		return e
	}
	want := sd.String()
	have, e := permissions(destination)
	if e != nil || have == want {
		return e
	}
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	group, _, e := sd.Group()
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	control, _, e := sd.Control()
	if e != nil {
		return e
	}
	flags := windows.SECURITY_INFORMATION(descriptorParts)
	if control&windows.SE_DACL_PROTECTED != 0 {
		flags |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		flags |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if e = windows.SetNamedSecurityInfo(destination, windows.SE_FILE_OBJECT, flags, owner, group, acl, nil); e != nil {
		return e
	}
	have, e = permissions(destination)
	if e != nil {
		return e
	}
	if have != want {
		return fmt.Errorf("cannot preserve security descriptor for %s", source)
	}
	return nil
}
func preserve(f *os.File, info os.FileInfo, source string) error {
	if e := copyPermissions(source, f.Name()); e != nil {
		return e
	}
	return f.Chmod(info.Mode())
}
func protectNewFile(f *os.File) error {
	u, e := windows.GetCurrentProcessToken().GetTokenUser()
	if e != nil {
		return e
	}
	sd, e := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")")
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	return windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
func syncDir(string) error { return nil }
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
