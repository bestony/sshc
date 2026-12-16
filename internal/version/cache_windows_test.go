//go:build windows

package version

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRefreshUpdateCacheWindowsPrivateDACL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }
	envFn := func(k string) string {
		switch k {
		case "APPDATA":
			return filepath.Join(home, "AppData", "Roaming")
		case "LOCALAPPDATA":
			return filepath.Join(home, "AppData", "Local")
		default:
			return ""
		}
	}

	v100, _ := Parse("1.0.0")
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) },
	}); err != nil {
		t.Fatalf("RefreshUpdateCache windows: %v", err)
	}

	cachePath, err := ResolveUpdateCachePath(envFn, homeFn)
	if err != nil {
		t.Fatal(err)
	}
	const parts = windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	for _, p := range []string{filepath.Dir(cachePath), cachePath} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, parts)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo(%q): %v", p, err)
		}
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected protected current-user DACL on %q, err=%v SDDL=%s", p, err, sd.String())
		}
	}
}

func TestReadUpdateCacheWindowsLocalSystemOwnedDirTrusted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"tag_name":"v1.2.0","html_url":"https://github.com/bestony/sshc/releases/tag/v1.2.0"}`)
	}))
	defer srv.Close()

	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }
	envFn := func(string) string { return "" }
	v100, _ := Parse("1.0.0")
	if err := RefreshUpdateCache(context.Background(), v100, RefreshOptions{
		Getenv:      envFn,
		UserHomeDir: homeFn,
		CheckOpts:   CheckOptions{EndpointURL: srv.URL},
		Now:         func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) },
	}); err != nil {
		t.Fatalf("RefreshUpdateCache: %v", err)
	}

	cachePath, err := ResolveUpdateCachePath(envFn, homeFn)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Dir(cachePath)

	localSystemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(LocalSystem): %v", err)
	}
	builtinUsersSID, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(BuiltinUsers): %v", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(BuiltinAdministrators): %v", err)
	}
	tokUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tokUser == nil || tokUser.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}

	if !isTrustedWindowsCacheOwner(tokUser.User.Sid, tokUser.User.Sid) ||
		!isTrustedWindowsCacheOwner(localSystemSID, tokUser.User.Sid) ||
		!isTrustedWindowsCacheOwner(adminsSID, tokUser.User.Sid) {
		t.Fatalf("expected current user, LocalSystem, and Builtin Administrators to be trusted owners")
	}
	if isTrustedWindowsCacheOwner(builtinUsersSID, tokUser.User.Sid) || isTrustedWindowsCacheOwner(nil, tokUser.User.Sid) {
		t.Fatalf("expected Builtin Users and nil owner to be rejected")
	}

	origOwnerFn := getWindowsPathOwner
	t.Cleanup(func() { getWindowsPathOwner = origOwnerFn })

	// LocalSystem-owned directory with private DACL + user-owned cache file must be accepted.
	getWindowsPathOwner = func(target string) (*windows.SID, error) {
		if filepath.Clean(target) == filepath.Clean(cacheDir) {
			return localSystemSID, nil
		}
		return origOwnerFn(target)
	}
	cache, err := ReadUpdateCache(cachePath)
	if err != nil || cache.Latest != "1.2.0" {
		t.Fatalf("ReadUpdateCache under LocalSystem-owned dir = (%+v, %v), want latest=1.2.0 err=nil", cache, err)
	}

	// Untrusted owner on the state directory must still be rejected.
	getWindowsPathOwner = func(target string) (*windows.SID, error) {
		if filepath.Clean(target) == filepath.Clean(cacheDir) {
			return builtinUsersSID, nil
		}
		return origOwnerFn(target)
	}
	if cache, err := ReadUpdateCache(cachePath); err == nil {
		t.Fatalf("expected untrusted directory owner to be rejected, got %+v", cache)
	}
}
