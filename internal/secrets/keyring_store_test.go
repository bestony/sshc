package secrets

import (
	"errors"
	"reflect"
	"testing"

	"github.com/zalando/go-keyring"
)

type fakeKeyringDriver struct {
	availErr error
	items    map[string]map[string]string
	getCalls int
}

func newFakeKeyringDriver() *fakeKeyringDriver {
	return &fakeKeyringDriver{items: map[string]map[string]string{}}
}

func (d *fakeKeyringDriver) CheckAvailable() error { return d.availErr }

func (d *fakeKeyringDriver) Set(service, account, secret string) error {
	if d.availErr != nil {
		return d.availErr
	}
	if d.items[service] == nil {
		d.items[service] = map[string]string{}
	}
	d.items[service][account] = secret
	return nil
}

func (d *fakeKeyringDriver) Get(service, account string) (string, error) {
	d.getCalls++
	if d.availErr != nil {
		return "", d.availErr
	}
	v, ok := d.items[service][account]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (d *fakeKeyringDriver) Delete(service, account string) error {
	if d.availErr != nil {
		return d.availErr
	}
	if _, ok := d.items[service][account]; !ok {
		return keyring.ErrNotFound
	}
	delete(d.items[service], account)
	return nil
}

func (d *fakeKeyringDriver) ListUsers(service string) ([]string, error) {
	if d.availErr != nil {
		return nil, d.availErr
	}
	var out []string
	for k := range d.items[service] {
		out = append(out, k)
	}
	return out, nil
}

func TestResolveBackendMatrixAcrossPlatforms(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	homeFn := func() (string, error) { return home, nil }
	getenv := func(string) string { return "" }

	// 1. macOS auto -> keyring ("macOS Keychain") when available, unavailable error when broken.
	kr := newFakeKeyringDriver()
	st, err := Resolve(ResolveOptions{Mode: ModeAuto, GOOS: "darwin", Keyring: kr, Getenv: getenv, UserHomeDir: homeFn})
	if err != nil || st.Kind() != BackendKeyring || st.Location() != "macOS Keychain" {
		t.Fatalf("darwin auto = (%v, %v)", st, err)
	}
	broken := &fakeKeyringDriver{availErr: errors.New("keychain locked")}
	var se *Error
	if _, err := Resolve(ResolveOptions{Mode: ModeAuto, GOOS: "darwin", Keyring: broken, Getenv: getenv, UserHomeDir: homeFn}); !errors.As(err, &se) || se.Code != "secret_store_unavailable" {
		t.Fatalf("darwin auto broken = %v, want secret_store_unavailable", err)
	}

	// 2. Windows auto -> keyring ("Windows Credential Manager") when available, unavailable error when broken.
	st, err = Resolve(ResolveOptions{Mode: ModeAuto, GOOS: "windows", Keyring: kr, Getenv: getenv, UserHomeDir: homeFn})
	if err != nil || st.Kind() != BackendKeyring || st.Location() != "Windows Credential Manager" {
		t.Fatalf("windows auto = (%v, %v)", st, err)
	}
	if _, err := Resolve(ResolveOptions{Mode: ModeAuto, GOOS: "windows", Keyring: broken, Getenv: getenv, UserHomeDir: homeFn}); !errors.As(err, &se) || se.Code != "secret_store_unavailable" {
		t.Fatalf("windows auto broken = %v, want secret_store_unavailable", err)
	}

	// 3. Linux auto -> Secret Service when available, falls back to file when unavailable.
	st, err = Resolve(ResolveOptions{Mode: ModeAuto, GOOS: "linux", Keyring: kr, Getenv: getenv, UserHomeDir: homeFn})
	if err != nil || st.Kind() != BackendKeyring || st.Location() != "Linux Secret Service" {
		t.Fatalf("linux auto available = (%v, %v)", st, err)
	}
	st, err = Resolve(ResolveOptions{Mode: ModeAuto, GOOS: "linux", Keyring: broken, Getenv: getenv, UserHomeDir: homeFn})
	if err != nil || st.Kind() != BackendFile {
		t.Fatalf("linux auto fallback = (%v, %v), want file", st, err)
	}

	// 4. Explicit keyring on headless Linux fails with secret_store_unavailable.
	if _, err := Resolve(ResolveOptions{Mode: ModeKeyring, GOOS: "linux", Keyring: broken, Getenv: getenv, UserHomeDir: homeFn}); !errors.As(err, &se) || se.Code != "secret_store_unavailable" {
		t.Fatalf("linux explicit keyring = %v, want secret_store_unavailable", err)
	}
}

func TestKeyringStoreCRUDAndListDoesNotReadSecrets(t *testing.T) {
	t.Parallel()

	drv := newFakeKeyringDriver()
	st := newKeyringStore("darwin", drv)

	if err := st.Set("zeta@host2:22", []byte("pw2")); err != nil {
		t.Fatal(err)
	}
	if err := st.Set("alpha@host1:2222", []byte("pw1")); err != nil {
		t.Fatal(err)
	}
	entries, err := st.List()
	if err != nil {
		t.Fatal(err)
	}
	if drv.getCalls != 0 {
		t.Fatalf("List() called Get() %d times, must never read secret values", drv.getCalls)
	}
	want := []EntryMeta{
		{Account: "alpha@host1:2222", Store: BackendKeyring, Location: "macOS Keychain"},
		{Account: "zeta@host2:22", Store: BackendKeyring, Location: "macOS Keychain"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("List() = %+v, want %+v", entries, want)
	}

	got, err := st.Get("alpha@host1:2222")
	if err != nil || string(got) != "pw1" {
		t.Fatalf("Get = (%q, %v), want pw1", string(got), err)
	}

	removed, err := st.Delete("alpha@host1:2222")
	if err != nil || !removed {
		t.Fatalf("Delete existing = (%v, %v)", removed, err)
	}
	removed, err = st.Delete("alpha@host1:2222")
	if err != nil || removed {
		t.Fatalf("Delete absent = (%v, %v), want (false, nil)", removed, err)
	}
}

func TestParseDarwinDumpKeychain(t *testing.T) {
	t.Parallel()

	// "ops@测试:22" hex-encoded UTF-8 = 6f707340e6b58be8af953a3232
	dump := `keychain: "/Users/dev/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    "acct"<blob>="bai@192.168.1.20:22"
    "svce"<blob>="sshc"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "inet"
attributes:
    "acct"<blob>="ignored@example.com:443"
    "svce"<blob>="sshc"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="other@app:22"
    "svce"<blob>="other-service"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>=0x6f707340e6b58be8af953a3232  "ops@\346\265\213\350\257\225:22"
    "svce"<blob>="sshc"
keychain: "/Users/dev/Library/Keychains/login.keychain-db"
class: "genp"
attributes:
    "acct"<blob>="bai@192.168.1.20:22"
    "svce"<blob>="sshc"
`
	got := ParseDarwinDumpKeychain(dump, "sshc")
	want := []string{"bai@192.168.1.20:22", "ops@测试:22"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseDarwinDumpKeychain = %v, want %v", got, want)
	}
}
