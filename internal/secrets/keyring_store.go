package secrets

import (
	"errors"
	"slices"
	"sort"

	"github.com/zalando/go-keyring"
)

// KeyringDriver abstracts the OS credential store for deterministic cross-platform testing.
type KeyringDriver interface {
	CheckAvailable() error
	Set(service, account, secret string) error
	Get(service, account string) (string, error)
	Delete(service, account string) error
	ListUsers(service string) ([]string, error)
}

type keyringStore struct {
	goos   string
	driver KeyringDriver
}

func newKeyringStore(goos string, driver KeyringDriver) *keyringStore {
	return &keyringStore{goos: goos, driver: driver}
}

func (k *keyringStore) Kind() BackendKind { return BackendKeyring }

func (k *keyringStore) Location() string {
	switch k.goos {
	case "darwin":
		return "macOS Keychain"
	case "windows":
		return "Windows Credential Manager"
	case "linux":
		return "Linux Secret Service"
	default:
		return "System Keyring"
	}
}

func (k *keyringStore) CheckAvailable() error {
	if k.driver == nil {
		return &Error{Code: "secret_store_unavailable", Detail: "keyring driver unavailable"}
	}
	if err := k.driver.CheckAvailable(); err != nil {
		return &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	return nil
}

func (k *keyringStore) Set(account string, secret []byte) error {
	if err := ValidateAccount(account); err != nil {
		return err
	}
	if len(secret) == 0 {
		return &Error{Code: "invalid_value", Detail: "password cannot be empty"}
	}
	if err := k.driver.Set(ServiceName, account, string(secret)); err != nil {
		if errors.Is(err, keyring.ErrSetDataTooBig) {
			return &Error{Code: "invalid_value", Detail: err.Error(), Err: err}
		}
		return &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	return nil
}

func (k *keyringStore) Get(account string) ([]byte, error) {
	if err := ValidateAccount(account); err != nil {
		return nil, err
	}
	val, err := k.driver.Get(ServiceName, account)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) || errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	return []byte(val), nil
}

func (k *keyringStore) Delete(account string) (bool, error) {
	if err := ValidateAccount(account); err != nil {
		return false, err
	}
	err := k.driver.Delete(ServiceName, account)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) || errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	return true, nil
}

func (k *keyringStore) List() ([]EntryMeta, error) {
	users, err := k.driver.ListUsers(ServiceName)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) || errors.Is(err, ErrNotFound) {
			return []EntryMeta{}, nil
		}
		return nil, &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	clean := make([]string, 0, len(users))
	for _, u := range users {
		if u == "" {
			continue
		}
		clean = append(clean, u)
	}
	sort.Strings(clean)
	clean = slices.Compact(clean)

	loc := k.Location()
	out := make([]EntryMeta, 0, len(clean))
	for _, acct := range clean {
		out = append(out, EntryMeta{
			Account:  acct,
			Store:    BackendKeyring,
			Location: loc,
		})
	}
	return out, nil
}
