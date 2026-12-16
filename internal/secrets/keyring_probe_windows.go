//go:build windows

package secrets

import (
	"errors"
	"syscall"

	"github.com/zalando/go-keyring"
)

type osKeyringDriver struct{}

func defaultKeyringDriver() KeyringDriver {
	return osKeyringDriver{}
}

func (osKeyringDriver) CheckAvailable() error {
	_, err := keyring.ListUsers(ServiceName)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) && !errors.Is(err, syscall.ERROR_NOT_FOUND) {
		return err
	}
	return nil
}

func (osKeyringDriver) Set(service, account, secret string) error {
	return keyring.Set(service, account, secret)
}

func (osKeyringDriver) Get(service, account string) (string, error) {
	return keyring.Get(service, account)
}

func (osKeyringDriver) Delete(service, account string) error {
	return keyring.Delete(service, account)
}

func (osKeyringDriver) ListUsers(service string) ([]string, error) {
	return keyring.ListUsers(service)
}
