//go:build !linux && !darwin && !windows

package secrets

import "github.com/zalando/go-keyring"

type osKeyringDriver struct{}

func defaultKeyringDriver() KeyringDriver {
	return osKeyringDriver{}
}

func (osKeyringDriver) CheckAvailable() error {
	_, err := keyring.ListUsers(ServiceName)
	return err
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
