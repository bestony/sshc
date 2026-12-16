//go:build linux

package secrets

import (
	"errors"
	"os"
	"time"

	"github.com/zalando/go-keyring"
	ss "github.com/zalando/go-keyring/secret_service"
)

type osKeyringDriver struct{}

func defaultKeyringDriver() KeyringDriver {
	return osKeyringDriver{}
}

func (osKeyringDriver) CheckAvailable() error {
	// Fast check: without a D-Bus session bus address or runtime bus socket, Secret Service is unavailable.
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		xdgRuntime := os.Getenv("XDG_RUNTIME_DIR")
		if xdgRuntime == "" {
			return errors.New("no D-Bus session bus available")
		}
		if _, err := os.Stat(xdgRuntime + "/bus"); err != nil {
			return errors.New("no D-Bus session bus available")
		}
	}

	done := make(chan error, 1)
	go func() {
		svc, err := ss.NewSecretService()
		if err != nil {
			done <- err
			return
		}
		session, err := svc.OpenSession()
		if err != nil {
			done <- err
			return
		}
		defer svc.Close(session)
		col := svc.GetLoginCollection()
		if col == nil {
			done <- errors.New("default Secret Service collection unavailable")
			return
		}
		// Probe SearchItems to verify the default collection responds (without triggering secret reads).
		if _, err := svc.SearchItems(col, map[string]string{"service": ServiceName}); err != nil {
			done <- err
			return
		}
		done <- nil
	}()

	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		return errors.New("timed out connecting to Linux Secret Service")
	}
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
