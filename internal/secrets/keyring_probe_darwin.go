//go:build darwin

package secrets

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/zalando/go-keyring"
)

const macSecurityBin = "/usr/bin/security"

type osKeyringDriver struct{}

func defaultKeyringDriver() KeyringDriver {
	return osKeyringDriver{}
}

func (osKeyringDriver) CheckAvailable() error {
	out, err := exec.Command(macSecurityBin, "default-keychain").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("macOS Keychain unavailable: %s", msg)
		}
		return fmt.Errorf("macOS Keychain unavailable: %w", err)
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
	defOut, err := exec.Command(macSecurityBin, "default-keychain").CombinedOutput()
	if err != nil {
		return nil, err
	}
	firstLine := strings.SplitN(strings.TrimSpace(string(defOut)), "\n", 2)[0]
	defaultKeychain := strings.Trim(strings.TrimSpace(firstLine), `"`)
	out, err := exec.Command(macSecurityBin, "dump-keychain", defaultKeychain).CombinedOutput()
	if err != nil {
		return nil, err
	}
	return ParseDarwinDumpKeychain(string(out), service), nil
}
