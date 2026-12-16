package version

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bestony/sshc/internal/safewrite"
)

const (
	// InstallRecordFilename is written by the official install scripts under $XDG_STATE_HOME/sshc/.
	InstallRecordFilename = "install.json"

	// UnixInstallUpgradeCommand is the official one-line upgrade command for Linux and macOS.
	UnixInstallUpgradeCommand = "curl -fsSL https://github.com/bestony/sshc/releases/latest/download/install.sh | sh"

	// WindowsInstallUpgradeCommand is the official one-line upgrade command for Windows PowerShell.
	WindowsInstallUpgradeCommand = "irm https://github.com/bestony/sshc/releases/latest/download/install.ps1 | iex"
)

// InstallRecord holds the subset of installer metadata read by sshc to detect
// one-line script installations without modifying disk state.
type InstallRecord struct {
	SchemaVersion int    `json:"schema_version"`
	Installer     string `json:"installer,omitempty"`
	Version       string `json:"version,omitempty"`
	OS            string `json:"os,omitempty"`
	Arch          string `json:"arch,omitempty"`
	InstallDir    string `json:"install_dir,omitempty"`
	BinaryPath    string `json:"binary_path,omitempty"`
}

// ResolveInstallRecordPath resolves $XDG_STATE_HOME/sshc/install.json (defaulting to
// ~/.local/state/sshc/install.json uniformly across Linux, macOS, and Windows, never using
// Windows AppData or macOS Application Support) and rejects paths overlapping ~/.ssh.
func ResolveInstallRecordPath(getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}

	home, homeErr := userHomeDir()
	base := getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		if homeErr != nil || home == "" {
			if homeErr != nil {
				return "", fmt.Errorf("unable to resolve install record state path: %w", homeErr)
			}
			return "", errors.New("unable to resolve install record state path: empty home directory")
		}
		base = filepath.Join(home, ".local", "state")
	}

	stateDir, err := safewrite.Canonical(filepath.Join(base, "sshc"))
	if err != nil {
		return "", err
	}

	if homeErr == nil && home != "" {
		sshDir, err := safewrite.Canonical(filepath.Join(home, ".ssh"))
		if err != nil {
			return "", err
		}
		if safewrite.Under(sshDir, stateDir) {
			return "", fmt.Errorf("install record state path overlaps SSH configuration: %s", stateDir)
		}
	}

	return filepath.Join(stateDir, InstallRecordFilename), nil
}

// ReadInstallRecord reads and validates install.json strictly read-only.
// It enforces the same owner/permission trust boundary as update-check.json and
// tolerates an optional UTF-8 BOM and CRLF/LF line endings without modifying disk files.
func ReadInstallRecord(path string) (*InstallRecord, error) {
	if path == "" {
		return nil, errors.New("empty install record path")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("install record path %q is a directory", path)
	}
	if err := verifyCacheFileTrust(f, info, path); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxCacheBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCacheBytes {
		return nil, errors.New("install record file exceeds size limit")
	}

	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("install record is not a JSON object")
	}

	var rec InstallRecord
	if err := json.Unmarshal(trimmed, &rec); err != nil {
		return nil, err
	}
	rec.BinaryPath = strings.TrimSpace(rec.BinaryPath)
	rec.InstallDir = strings.TrimSpace(rec.InstallDir)
	if rec.BinaryPath == "" {
		return nil, errors.New("install record missing binary_path")
	}
	return &rec, nil
}
