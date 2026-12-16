package version

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
)

const (
	// BackgroundCheckTimeout is the end-to-end timeout applied to detached background update checks.
	BackgroundCheckTimeout = 3 * time.Second
	// UpdateCheckInterval is the minimum interval between background update checks.
	UpdateCheckInterval = 24 * time.Hour
	// DefaultReleasesPageURL is the fallback GitHub Releases URL shown when no package manager is detected.
	DefaultReleasesPageURL = "https://github.com/bestony/sshc/releases/latest"
	// UpdateCacheFilename is the filename stored under $XDG_STATE_HOME/sshc/.
	UpdateCacheFilename = "update-check.json"

	updateLockFilename = ".update-check.lock"
	maxCacheBytes      = 64 << 10 // 64 KiB
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// UpdateCache holds the locally persisted daily update check result.
type UpdateCache struct {
	CheckedAt  time.Time `json:"checked_at"`
	Latest     string    `json:"latest,omitempty"`
	ReleaseURL string    `json:"release_url,omitempty"`
}

// CacheEvaluation describes whether a background refresh should run and whether an upgrade
// notice should be shown based on the local cache alone.
type CacheEvaluation struct {
	NeedsRefresh    bool
	UpdateAvailable bool
	Latest          SemVer
	ReleaseURL      string
}

// RefreshOptions configures RefreshUpdateCache for CLI, GUI, and deterministic test callers.
type RefreshOptions struct {
	CachePath   string
	Getenv      func(string) string
	UserHomeDir func() (string, error)
	CheckOpts   CheckOptions
	Now         func() time.Time
}

// ResolveUpdateCachePath resolves $XDG_STATE_HOME/sshc/update-check.json (defaulting to
// ~/.local/state/sshc/update-check.json uniformly across Linux, macOS, and Windows, never using
// Windows AppData or macOS Application Support) and rejects paths overlapping ~/.ssh.
func ResolveUpdateCachePath(getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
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
				return "", fmt.Errorf("unable to resolve update check state path: %w", homeErr)
			}
			return "", errors.New("unable to resolve update check state path: empty home directory")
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
			return "", fmt.Errorf("update check state path overlaps SSH configuration: %s", stateDir)
		}
	}

	return filepath.Join(stateDir, UpdateCacheFilename), nil
}

// ReadUpdateCache reads and validates the local update check cache strictly read-only.
// It tolerates an optional UTF-8 BOM and CRLF/LF line endings without modifying disk files.
func ReadUpdateCache(path string) (*UpdateCache, error) {
	if path == "" {
		return nil, errors.New("empty update cache path")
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
		return nil, fmt.Errorf("update cache path %q is a directory", path)
	}
	if err := verifyCacheFileTrust(f, info, path); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxCacheBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCacheBytes {
		return nil, errors.New("update cache file exceeds size limit")
	}

	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("update cache is not a JSON object")
	}

	var cache UpdateCache
	if err := json.Unmarshal(trimmed, &cache); err != nil {
		return nil, err
	}
	if cache.CheckedAt.IsZero() {
		return nil, errors.New("update cache missing checked_at")
	}

	if cache.Latest != "" {
		parsed, err := Parse(strings.TrimPrefix(cache.Latest, "v"))
		if err != nil || parsed.PreRelease != "" || parsed.Build != "" {
			return nil, fmt.Errorf("invalid cached latest version %q", cache.Latest)
		}
		cache.Latest = parsed.String()
	}

	if cache.ReleaseURL != "" && !isTrustedReleaseURL(cache.ReleaseURL) {
		cache.ReleaseURL = ""
	}

	return &cache, nil
}

// EvaluateCache evaluates freshness (24-hour interval) and whether a newer stable release is available.
// Development builds (0.0.0-dev) never compare versions or report UpdateAvailable.
func EvaluateCache(current SemVer, cache *UpdateCache, now time.Time) CacheEvaluation {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if cache == nil || cache.CheckedAt.IsZero() {
		return CacheEvaluation{NeedsRefresh: true}
	}

	age := now.Sub(cache.CheckedAt)
	eval := CacheEvaluation{
		NeedsRefresh: age >= UpdateCheckInterval || age <= -UpdateCheckInterval,
	}

	if !current.IsDev() && cache.Latest != "" {
		if latest, err := Parse(strings.TrimPrefix(cache.Latest, "v")); err == nil && latest.PreRelease == "" && latest.Build == "" {
			if latest.Compare(current) > 0 {
				eval.UpdateAvailable = true
				eval.Latest = latest
				if isTrustedReleaseURL(cache.ReleaseURL) {
					eval.ReleaseURL = cache.ReleaseURL
				} else {
					eval.ReleaseURL = DefaultReleasesPageURL
				}
			}
		}
	}

	return eval
}

// RefreshUpdateCache refreshes update-check.json using a non-blocking lock, 3-second timeout,
// and dot-prefixed atomic replacement with private user-only permissions.
// On network/API failure it still records checked_at (preserving any prior valid latest/release_url)
// so background checks do not retry until 24 hours later.
func RefreshUpdateCache(ctx context.Context, current SemVer, opts RefreshOptions) error {
	cachePath := opts.CachePath
	if cachePath == "" {
		var err error
		cachePath, err = ResolveUpdateCachePath(opts.Getenv, opts.UserHomeDir)
		if err != nil {
			return err
		}
	} else {
		canonical, err := safewrite.Canonical(cachePath)
		if err != nil {
			return err
		}
		cachePath = canonical
		userHomeDir := opts.UserHomeDir
		if userHomeDir == nil {
			userHomeDir = os.UserHomeDir
		}
		if home, err := userHomeDir(); err == nil && home != "" {
			if sshDir, err := safewrite.Canonical(filepath.Join(home, ".ssh")); err == nil {
				if safewrite.Under(sshDir, filepath.Dir(cachePath)) {
					return fmt.Errorf("update check state path overlaps SSH configuration: %s", filepath.Dir(cachePath))
				}
			}
		}
	}

	stateDir := filepath.Dir(cachePath)
	if err := safewrite.EnsurePrivateDir(stateDir); err != nil {
		return err
	}

	lockPath := filepath.Join(stateDir, updateLockFilename)
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lockFile.Close()
	if err := safewrite.PrivateFileHandle(lockFile); err != nil {
		return err
	}

	locked, err := safewrite.TryLockFile(lockFile)
	if err != nil {
		return err
	}
	if !locked {
		// Another background refresh process is already running.
		return nil
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	existing, readErr := ReadUpdateCache(cachePath)
	if readErr == nil && existing != nil {
		if !EvaluateCache(current, existing, now).NeedsRefresh {
			return nil
		}
	}

	checkOpts := opts.CheckOpts
	if checkOpts.Timeout <= 0 {
		checkOpts.Timeout = BackgroundCheckTimeout
	}

	res, checkErr := CheckLatest(ctx, current, checkOpts)

	next := UpdateCache{CheckedAt: now}
	if checkErr == nil && res != nil {
		next.Latest = res.Latest.String()
		next.ReleaseURL = res.ReleaseURL
	} else if readErr == nil && existing != nil {
		next.Latest = existing.Latest
		next.ReleaseURL = existing.ReleaseURL
	}

	if err := writeUpdateCacheAtomic(cachePath, next); err != nil {
		return err
	}
	return checkErr
}

func writeUpdateCacheAtomic(cachePath string, cache UpdateCache) error {
	payload, err := json.Marshal(cache)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	dest, err := safewrite.Canonical(cachePath)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dest)

	_, statErr := os.Lstat(dest)
	existed := statErr == nil

	temp, err := safewrite.StagePrivate(dir, payload)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temp)
		}
	}()

	if err := safewrite.ReplaceFile(temp, dest, existed); err != nil {
		return err
	}
	cleanup = false
	return safewrite.SyncDir(dir)
}

func isTrustedReleaseURL(raw string) bool {
	if raw == "" {
		return false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Host, "github.com") {
		return false
	}
	return parsed.Path == "/bestony/sshc/releases" || strings.HasPrefix(parsed.Path, "/bestony/sshc/releases/")
}
