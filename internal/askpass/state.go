package askpass

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bestony/sshc/internal/safewrite"
	sc "github.com/bestony/sshc/internal/sshconfig"
)

type markerRecord struct {
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

// ResolveStateDir resolves $XDG_STATE_HOME/sshc/askpass (defaulting to ~/.local/state/sshc/askpass
// uniformly on Linux, macOS, and Windows) and rejects any path overlapping ~/.ssh or an Include dir.
func ResolveStateDir(tree *sc.ConfigTree, getenv func(string) string, userHomeDir func() (string, error)) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	if userHomeDir == nil {
		userHomeDir = os.UserHomeDir
	}
	home, err := userHomeDir()
	if err != nil {
		return "", err
	}
	base := getenv("XDG_STATE_HOME")
	if !filepath.IsAbs(base) {
		base = filepath.Join(home, ".local", "state")
	}
	dir, err := safewrite.Canonical(filepath.Join(base, "sshc", "askpass"))
	if err != nil {
		return "", err
	}

	forbidden := []string{filepath.Join(home, ".ssh")}
	if tree != nil {
		for _, d := range tree.Files {
			for _, v := range d.AllDirectives() {
				if v.Include == nil {
					continue
				}
				for _, entry := range v.Include.Entries {
					p := filepath.Dir(entry.Resolved)
					for strings.ContainsAny(p, "*?[") {
						p = filepath.Dir(p)
					}
					forbidden = append(forbidden, p)
					for _, child := range entry.Documents {
						forbidden = append(forbidden, filepath.Dir(child.Canonical))
					}
				}
			}
		}
	}
	for _, p := range forbidden {
		dest, err := safewrite.Canonical(p)
		if err != nil {
			return "", err
		}
		if safewrite.Under(dest, dir) {
			return "", fmt.Errorf("askpass state path overlaps SSH configuration: %s", dir)
		}
	}
	return dir, nil
}

// SessionKey derives a stable identifier for a single SSH connection:
// prefers explicit SSHC_ASKPASS_SESSION (set by sshc connect), falling back
// to parent PID + parent start time for direct ssh/scp/git invocations.
func SessionKey(sessionEnv string, parent ParentInfo) string {
	if s := strings.TrimSpace(sessionEnv); s != "" {
		return "sess:" + s
	}
	if parent.PID > 0 && strings.TrimSpace(parent.StartID) != "" {
		return fmt.Sprintf("proc:%d:%s", parent.PID, strings.TrimSpace(parent.StartID))
	}
	if parent.PID > 0 {
		return fmt.Sprintf("pid:%d", parent.PID)
	}
	return "pid:0"
}

// MarkerFilename returns the sanitized SHA-256 filename for sessionKey.
func MarkerFilename(sessionKey string) string {
	sum := sha256.Sum256([]byte(sessionKey))
	return hex.EncodeToString(sum[:]) + ".mark"
}

// StateStore manages 60-second single-response marker files under $XDG_STATE_HOME/sshc/askpass.
type StateStore struct {
	Now func() time.Time
	TTL time.Duration
}

func (s StateStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s StateStore) ttl() time.Duration {
	if s.TTL > 0 {
		return s.TTL
	}
	return MarkerTTL
}

// Cleanup lazily deletes any expired .mark files in dir. Missing directories are ignored.
func (s StateStore) Cleanup(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := s.now()
	ttl := s.ttl()
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".mark") {
			continue
		}
		full := filepath.Join(dir, name)
		if expired, _ := isMarkerExpired(full, now, ttl); expired {
			_ = os.Remove(full)
		}
	}
}

// IsConsumed reports whether sessionKey already has an unexpired marker in dir.
// It performs lazy cleanup of expired markers and does not create dir if absent.
func (s StateStore) IsConsumed(dir, sessionKey string) (bool, error) {
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	s.Cleanup(dir)
	target := filepath.Join(dir, MarkerFilename(sessionKey))
	expired, exists := isMarkerExpired(target, s.now(), s.ttl())
	if !exists {
		return false, nil
	}
	if expired {
		_ = os.Remove(target)
		return false, nil
	}
	return true, nil
}

// Claim atomically records a single-response marker for sessionKey if no valid
// unexpired marker already exists. Returns (true, nil) when freshly claimed, or
// (false, nil) when already consumed within the TTL window.
func (s StateStore) Claim(dir, sessionKey string) (bool, error) {
	if err := safewrite.EnsurePrivateDir(dir); err != nil {
		return false, err
	}
	lockPath := filepath.Join(dir, ".lock")
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false, err
	}
	defer lockFile.Close()
	_ = safewrite.PrivateFileHandle(lockFile)
	if err := safewrite.LockFile(lockFile); err != nil {
		return false, err
	}

	s.Cleanup(dir)
	now := s.now()
	ttl := s.ttl()
	target := filepath.Join(dir, MarkerFilename(sessionKey))
	if expired, exists := isMarkerExpired(target, now, ttl); exists && !expired {
		return false, nil
	}

	rec := markerRecord{
		CreatedAt: now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(ttl).Format(time.RFC3339Nano),
	}
	payload, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	payload = append(payload, '\n')

	tmp, err := safewrite.StagePrivate(dir, payload)
	if err != nil {
		return false, err
	}
	_, statErr := os.Stat(target)
	existed := statErr == nil
	if err := safewrite.ReplaceFile(tmp, target, existed); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	_ = safewrite.SyncDir(dir)
	return true, nil
}

func isMarkerExpired(path string, now time.Time, ttl time.Duration) (expired bool, exists bool) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, false
	}
	if !info.Mode().IsRegular() {
		return true, true
	}
	if data, err := os.ReadFile(path); err == nil {
		var rec markerRecord
		if json.Unmarshal(data, &rec) == nil && rec.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339Nano, rec.ExpiresAt); err == nil {
				return !exp.After(now), true
			}
		}
	}
	// Fallback to ModTime if marker file content cannot be parsed.
	return !info.ModTime().UTC().Add(ttl).After(now), true
}
