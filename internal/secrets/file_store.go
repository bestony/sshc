package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/bestony/sshc/internal/safewrite"
)

const (
	identityFileName = "identity.age"
	secretsFileName  = "secrets.age"
	lockFileName     = ".secrets.lock"
	payloadVersion   = 1
)

type secretsPayload struct {
	Version int               `json:"version"`
	Entries map[string]string `json:"entries"`
}

type fileStore struct {
	getenv      func(string) string
	userHomeDir func() (string, error)
	prompter    Prompter
	cache       IdentityCache
	now         func() time.Time
}

func newFileStore(
	getenv func(string) string,
	userHomeDir func() (string, error),
	prompter Prompter,
	cache IdentityCache,
	now func() time.Time,
) *fileStore {
	if cache == nil {
		cache = defaultIdentityCache()
	}
	if now == nil {
		now = time.Now
	}
	return &fileStore{
		getenv:      getenv,
		userHomeDir: userHomeDir,
		prompter:    prompter,
		cache:       cache,
		now:         now,
	}
}

func (f *fileStore) Kind() BackendKind { return BackendFile }

func (f *fileStore) paths() (dir, idPath, secPath string, err error) {
	dir, err = ConfigDir(f.getenv, f.userHomeDir)
	if err != nil {
		return "", "", "", &Error{Code: "secret_store_unavailable", Detail: err.Error(), Err: err}
	}
	return dir, filepath.Join(dir, identityFileName), filepath.Join(dir, secretsFileName), nil
}

func (f *fileStore) Location() string {
	_, _, secPath, err := f.paths()
	if err != nil {
		return "~/.config/sshc/" + secretsFileName
	}
	return secPath
}

func (f *fileStore) CheckAvailable() error {
	_, idPath, secPath, err := f.paths()
	if err != nil {
		return err
	}
	for _, p := range []string{idPath, secPath} {
		if info, statErr := os.Stat(p); statErr == nil && info.IsDir() {
			return &Error{Code: "read_failed", Detail: fmt.Sprintf("%q is a directory", p)}
		}
	}
	return nil
}

func (f *fileStore) List() ([]EntryMeta, error) {
	_, idPath, secPath, err := f.paths()
	if err != nil {
		return nil, err
	}
	secCipher, exists, err := readOptionalFile(secPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return []EntryMeta{}, nil
	}

	id, err := f.unlockExistingIdentity(idPath)
	if err != nil {
		return nil, err
	}
	payload, err := decryptPayload(secCipher, id)
	if err != nil {
		return nil, err
	}

	accounts := make([]string, 0, len(payload.Entries))
	for acct := range payload.Entries {
		accounts = append(accounts, acct)
	}
	sort.Strings(accounts)

	out := make([]EntryMeta, 0, len(accounts))
	for _, acct := range accounts {
		out = append(out, EntryMeta{
			Account:  acct,
			Store:    BackendFile,
			Location: secPath,
		})
	}
	return out, nil
}

func (f *fileStore) Get(account string) ([]byte, error) {
	if err := ValidateAccount(account); err != nil {
		return nil, err
	}
	_, idPath, secPath, err := f.paths()
	if err != nil {
		return nil, err
	}
	secCipher, exists, err := readOptionalFile(secPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}

	id, err := f.unlockExistingIdentity(idPath)
	if err != nil {
		return nil, err
	}
	payload, err := decryptPayload(secCipher, id)
	if err != nil {
		return nil, err
	}
	val, ok := payload.Entries[account]
	if !ok {
		return nil, ErrNotFound
	}
	return []byte(val), nil
}

func (f *fileStore) Set(account string, secret []byte) error {
	if err := ValidateAccount(account); err != nil {
		return err
	}
	if len(secret) == 0 {
		return &Error{Code: "invalid_value", Detail: "password cannot be empty"}
	}
	dir, idPath, secPath, err := f.paths()
	if err != nil {
		return err
	}

	_, idExists, err := readOptionalFile(idPath)
	if err != nil {
		return err
	}
	_, secExists, err := readOptionalFile(secPath)
	if err != nil {
		return err
	}

	// If initializing from scratch, prompt and prepare the new PQ identity BEFORE
	// creating ~/.config/sshc so cancelling or failing leaves zero side effects on disk.
	var (
		initID       *age.HybridIdentity
		initIDCipher []byte
		initPending  bool
	)
	if !idExists {
		if secExists {
			return &Error{Code: "read_failed", Detail: fmt.Sprintf("%q exists without %q", secPath, idPath)}
		}
		if f.prompter == nil {
			return &Error{Code: "secret_store_unavailable", Detail: "master password prompter unavailable"}
		}
		masterPW, pErr := f.prompter.PromptMasterPassword(true)
		if pErr != nil {
			return pErr
		}
		defer clear(masterPW)
		if len(masterPW) == 0 {
			return &Error{Code: "invalid_value", Detail: "master password cannot be empty"}
		}

		initID, err = age.GenerateHybridIdentity()
		if err != nil {
			return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
		}
		initIDCipher, err = encryptIdentityFile(initID, masterPW, f.now().UTC())
		if err != nil {
			return err
		}
		initPending = true
	}

	if err := safewrite.EnsurePrivateDir(dir); err != nil {
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	unlockLock, err := acquireStoreLock(dir)
	if err != nil {
		return err
	}
	defer unlockLock()

	var id *age.HybridIdentity
	if initPending {
		// Re-check under lock in case another process initialized identity.age concurrently.
		_, existsNow, rErr := readOptionalFile(idPath)
		if rErr != nil {
			return rErr
		}
		if existsNow {
			id, err = f.unlockExistingIdentity(idPath)
			if err != nil {
				return err
			}
		} else {
			if err := atomicWritePrivate(idPath, initIDCipher); err != nil {
				return err
			}
			id = initID
			f.cacheIdentity(idPath, initIDCipher, id)
		}
	} else {
		id, err = f.unlockExistingIdentity(idPath)
		if err != nil {
			return err
		}
	}

	payload := secretsPayload{Version: payloadVersion, Entries: map[string]string{}}
	secCipher, secExistsNow, err := readOptionalFile(secPath)
	if err != nil {
		return err
	}
	if secExistsNow {
		payload, err = decryptPayload(secCipher, id)
		if err != nil {
			return err
		}
	}

	payload.Entries[account] = string(secret)
	newCipher, err := encryptPayload(payload, id.Recipient())
	if err != nil {
		return err
	}
	return atomicWritePrivate(secPath, newCipher)
}

func (f *fileStore) Delete(account string) (bool, error) {
	if err := ValidateAccount(account); err != nil {
		return false, err
	}
	dir, idPath, secPath, err := f.paths()
	if err != nil {
		return false, err
	}
	_, exists, err := readOptionalFile(secPath)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}

	unlockLock, err := acquireStoreLock(dir)
	if err != nil {
		return false, err
	}
	defer unlockLock()

	secCipher, existsNow, err := readOptionalFile(secPath)
	if err != nil {
		return false, err
	}
	if !existsNow {
		return false, nil
	}

	id, err := f.unlockExistingIdentity(idPath)
	if err != nil {
		return false, err
	}
	payload, err := decryptPayload(secCipher, id)
	if err != nil {
		return false, err
	}
	if _, ok := payload.Entries[account]; !ok {
		return false, nil
	}
	delete(payload.Entries, account)
	newCipher, err := encryptPayload(payload, id.Recipient())
	if err != nil {
		return false, err
	}
	if err := atomicWritePrivate(secPath, newCipher); err != nil {
		return false, err
	}
	return true, nil
}

func (f *fileStore) unlockExistingIdentity(idPath string) (*age.HybridIdentity, error) {
	idCipher, exists, err := readOptionalFile(idPath)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("missing identity file %q", idPath)}
	}

	cacheKey := identityCacheKey(idPath, idCipher)
	if cached, ok := f.cache.Get(cacheKey); ok {
		defer clear(cached)
		if hi, pErr := age.ParseHybridIdentity(strings.TrimSpace(string(cached))); pErr == nil {
			return hi, nil
		}
		f.cache.Delete(cacheKey)
	}

	if f.prompter == nil {
		return nil, &Error{Code: "secret_store_unavailable", Detail: "master password prompter unavailable"}
	}
	masterPW, err := f.prompter.PromptMasterPassword(false)
	if err != nil {
		return nil, err
	}
	defer clear(masterPW)
	if len(masterPW) == 0 {
		return nil, &Error{Code: "unlock_failed", Detail: "empty master password"}
	}

	scryptID, err := age.NewScryptIdentity(string(masterPW))
	if err != nil {
		return nil, &Error{Code: "unlock_failed", Detail: err.Error(), Err: err}
	}
	r, err := age.Decrypt(bytes.NewReader(idCipher), scryptID)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return nil, &Error{Code: "unlock_failed", Detail: "incorrect master password", Err: err}
		}
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to decrypt %q: %v", idPath, err), Err: err}
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return nil, &Error{Code: "unlock_failed", Detail: fmt.Sprintf("unable to read decrypted %q: %v", idPath, err), Err: err}
	}
	defer clear(plain)

	ids, err := age.ParseIdentities(bytes.NewReader(plain))
	if err != nil {
		return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("invalid age identity in %q: %v", idPath, err), Err: err}
	}
	for _, candidate := range ids {
		if hi, ok := candidate.(*age.HybridIdentity); ok {
			if !strings.HasPrefix(hi.Recipient().String(), "age1pq1") {
				return nil, &Error{Code: "read_failed", Detail: "identity is not a post-quantum age1pq1 key"}
			}
			f.cacheIdentity(idPath, idCipher, hi)
			return hi, nil
		}
	}
	return nil, &Error{Code: "read_failed", Detail: fmt.Sprintf("no post-quantum age1pq1 identity found in %q", idPath)}
}

func (f *fileStore) cacheIdentity(idPath string, idCipher []byte, hi *age.HybridIdentity) {
	if f.cache == nil || hi == nil {
		return
	}
	key := identityCacheKey(idPath, idCipher)
	raw := []byte(hi.String())
	defer clear(raw)
	f.cache.Set(key, raw, KernelKeyringTTL)
}

func identityCacheKey(idPath string, idCipher []byte) string {
	canon, err := safewrite.Canonical(idPath)
	if err != nil || canon == "" {
		canon = idPath
	}
	cipherSum := sha256.Sum256(idCipher)
	h := sha256.New()
	_, _ = h.Write([]byte(canon))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(cipherSum[:])
	return "sshc:age-identity:" + hex.EncodeToString(h.Sum(nil))[:24]
}

func encryptIdentityFile(hi *age.HybridIdentity, masterPW []byte, created time.Time) ([]byte, error) {
	recipient, err := age.NewScryptRecipient(string(masterPW))
	if err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	plain := []byte(fmt.Sprintf("# created: %s\n# public key: %s\n%s\n",
		created.UTC().Format(time.RFC3339),
		hi.Recipient().String(),
		hi.String(),
	))
	defer clear(plain)

	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipient)
	if err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if _, err := w.Write(plain); err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := w.Close(); err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	return out.Bytes(), nil
}

func encryptPayload(payload secretsPayload, recipient *age.HybridRecipient) ([]byte, error) {
	if payload.Version == 0 {
		payload.Version = payloadVersion
	}
	if payload.Entries == nil {
		payload.Entries = map[string]string{}
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	raw = append(raw, '\n')
	defer clear(raw)

	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipient)
	if err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if _, err := w.Write(raw); err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := w.Close(); err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	return out.Bytes(), nil
}

func decryptPayload(ciphertext []byte, hi *age.HybridIdentity) (secretsPayload, error) {
	r, err := age.Decrypt(bytes.NewReader(ciphertext), hi)
	if err != nil {
		var noMatch *age.NoIdentityMatchError
		if errors.As(err, &noMatch) {
			return secretsPayload{}, &Error{Code: "unlock_failed", Detail: "secrets.age does not match identity.age", Err: err}
		}
		return secretsPayload{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to decrypt secrets.age: %v", err), Err: err}
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		return secretsPayload{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("unable to read decrypted secrets.age: %v", err), Err: err}
	}
	defer clear(plain)

	var payload secretsPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return secretsPayload{}, &Error{Code: "read_failed", Detail: fmt.Sprintf("corrupt secrets.age payload: %v", err), Err: err}
	}
	if payload.Entries == nil {
		payload.Entries = map[string]string{}
	}
	return payload, nil
}

func readOptionalFile(path string) ([]byte, bool, error) {
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		if _, serr := os.Stat(path); errors.Is(serr, os.ErrNotExist) {
			return nil, false, &Error{Code: "read_failed", Detail: fmt.Sprintf("dangling symlink %q", path), Err: serr}
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}
	if info.IsDir() {
		return nil, false, &Error{Code: "read_failed", Detail: fmt.Sprintf("%q is a directory", path)}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, &Error{Code: "read_failed", Detail: err.Error(), Err: err}
	}
	return data, true, nil
}

func acquireStoreLock(dir string) (func(), error) {
	lockPath := filepath.Join(dir, lockFileName)
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := safewrite.PrivateFileHandle(f); err != nil {
		_ = f.Close()
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := safewrite.LockFile(f); err != nil {
		_ = f.Close()
		return nil, &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	return func() { _ = f.Close() }, nil
}

func atomicWritePrivate(path string, data []byte) error {
	dest, err := safewrite.Canonical(path)
	if err != nil {
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	parent := filepath.Dir(dest)
	if err := safewrite.EnsurePrivateDir(parent); err != nil {
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	_, statErr := os.Stat(dest)
	existed := statErr == nil

	temp, err := safewrite.StagePrivate(parent, data)
	if err != nil {
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := safewrite.ReplaceFile(temp, dest, existed); err != nil {
		_ = os.Remove(temp)
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := safewrite.PrivateFile(dest); err != nil {
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	if err := safewrite.SyncDir(parent); err != nil {
		return &Error{Code: "write_failed", Detail: err.Error(), Err: err}
	}
	return nil
}
