//go:build linux

package secrets

import (
	"time"

	"golang.org/x/sys/unix"
)

type linuxKernelKeyringCache struct{}

func defaultIdentityCache() IdentityCache {
	return linuxKernelKeyringCache{}
}

func (linuxKernelKeyringCache) Get(key string) ([]byte, bool) {
	if key == "" {
		return nil, false
	}
	for _, ring := range []int{unix.KEY_SPEC_USER_KEYRING, unix.KEY_SPEC_SESSION_KEYRING} {
		id, err := unix.KeyctlSearch(ring, "user", key, 0)
		if err != nil || id <= 0 {
			continue
		}
		sz, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, nil, 0)
		if err != nil || sz <= 0 {
			continue
		}
		buf := make([]byte, sz)
		n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
		if err != nil || n <= 0 {
			clear(buf)
			continue
		}
		return buf[:n], true
	}
	return nil, false
}

func (linuxKernelKeyringCache) Set(key string, val []byte, ttl time.Duration) {
	if key == "" || len(val) == 0 {
		return
	}
	secs := uint(ttl.Seconds())
	if secs == 0 {
		secs = 1
	}
	for _, ring := range []int{unix.KEY_SPEC_USER_KEYRING, unix.KEY_SPEC_SESSION_KEYRING} {
		id, err := unix.AddKey("user", key, val, ring)
		if err != nil || id <= 0 {
			continue
		}
		if _, err := unix.KeyctlInt(unix.KEYCTL_SET_TIMEOUT, id, int(secs), 0, 0); err != nil {
			// Never keep an unbounded key in the kernel keyring if timeout cannot be applied.
			_, _ = unix.KeyctlInt(unix.KEYCTL_REVOKE, id, 0, 0, 0)
			continue
		}
		return
	}
}

func (linuxKernelKeyringCache) Delete(key string) {
	if key == "" {
		return
	}
	for _, ring := range []int{unix.KEY_SPEC_USER_KEYRING, unix.KEY_SPEC_SESSION_KEYRING} {
		id, err := unix.KeyctlSearch(ring, "user", key, 0)
		if err != nil || id <= 0 {
			continue
		}
		_, _ = unix.KeyctlInt(unix.KEYCTL_REVOKE, id, 0, 0, 0)
		_, _ = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, ring, 0, 0)
	}
}
