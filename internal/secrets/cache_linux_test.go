//go:build linux

package secrets

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestLinuxKernelKeyringCacheRoundTripOrGracefulDegrade(t *testing.T) {
	c := defaultIdentityCache()
	key := fmt.Sprintf("sshc:test-cache:%d:%d", os.Getpid(), time.Now().UnixNano())
	val := []byte("AGE-SECRET-KEY-PQ-1TESTVALUE")

	// Set must never panic even in restricted containers where keyctl/add_key returns EPERM/ENOSYS.
	c.Set(key, val, 15*time.Minute)
	defer c.Delete(key)

	got, ok := c.Get(key)
	if !ok {
		t.Skip("Linux kernel keyring unavailable in this environment; verified graceful no-cache degradation")
	}
	if string(got) != string(val) {
		t.Fatalf("kernel keyring got %q, want %q", string(got), string(val))
	}

	c.Delete(key)
	if _, ok := c.Get(key); ok {
		t.Fatalf("key still present after Delete")
	}
}
