//go:build !linux

package secrets

func defaultIdentityCache() IdentityCache {
	return NoopCache{}
}
