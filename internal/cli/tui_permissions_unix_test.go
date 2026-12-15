//go:build !windows

package cli

import (
	"os"
	"testing"
)

func configPermissions(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().String()
}
