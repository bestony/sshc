//go:build !windows && !darwin

package connect

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func parentShell() string {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(os.Getppid()), "comm"))
	if err == nil {
		switch s := strings.TrimSpace(string(b)); s {
		case "bash", "sh", "dash", "zsh", "ksh", "pwsh":
			return s
		}
	}
	return ""
}
