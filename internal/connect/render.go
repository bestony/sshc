package connect

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var simpleWord = regexp.MustCompile(`^[a-zA-Z0-9_@+./:=-]+$`)

func Render(argv []string) string {
	shell := strings.ToLower(strings.TrimSuffix(filepath.Base(os.Getenv("SHELL")), ".exe"))
	if parent := parentShell(); parent != "" {
		shell = parent
	}
	if runtime.GOOS == "windows" && (shell == "" || shell == ".") {
		shell = "powershell"
	}
	return renderForShell(argv, shell)
}

func renderForShell(argv []string, shell string) string {
	words := make([]string, len(argv))
	for i, s := range argv {
		switch {
		case simpleWord.MatchString(s) && !strings.HasPrefix(s, "@"):
			words[i] = s
		case shell == "powershell" && runtime.GOOS == "windows" && strings.ContainsAny(s, "\""):
			words[i] = "'" + strings.ReplaceAll(windowsWord(s), "'", "''") + "'"
		case shell == "powershell" || shell == "pwsh":
			words[i] = "'" + strings.ReplaceAll(s, "'", "''") + "'"
		case shell == "cmd":
			words[i] = cmdWord(s)
		default:
			words[i] = "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
		}
	}
	return strings.Join(words, " ")
}

// Apply Windows argv quoting before cmd.exe metacharacter escaping.
func windowsWord(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	slashes := 0
	for _, r := range s {
		if r == '\\' {
			slashes++
			continue
		}
		if r == '"' {
			b.WriteString(strings.Repeat("\\", 2*slashes+1))
		} else {
			b.WriteString(strings.Repeat("\\", slashes))
		}
		slashes = 0
		b.WriteRune(r)
	}
	b.WriteString(strings.Repeat("\\", 2*slashes))
	b.WriteByte('"')
	return b.String()
}

func cmdWord(s string) string {
	var escaped strings.Builder
	for _, r := range windowsWord(s) {
		if strings.ContainsRune("\"^&|<>()%! ", r) {
			escaped.WriteByte('^')
		}
		escaped.WriteRune(r)
	}
	return escaped.String()
}
