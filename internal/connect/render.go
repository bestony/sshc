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
	// Windows PowerShell 5 rebuilds the native command line after parsing its
	// own arguments. Hand it an already quoted argument string for inputs
	// that its legacy binder loses (embedded quotes, empty words, final slashes).
	if shell == "powershell" && runtime.GOOS == "windows" && len(argv) > 0 {
		for _, arg := range argv[1:] {
			if arg == "" || strings.Contains(arg, "\"") || strings.HasSuffix(arg, "\\") && strings.ContainsAny(arg, " \t") {
				native := make([]string, 0, len(argv)-1)
				for _, word := range argv[1:] {
					native = append(native, windowsWord(word))
				}
				return "$LASTEXITCODE = (Start-Process -NoNewWindow -Wait -PassThru -FilePath " + psWord(argv[0]) + " -ArgumentList " + psWord(strings.Join(native, " ")) + ").ExitCode"
			}
		}
	}
	words := make([]string, len(argv))
	quotedCmd := false
	for i, s := range argv {
		switch {
		case simpleWord.MatchString(s) && !strings.HasPrefix(s, "@"):
			words[i] = s
		case shell == "powershell" || shell == "pwsh":
			words[i] = psWord(s)
			if i == 0 {
				quotedCmd = true
			}
		case shell == "cmd":
			words[i] = cmdWord(s)
		default:
			words[i] = "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
		}
	}
	if quotedCmd {
		return "& " + strings.Join(words, " ")
	}
	return strings.Join(words, " ")
}

func psWord(word string) string { return "'" + strings.ReplaceAll(word, "'", "''") + "'" }

// Quote a single Windows native argument, doubling slashes before quotes.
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
