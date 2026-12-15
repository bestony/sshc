package connect

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestShellReplay(t *testing.T) {
	suffix := ""
	shells := []string{"sh", "bash", "zsh"}
	if runtime.GOOS == "windows" {
		suffix = ".exe"
		shells = []string{"powershell", "pwsh", "cmd"}
	}
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "ssh"+suffix), "../cli/testdata/fake_ssh.go")
	if b, e := build.CombinedOutput(); e != nil {
		t.Fatalf("%v %s", e, b)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	argv := []string{"ssh", "-F", "my settings/a'b", "-o", `ProxyCommand=helper "a b" & next`, `folder with spaces\`, "", "%PATH%", "@db"}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) {
			path, e := exec.LookPath(shell)
			if e != nil {
				t.Skip(e)
			}
			command := renderForShell(argv, shell)
			args := []string{"-c", command}
			switch shell {
			case "cmd":
				args = []string{"/d", "/c", command}
			case "pwsh", "powershell":
				args = []string{"-NoProfile", "-NonInteractive", "-Command", command}
			}
			cmd := exec.Command(path, args...)
			if shell == "cmd" {
				setCmdLine(cmd, command)
			}
			b, e := cmd.CombinedOutput()
			var got []string
			if e != nil || json.Unmarshal(b, &got) != nil || !reflect.DeepEqual(got, argv[1:]) {
				t.Fatalf("%s => %s (%v), want %q", command, b, e, argv[1:])
			}
		})
	}
}
