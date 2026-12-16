//go:build windows

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bestony/sshc/internal/schema"
	"golang.org/x/sys/windows"
)

var cliWinPipeSeq atomic.Uint64

func runWithWindowsMinttyStdout(t *testing.T, prefix string, env map[string]string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()

	pipeName := fmt.Sprintf(`\\.\pipe\%s-%08x%08x-pty0-to-master`, prefix, os.Getpid(), cliWinPipeSeq.Add(1))
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 16384, 16384, 0, nil,
	)
	if err != nil {
		t.Fatalf("CreateNamedPipe: %v", err)
	}
	connectErr := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(h, nil)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		connectErr <- err
	}()

	client, err := os.OpenFile(pipeName, os.O_RDWR, 0)
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	if err := <-connectErr; err != nil {
		_ = client.Close()
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	server := os.NewFile(uintptr(h), pipeName)

	readDone := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(server)
		readDone <- data
	}()

	cmd := exec.Command(e2eBinary(t), args...)
	cmd.Env = isolatedSubprocessEnv(t, env)
	cmd.Stdout = client
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf

	runErr := cmd.Run()
	_ = client.Close()
	outBytes := <-readDone
	_ = server.Close()

	if runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("exec sshc.exe failed: %v", runErr)
		}
	}
	return string(outBytes), errBuf.String(), exitCode
}

func TestE2ERealWindowsMinttyPipeAutoColor(t *testing.T) {
	t.Parallel()

	for _, prefix := range []string{"msys", "cygwin"} {
		prefix := prefix
		t.Run(prefix+"_auto_color", func(t *testing.T) {
			t.Parallel()
			out, stderr, code := runWithWindowsMinttyStdout(t, prefix, map[string]string{
				"TERM": "xterm-256color",
			}, "--help")
			if code != 0 || stderr != "" || !strings.Contains(out, "\x1b[1mUsage:\x1b[0m") {
				t.Fatalf("%s auto color help: code=%d stderr=%q out=%q", prefix, code, stderr, out)
			}
		})

		t.Run(prefix+"_no_color", func(t *testing.T) {
			t.Parallel()
			out, stderr, code := runWithWindowsMinttyStdout(t, prefix, map[string]string{
				"TERM":     "xterm-256color",
				"NO_COLOR": "1",
			}, "--help")
			if code != 0 || stderr != "" || strings.Contains(out, "\x1b") {
				t.Fatalf("%s NO_COLOR leaked ANSI: code=%d stderr=%q out=%q", prefix, code, stderr, out)
			}
		})

		t.Run(prefix+"_json_always_colorless", func(t *testing.T) {
			t.Parallel()
			out, stderr, code := runWithWindowsMinttyStdout(t, prefix, map[string]string{
				"TERM":           "xterm-256color",
				"CLICOLOR_FORCE": "1",
			}, "--json", "--color=always")
			if code != 0 || stderr != "" || strings.Contains(out, "\x1b") {
				t.Fatalf("%s JSON leaked ANSI: code=%d stderr=%q out=%q", prefix, code, stderr, out)
			}
			var help schema.Envelope[schema.CommandHelpData]
			if err := json.Unmarshal([]byte(out), &help); err != nil || help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil || help.Data.Name != "sshc" {
				t.Fatalf("%s invalid JSON: %v %q", prefix, err, out)
			}
		})
	}
}
