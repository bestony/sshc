//go:build linux || darwin

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bestony/sshc/internal/schema"
	"github.com/bestony/sshc/internal/ui"
)

func runWithPTYStream(t *testing.T, attachStdoutPTY, attachStderrPTY bool, env map[string]string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	master, slave := openCLITestPTY(t)

	cmd := exec.Command(e2eBinary(t), args...)
	cmd.Env = isolatedSubprocessEnv(t, env)

	var outBuf, errBuf bytes.Buffer
	var outFile *os.File
	if attachStdoutPTY {
		cmd.Stdout = slave
	} else {
		f, err := os.Create(filepath.Join(t.TempDir(), "stdout.txt"))
		if err != nil {
			t.Fatal(err)
		}
		outFile = f
		cmd.Stdout = f
	}
	if attachStderrPTY {
		cmd.Stderr = slave
	} else {
		cmd.Stderr = &errBuf
	}

	// Drain PTY master concurrently so child writes never block on full PTY buffer.
	ptyDone := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(master)
		ptyDone <- data
	}()

	err := cmd.Run()
	_ = slave.Close()
	ptyData := <-ptyDone

	if outFile != nil {
		_ = outFile.Close()
		b, readErr := os.ReadFile(outFile.Name())
		if readErr != nil {
			t.Fatal(readErr)
		}
		outBuf.Write(b)
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			t.Fatalf("exec failed: %v", err)
		}
	}

	if attachStdoutPTY {
		stdout = string(ptyData)
	} else {
		stdout = outBuf.String()
	}
	if attachStderrPTY {
		stderr = string(ptyData)
	} else {
		stderr = errBuf.String()
	}
	return stdout, stderr, exitCode
}

func TestE2ERealPTYStdoutStderrIndependence(t *testing.T) {
	t.Parallel()

	t.Run("pty_stdout_colors_while_pipe_stderr_stays_plain", func(t *testing.T) {
		t.Parallel()
		out, errOut, code := runWithPTYStream(t, true, false, map[string]string{"TERM": "xterm-256color"}, "--help")
		if code != 0 || errOut != "" || !strings.Contains(out, "\x1b[1mUsage:\x1b[0m") {
			t.Fatalf("PTY stdout help: code=%d err=%q out=%q", code, errOut, out)
		}

		out, errOut, code = runWithPTYStream(t, true, false, map[string]string{"TERM": "xterm-256color"}, "--unknown-flag")
		if code != 2 || out != "" || strings.Contains(errOut, "\x1b") || !strings.Contains(errOut, "✗ Unknown option") {
			t.Fatalf("pipe stderr with PTY stdout: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("redirected_stdout_stays_plain_while_pty_stderr_colors", func(t *testing.T) {
		t.Parallel()
		out, errOut, code := runWithPTYStream(t, false, true, map[string]string{"TERM": "xterm-256color"}, "--help")
		if code != 0 || errOut != "" || strings.Contains(out, "\x1b") || !strings.Contains(out, "Usage: sshc") {
			t.Fatalf("redirected stdout help: code=%d err=%q out=%q", code, errOut, out)
		}

		out, errOut, code = runWithPTYStream(t, false, true, map[string]string{"TERM": "xterm-256color"}, "--unknown-flag")
		if code != 2 || out != "" || !strings.Contains(errOut, "\x1b[31m") || !strings.Contains(ui.StripANSI(errOut), "✗ Unknown option") {
			t.Fatalf("PTY stderr error: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("pty_honors_no_color_and_term_dumb", func(t *testing.T) {
		t.Parallel()
		out, errOut, code := runWithPTYStream(t, true, false, map[string]string{
			"TERM":     "xterm-256color",
			"NO_COLOR": "1",
		}, "--help")
		if code != 0 || errOut != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("PTY with NO_COLOR=1 leaked ANSI: code=%d err=%q out=%q", code, errOut, out)
		}

		out, errOut, code = runWithPTYStream(t, true, false, map[string]string{
			"TERM": "dumb",
		}, "--help")
		if code != 0 || errOut != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("PTY with TERM=dumb leaked ANSI: code=%d err=%q out=%q", code, errOut, out)
		}
	})

	t.Run("pty_json_never_colored", func(t *testing.T) {
		t.Parallel()
		out, errOut, code := runWithPTYStream(t, true, false, map[string]string{
			"TERM":           "xterm-256color",
			"CLICOLOR_FORCE": "1",
			"FORCE_COLOR":    "1",
		}, "--json", "--color=always")
		if code != 0 || errOut != "" || strings.Contains(out, "\x1b") {
			t.Fatalf("PTY JSON leaked ANSI: code=%d err=%q out=%q", code, errOut, out)
		}
		// PTY line discipline may translate \n to \r\n; JSON parser accepts CRLF cleanly.
		var help schema.Envelope[schema.CommandHelpData]
		if err := json.Unmarshal([]byte(out), &help); err != nil || help.Schema != "sshc/v1" || help.Command != "help" || !help.OK || help.Data == nil || help.Data.Name != "sshc" {
			t.Fatalf("PTY JSON invalid: %v %q", err, out)
		}
	})
}
