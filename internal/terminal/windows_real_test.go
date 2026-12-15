//go:build windows

package terminal

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/windows"
)

var winPipeSeq atomic.Uint64

func openNamedPipePair(t *testing.T, pipeName string) (server, client *os.File) {
	t.Helper()

	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 4096, 4096, 0, nil,
	)
	if err != nil {
		t.Fatalf("CreateNamedPipe(%q): %v", pipeName, err)
	}

	connectErr := make(chan error, 1)
	go func() {
		err := windows.ConnectNamedPipe(h, nil)
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		connectErr <- err
	}()

	c, err := os.OpenFile(pipeName, os.O_RDWR, 0)
	if err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("OpenFile(%q): %v", pipeName, err)
	}
	if err := <-connectErr; err != nil {
		_ = c.Close()
		_ = windows.CloseHandle(h)
		t.Fatalf("ConnectNamedPipe(%q): %v", pipeName, err)
	}

	s := os.NewFile(uintptr(h), pipeName)
	t.Cleanup(func() {
		_ = c.Close()
		_ = s.Close()
	})
	return s, c
}

func TestRealWindowsMinttyAndCygwinNamedPipe(t *testing.T) {
	t.Parallel()

	p := DefaultProber()
	for _, prefix := range []string{"msys", "cygwin"} {
		prefix := prefix
		t.Run(prefix, func(t *testing.T) {
			t.Parallel()
			pipeName := fmt.Sprintf(`\\.\pipe\%s-%08x%08x-pty0-from-master`, prefix, os.Getpid(), winPipeSeq.Add(1))
			server, client := openNamedPipePair(t, pipeName)

			// Real Win32 GetConsoleMode returns false for mintty/Cygwin named pipes,
			// while real go-isatty IsCygwinTerminal returns true.
			if p.IsTerminal(client) {
				t.Fatalf("%s pipe must NOT be reported as native IsTerminal", prefix)
			}
			if !p.IsCygwinTerminal(client) {
				t.Fatalf("%s pipe MUST be detected by IsCygwinTerminal", prefix)
			}
			if !p.IsColorTerminal(client) {
				t.Fatalf("%s pipe MUST be detected by IsColorTerminal", prefix)
			}
			if w, ok := p.Width(client, 80); ok || w != 80 {
				t.Fatalf("%s pipe Width = (%d, %v), want (80, false)", prefix, w, ok)
			}

			// Write bytes into the pipe before ReadPassword and verify ReadPassword
			// refuses with ReasonMintty WITHOUT reading a single plaintext byte.
			// Keep the server end open during ReadPassword so Windows GetFileInformationByHandleEx
			// still reports the live mintty/Cygwin named-pipe path.
			const payload = "mintty-secret\n"
			if _, err := server.WriteString(payload); err != nil {
				t.Fatalf("server write: %v", err)
			}

			pw, err := p.ReadPassword(client)
			_ = server.Close()
			if pw != nil || err == nil {
				t.Fatalf("%s ReadPassword succeeded unexpectedly: pw=%v err=%v", prefix, pw, err)
			}
			var ttyErr *TTYRequiredError
			if !errors.As(err, &ttyErr) || ttyErr.Reason != ReasonMintty {
				t.Fatalf("%s expected ReasonMintty, got %T %v", prefix, err, err)
			}
			if !strings.Contains(err.Error(), "Windows Terminal") || !strings.Contains(err.Error(), "winpty sshc") {
				t.Fatalf("%s error missing Windows Terminal / winpty guidance: %q", prefix, err.Error())
			}

			rem, err := io.ReadAll(client)
			if err != nil || string(rem) != payload {
				t.Fatalf("%s pipe data was consumed! remaining=%q err=%v", prefix, string(rem), err)
			}
		})
	}
}

func TestRealWindowsAnonymousPipeRejectsPassword(t *testing.T) {
	t.Parallel()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _ = w.WriteString("anon-pipe-secret\n")
	_ = w.Close()

	p := DefaultProber()
	if p.IsTerminal(r) || p.IsCygwinTerminal(r) || p.IsColorTerminal(r) {
		t.Fatal("Windows anonymous pipe must not be reported as any terminal")
	}
	pw, err := p.ReadPassword(r)
	var ttyErr *TTYRequiredError
	if pw != nil || !errors.As(err, &ttyErr) || ttyErr.Reason != ReasonNotTTY {
		t.Fatalf("expected ReasonNotTTY, got pw=%v err=%v", pw, err)
	}
	rem, err := io.ReadAll(r)
	if err != nil || string(rem) != "anon-pipe-secret\n" {
		t.Fatalf("anonymous pipe data was consumed! remaining=%q err=%v", string(rem), err)
	}
}
