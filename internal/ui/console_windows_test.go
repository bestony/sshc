//go:build windows

package ui

import (
	"errors"
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"github.com/bestony/sshc/internal/settings"
	"github.com/bestony/sshc/internal/terminal"
	"github.com/muesli/termenv"
	"golang.org/x/sys/windows"
)

var uiWinPipeSeq atomic.Uint64

func TestRealWindowsMinttyPipeAutoColorWithoutConsoleVT(t *testing.T) {
	t.Parallel()

	pipeName := fmt.Sprintf(`\\.\pipe\msys-%08x%08x-pty0-to-master`, os.Getpid(), uiWinPipeSeq.Add(1))
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateNamedPipe(
		namePtr,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 4096, 4096, 0, nil,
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
	defer client.Close()
	if err := <-connectErr; err != nil {
		_ = windows.CloseHandle(h)
		t.Fatal(err)
	}
	server := os.NewFile(uintptr(h), pipeName)
	defer server.Close()

	theme, restore := NewStreamTheme(client, false, PolicyInput{
		ConfigMode: settings.ColorAuto,
		Env:        mapEnv(map[string]string{"TERM": "xterm-256color"}),
	}, StreamOptions{Prober: terminal.DefaultProber()})
	if restore != nil {
		defer restore()
	}
	if !theme.Enabled() || theme.Profile() != termenv.ANSI256 {
		t.Fatalf("real Windows mintty named pipe should enable ANSI256 in auto mode, got %v", theme.Profile())
	}
}

func TestRealWindowsConsoleVTEnableAndRestore(t *testing.T) {
	// Attempt to open the active Windows console output handle (CONOUT$).
	// On headless CI runners with no attached console, fall back cleanly after verifying
	// that non-console pipe handles safely skip console VT manipulation.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()

	pipeTheme, pipeRestore := NewStreamTheme(w, false, PolicyInput{
		ConfigMode: settings.ColorAuto,
		Env:        mapEnv(map[string]string{}),
	}, StreamOptions{Prober: terminal.DefaultProber()})
	if pipeRestore != nil {
		pipeRestore()
	}
	if pipeTheme.Enabled() {
		t.Fatalf("real Windows pipe in auto mode must be colorless, got %v", pipeTheme.Profile())
	}

	conout, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no attached Windows console available on this runner: %v", err)
	}
	defer conout.Close()

	handle := windows.Handle(conout.Fd())
	var origMode uint32
	if err := windows.GetConsoleMode(handle, &origMode); err != nil {
		t.Skipf("CONOUT$ is not a console handle: %v", err)
	}
	t.Cleanup(func() {
		_ = windows.SetConsoleMode(handle, origMode)
	})

	// Clear ENABLE_VIRTUAL_TERMINAL_PROCESSING so we can verify both enabling and exact restoration.
	withoutVT := origMode &^ windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
	if err := windows.SetConsoleMode(handle, withoutVT); err != nil {
		t.Skipf("unable to clear VT flag on this console: %v", err)
	}

	theme, restore := NewStreamTheme(conout, false, PolicyInput{
		ConfigMode: settings.ColorAuto,
		Env:        mapEnv(map[string]string{}),
	}, StreamOptions{Prober: terminal.DefaultProber()})
	if !theme.Enabled() {
		t.Fatalf("Windows 10+ console should enable color, got %v", theme.Profile())
	}

	var duringMode uint32
	if err := windows.GetConsoleMode(handle, &duringMode); err != nil {
		t.Fatalf("GetConsoleMode during: %v", err)
	}
	if duringMode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
		t.Fatalf("expected ENABLE_VIRTUAL_TERMINAL_PROCESSING to be enabled, mode=%#x", duringMode)
	}

	if restore == nil {
		t.Fatal("expected non-nil restore callback when VT was newly enabled")
	}
	restore()

	var afterMode uint32
	if err := windows.GetConsoleMode(handle, &afterMode); err != nil {
		t.Fatalf("GetConsoleMode after: %v", err)
	}
	if afterMode != withoutVT {
		t.Fatalf("console mode not restored: got %#x, want %#x", afterMode, withoutVT)
	}
}
