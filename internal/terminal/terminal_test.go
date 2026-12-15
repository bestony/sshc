package terminal

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeFD struct {
	fd uintptr
}

func (f fakeFD) Fd() uintptr { return f.fd }

func TestIsTerminalIndependentStreams(t *testing.T) {
	t.Parallel()

	stdoutFD := fakeFD{fd: 10}
	stderrFD := fakeFD{fd: 11}
	pipeFD := fakeFD{fd: 12}

	prober := NewProber(
		func(fd int) bool { return fd == 10 },
		func(uintptr) bool { return false },
		nil,
		nil,
	)

	if !prober.IsTerminal(stdoutFD) {
		t.Fatal("expected stdoutFD to be native terminal")
	}
	if prober.IsTerminal(stderrFD) {
		t.Fatal("expected stderrFD not to be native terminal")
	}
	if prober.IsTerminal(pipeFD) {
		t.Fatal("expected pipeFD not to be native terminal")
	}
	if prober.IsTerminal(&bytes.Buffer{}) {
		t.Fatal("expected non-file writer not to be terminal")
	}
	var nilFile *os.File
	if prober.IsTerminal(nilFile) || prober.IsTerminal(nil) {
		t.Fatal("expected nil stream not to be terminal")
	}

	// Real redirected file and pipe on the host OS must not be reported as terminal.
	tmp, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	if DefaultProber().IsTerminal(tmp) || DefaultProber().IsColorTerminal(tmp) {
		t.Fatal("expected redirected file not to be terminal")
	}

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if DefaultProber().IsTerminal(w) || DefaultProber().IsColorTerminal(w) {
		t.Fatal("expected pipe writer not to be terminal")
	}
	if DefaultProber().IsTerminal(r) || DefaultProber().IsColorTerminal(r) {
		t.Fatal("expected pipe reader not to be terminal")
	}
}

func TestCygwinAndMinttyColorTerminalDetection(t *testing.T) {
	t.Parallel()

	minttyFD := fakeFD{fd: 20}
	pipeFD := fakeFD{fd: 21}

	prober := NewProber(
		func(int) bool { return false },
		func(fd uintptr) bool { return fd == 20 },
		nil,
		nil,
	)

	if prober.IsTerminal(minttyFD) {
		t.Fatal("mintty/Cygwin stream must NOT be reported as native IsTerminal")
	}
	if !prober.IsCygwinTerminal(minttyFD) {
		t.Fatal("mintty/Cygwin stream must be reported by IsCygwinTerminal")
	}
	if !prober.IsColorTerminal(minttyFD) {
		t.Fatal("mintty/Cygwin stream must be reported by IsColorTerminal")
	}

	if prober.IsCygwinTerminal(pipeFD) || prober.IsColorTerminal(pipeFD) {
		t.Fatal("piped stream in mintty/Cygwin must NOT be reported as color terminal")
	}
}

func TestWidthNativeAndFallback(t *testing.T) {
	t.Parallel()

	nativeFD := fakeFD{fd: 30}
	zeroWidthFD := fakeFD{fd: 31}
	errWidthFD := fakeFD{fd: 32}
	minttyFD := fakeFD{fd: 33}
	pipeFD := fakeFD{fd: 34}

	getSizeCalls := 0
	prober := NewProber(
		func(fd int) bool { return fd == 30 || fd == 31 || fd == 32 },
		func(fd uintptr) bool { return fd == 33 },
		func(fd int) (int, int, error) {
			getSizeCalls++
			switch fd {
			case 30:
				return 120, 40, nil
			case 31:
				return 0, 24, nil
			case 32:
				return -1, -1, errors.New("ioctl failed")
			default:
				return 80, 24, nil
			}
		},
		nil,
	)

	if w, ok := prober.Width(nativeFD, 80); !ok || w != 120 {
		t.Fatalf("native Width = (%d, %v), want (120, true)", w, ok)
	}
	if w, ok := prober.Width(zeroWidthFD, 80); ok || w != 80 {
		t.Fatalf("zero Width = (%d, %v), want (80, false)", w, ok)
	}
	if w, ok := prober.Width(errWidthFD, 80); ok || w != 80 {
		t.Fatalf("error Width = (%d, %v), want (80, false)", w, ok)
	}
	if w, ok := prober.Width(minttyFD, 80); ok || w != 80 {
		t.Fatalf("mintty Width = (%d, %v), want (80, false)", w, ok)
	}
	if w, ok := prober.Width(pipeFD, 80); ok || w != 80 {
		t.Fatalf("pipe Width = (%d, %v), want (80, false)", w, ok)
	}
	if w, ok := prober.Width(&bytes.Buffer{}, 80); ok || w != 80 {
		t.Fatalf("buffer Width = (%d, %v), want (80, false)", w, ok)
	}
	if getSizeCalls != 3 {
		t.Fatalf("getSize should only be called for native terminals, got %d calls", getSizeCalls)
	}
}

func TestReadPasswordNativeTerminal(t *testing.T) {
	t.Parallel()

	nativeFD := fakeFD{fd: 40}
	called := false
	prober := NewProber(
		func(fd int) bool { return fd == 40 },
		func(uintptr) bool { return false },
		nil,
		func(fd int) ([]byte, error) {
			called = true
			if fd != 40 {
				t.Fatalf("unexpected fd %d", fd)
			}
			return []byte("s3cr3t!\r\n"), nil
		},
	)

	pw, err := prober.ReadPassword(nativeFD)
	if err != nil {
		t.Fatalf("ReadPassword error: %v", err)
	}
	if !called {
		t.Fatal("expected readPassword hook to be called")
	}
	if string(pw) != "s3cr3t!" {
		t.Fatalf("ReadPassword = %q, want %q", string(pw), "s3cr3t!")
	}

	// Propagates underlying EOF/interrupt error cleanly.
	eofProber := NewProber(
		func(fd int) bool { return fd == 40 },
		func(uintptr) bool { return false },
		nil,
		func(int) ([]byte, error) { return nil, io.EOF },
	)
	if _, err := eofProber.ReadPassword(nativeFD); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
}

func TestReadPasswordRejectsMinttyAndNonTTYWithoutPlaintextFallback(t *testing.T) {
	t.Parallel()

	minttyFD := fakeFD{fd: 50}
	pipeFD := fakeFD{fd: 51}

	readCalled := false
	prober := NewProber(
		func(int) bool { return false },
		func(fd uintptr) bool { return fd == 50 },
		nil,
		func(int) ([]byte, error) {
			readCalled = true
			return []byte("should-never-run"), nil
		},
	)

	// Mintty / Cygwin rejection with explicit Windows Terminal / winpty guidance.
	pw, err := prober.ReadPassword(minttyFD)
	if pw != nil || err == nil {
		t.Fatalf("expected mintty rejection, got pw=%v err=%v", pw, err)
	}
	var ttyErr *TTYRequiredError
	if !errors.As(err, &ttyErr) || ttyErr.Reason != ReasonMintty {
		t.Fatalf("expected TTYRequiredError(ReasonMintty), got %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "Windows Terminal") || !strings.Contains(err.Error(), "winpty sshc") {
		t.Fatalf("mintty error missing guidance: %q", err.Error())
	}

	// Pipe / redirected stdin rejection.
	for name, stream := range map[string]any{
		"pipe":    pipeFD,
		"buffer":  bytes.NewBufferString("plaintext-password\n"),
		"nil":     nil,
		"nilFile": (*os.File)(nil),
	} {
		pw, err := prober.ReadPassword(stream)
		if pw != nil || err == nil {
			t.Fatalf("%s: expected rejection, got pw=%v err=%v", name, pw, err)
		}
		var te *TTYRequiredError
		if !errors.As(err, &te) || te.Reason != ReasonNotTTY {
			t.Fatalf("%s: expected TTYRequiredError(ReasonNotTTY), got %T %v", name, err, err)
		}
	}

	// Real pipe on host OS must also fail with ReasonNotTTY without consuming stdin bytes.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, _ = w.WriteString("secret-in-pipe\n")
	_ = w.Close()

	pw, err = DefaultProber().ReadPassword(r)
	if pw != nil || err == nil {
		t.Fatalf("real pipe: expected rejection, got pw=%v err=%v", pw, err)
	}
	var pipeErr *TTYRequiredError
	if !errors.As(err, &pipeErr) || pipeErr.Reason != ReasonNotTTY {
		t.Fatalf("real pipe: expected ReasonNotTTY, got %T %v", err, err)
	}
	// Verify nothing was read from the pipe (never fell back to plaintext read).
	rem, err := io.ReadAll(r)
	if err != nil || string(rem) != "secret-in-pipe\n" {
		t.Fatalf("pipe contents were consumed! remaining=%q err=%v", string(rem), err)
	}

	if readCalled {
		t.Fatal("readPassword hook must NEVER be called for mintty or non-TTY streams")
	}
}
