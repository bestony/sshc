//go:build darwin

package terminal

import (
	"bytes"
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("unable to open /dev/ptmx: %v", err)
	}
	if err := unix.IoctlSetInt(int(m.Fd()), unix.TIOCPTYGRANT, 0); err != nil {
		_ = m.Close()
		t.Fatalf("TIOCPTYGRANT failed: %v", err)
	}
	if err := unix.IoctlSetInt(int(m.Fd()), unix.TIOCPTYUNLK, 0); err != nil {
		_ = m.Close()
		t.Fatalf("TIOCPTYUNLK failed: %v", err)
	}
	var nameBuf [128]byte
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, m.Fd(), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&nameBuf[0]))); errno != 0 {
		_ = m.Close()
		t.Fatalf("TIOCPTYGNAME failed: %v", errno)
	}
	if idx := bytes.IndexByte(nameBuf[:], 0); idx >= 0 {
		slavePath := string(nameBuf[:idx])
		s, err := os.OpenFile(slavePath, os.O_RDWR|unix.O_NOCTTY, 0)
		if err != nil {
			_ = m.Close()
			t.Fatalf("open slave %q failed: %v", slavePath, err)
		}
		t.Cleanup(func() {
			_ = s.Close()
			_ = m.Close()
		})
		return m, s
	}
	_ = m.Close()
	t.Fatal("TIOCPTYGNAME returned non-terminated path")
	return nil, nil
}

func getTermios(fd int) (*unix.Termios, error) {
	return unix.IoctlGetTermios(fd, unix.TIOCGETA)
}

func setTermios(fd int, tio *unix.Termios) error {
	return unix.IoctlSetTermios(fd, unix.TIOCSETA, tio)
}
