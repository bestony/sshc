package terminal

import (
	"bytes"
	"fmt"
	"math"
	"os"

	"github.com/mattn/go-isatty"
	"golang.org/x/term"
)

// TTYReason classifies why interactive non-echo password input was rejected.
type TTYReason string

const (
	// ReasonNotTTY indicates stdin is not attached to an interactive terminal (e.g. pipe or redirected file).
	ReasonNotTTY TTYReason = "not_tty"
	// ReasonMintty indicates stdin is attached to Windows Git Bash (mintty) or Cygwin,
	// where native Win32 console echo control is unavailable.
	ReasonMintty TTYReason = "mintty"
)

// TTYRequiredError reports that interactive non-echo password reading cannot proceed safely.
type TTYRequiredError struct {
	Reason TTYReason
	Err    error
}

func (e *TTYRequiredError) Error() string {
	switch e.Reason {
	case ReasonMintty:
		return `cannot read password without echo in Git Bash (mintty) or Cygwin; use Windows Terminal or run "winpty sshc ..."`
	case ReasonNotTTY:
		return "cannot read password without an interactive terminal"
	default:
		if e.Err != nil {
			return fmt.Sprintf("interactive terminal required: %v", e.Err)
		}
		return "interactive terminal required"
	}
}

func (e *TTYRequiredError) Unwrap() error { return e.Err }

type fdProvider interface {
	Fd() uintptr
}

// Prober inspects stream terminal capabilities, terminal column width, and reads passwords
// without echo. Zero value uses the default platform implementations backed by
// golang.org/x/term and github.com/mattn/go-isatty.
type Prober struct {
	isTerminal       func(fd int) bool
	isCygwinTerminal func(fd uintptr) bool
	getSize          func(fd int) (int, int, error)
	readPassword     func(fd int) ([]byte, error)
}

// DefaultProber returns a Prober backed by golang.org/x/term and github.com/mattn/go-isatty.
func DefaultProber() Prober {
	return Prober{
		isTerminal:       term.IsTerminal,
		isCygwinTerminal: isatty.IsCygwinTerminal,
		getSize:          term.GetSize,
		readPassword:     term.ReadPassword,
	}
}

// NewProber constructs a Prober with custom hooks for deterministic cross-platform testing.
// Any nil hook falls back to the default implementation.
func NewProber(
	isTerm func(int) bool,
	isCygwin func(uintptr) bool,
	getSize func(int) (int, int, error),
	readPass func(int) ([]byte, error),
) Prober {
	p := DefaultProber()
	if isTerm != nil {
		p.isTerminal = isTerm
	}
	if isCygwin != nil {
		p.isCygwinTerminal = isCygwin
	}
	if getSize != nil {
		p.getSize = getSize
	}
	if readPass != nil {
		p.readPassword = readPass
	}
	return p
}

func (p Prober) isTermFn() func(int) bool {
	if p.isTerminal != nil {
		return p.isTerminal
	}
	return term.IsTerminal
}

func (p Prober) isCygwinFn() func(uintptr) bool {
	if p.isCygwinTerminal != nil {
		return p.isCygwinTerminal
	}
	return isatty.IsCygwinTerminal
}

func (p Prober) getSizeFn() func(int) (int, int, error) {
	if p.getSize != nil {
		return p.getSize
	}
	return term.GetSize
}

func (p Prober) readPasswordFn() func(int) ([]byte, error) {
	if p.readPassword != nil {
		return p.readPassword
	}
	return term.ReadPassword
}

func fileDescriptor(stream any) (uintptr, bool) {
	if stream == nil {
		return 0, false
	}
	if f, ok := stream.(*os.File); ok {
		if f == nil {
			return 0, false
		}
		fd := f.Fd()
		if fd == ^uintptr(0) {
			return 0, false
		}
		return fd, true
	}
	fp, ok := stream.(fdProvider)
	if !ok {
		return 0, false
	}
	fd := fp.Fd()
	if fd == ^uintptr(0) {
		return 0, false
	}
	return fd, true
}

func fdToInt(fd uintptr) (int, bool) {
	if fd > math.MaxInt {
		return 0, false
	}
	return int(fd), true
}

// IsTerminal reports whether stream is attached to a native interactive terminal
// (via golang.org/x/term.IsTerminal). On Windows, Git Bash (mintty) and Cygwin
// named-pipe PTYs return false.
func (p Prober) IsTerminal(stream any) bool {
	fd, ok := fileDescriptor(stream)
	if !ok {
		return false
	}
	ifd, ok := fdToInt(fd)
	if !ok {
		return false
	}
	return p.isTermFn()(ifd)
}

// IsCygwinTerminal reports whether stream is attached to a Windows Git Bash (mintty)
// or Cygwin pseudo-terminal pipe (via github.com/mattn/go-isatty.IsCygwinTerminal).
// On non-Windows platforms this always returns false.
func (p Prober) IsCygwinTerminal(stream any) bool {
	fd, ok := fileDescriptor(stream)
	if !ok {
		return false
	}
	return p.isCygwinFn()(fd)
}

// IsColorTerminal reports whether stream is attached to a terminal capable of automatic
// ANSI color output: either a native terminal or a Windows Git Bash (mintty)/Cygwin terminal.
func (p Prober) IsColorTerminal(stream any) bool {
	return p.IsTerminal(stream) || p.IsCygwinTerminal(stream)
}

// Width queries the column width of a native terminal stream via golang.org/x/term.GetSize.
// For pipes, redirected files, mintty/Cygwin streams, or invalid/zero widths, it returns
// (fallback, false) without error.
func (p Prober) Width(stream any, fallback int) (int, bool) {
	fd, ok := fileDescriptor(stream)
	if !ok {
		return fallback, false
	}
	ifd, ok := fdToInt(fd)
	if !ok {
		return fallback, false
	}
	if !p.isTermFn()(ifd) {
		return fallback, false
	}
	w, _, err := p.getSizeFn()(ifd)
	if err != nil || w <= 0 {
		return fallback, false
	}
	return w, true
}

// ReadPassword reads a master password without echo via golang.org/x/term.ReadPassword.
// It strictly refuses non-terminal stdin and Windows Git Bash (mintty)/Cygwin stdin with
// *TTYRequiredError and NEVER falls back to plaintext reading.
func (p Prober) ReadPassword(stdin any) ([]byte, error) {
	fd, ok := fileDescriptor(stdin)
	if !ok {
		return nil, &TTYRequiredError{Reason: ReasonNotTTY}
	}
	ifd, ok := fdToInt(fd)
	if !ok {
		return nil, &TTYRequiredError{Reason: ReasonNotTTY}
	}
	if !p.isTermFn()(ifd) {
		if p.isCygwinFn()(fd) {
			return nil, &TTYRequiredError{Reason: ReasonMintty}
		}
		return nil, &TTYRequiredError{Reason: ReasonNotTTY}
	}
	pw, err := p.readPasswordFn()(ifd)
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(pw, "\r\n"), nil
}

// IsTerminal calls DefaultProber().IsTerminal.
func IsTerminal(stream any) bool { return DefaultProber().IsTerminal(stream) }

// IsCygwinTerminal calls DefaultProber().IsCygwinTerminal.
func IsCygwinTerminal(stream any) bool { return DefaultProber().IsCygwinTerminal(stream) }

// IsColorTerminal calls DefaultProber().IsColorTerminal.
func IsColorTerminal(stream any) bool { return DefaultProber().IsColorTerminal(stream) }

// Width calls DefaultProber().Width.
func Width(stream any, fallback int) (int, bool) { return DefaultProber().Width(stream, fallback) }

// ReadPassword calls DefaultProber().ReadPassword.
func ReadPassword(stdin any) ([]byte, error) { return DefaultProber().ReadPassword(stdin) }
