// Package knock implements port-knock sequence validation, single-IP TCP/UDP knocking,
// target port polling (reusing internal/netprobe), and binary bidirectional ProxyCommand relay.
package knock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/bestony/sshc/internal/netprobe"
)

const (
	// MaxSteps caps the length of a knock sequence.
	MaxSteps = 16
	// DefaultDelay is the default interval between consecutive knock packets.
	DefaultDelay = 200 * time.Millisecond
	// DefaultStepTimeout caps each individual TCP knock dial attempt.
	DefaultStepTimeout = 500 * time.Millisecond
	// DefaultWaitInterval is the polling cadence while waiting for the target port to open.
	DefaultWaitInterval = 250 * time.Millisecond
	// DefaultWaitTimeout is the total window to wait for the target port after knocking.
	DefaultWaitTimeout = 5 * time.Second
)

// ErrPortNotOpen indicates the target TCP port did not open within the wait window.
var ErrPortNotOpen = errors.New("target port did not open after knocking")

// Step represents a single protocol:port knock step.
type Step struct {
	Proto string // "tcp" or "udp"
	Port  int    // 1..65535
}

func (s Step) String() string {
	return fmt.Sprintf("%s:%d", s.Proto, s.Port)
}

// Options tunes knock timing and allows deterministic network injection in tests.
type Options struct {
	Delay        time.Duration
	StepTimeout  time.Duration
	WaitInterval time.Duration
	WaitTimeout  time.Duration
	ResolveIP    func(ctx context.Context, host string) (net.IP, error)
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)
	SendUDP      func(ctx context.Context, address string) error
}

// ParseSteps validates and normalizes 1..16 tcp:PORT or udp:PORT items.
func ParseSteps(items []string) ([]Step, error) {
	if len(items) == 0 || len(items) > MaxSteps {
		return nil, fmt.Errorf("knock sequence must contain 1 to %d items", MaxSteps)
	}
	steps := make([]Step, 0, len(items))
	for _, raw := range items {
		proto, portStr, ok := strings.Cut(raw, ":")
		if !ok {
			return nil, fmt.Errorf("invalid knock step %q", raw)
		}
		proto = strings.ToLower(proto)
		if proto != "tcp" && proto != "udp" {
			return nil, fmt.Errorf("unsupported knock protocol %q", raw)
		}
		if portStr == "" || strings.HasPrefix(portStr, "+") || strings.HasPrefix(portStr, "-") {
			return nil, fmt.Errorf("invalid knock port %q", raw)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("knock port out of range in %q", raw)
		}
		steps = append(steps, Step{Proto: proto, Port: port})
	}
	return steps, nil
}

const shellMetaChars = ";&|`$()<>\"'\\*?[]{}~!#"

// ValidateProxyArgs strictly validates sshc proxy ALIAS HOST PORT inputs before config or network I/O.
func ValidateProxyArgs(alias, host, portStr string) (int, error) {
	if alias == "" || strings.HasPrefix(alias, "-") {
		return 0, fmt.Errorf("invalid proxy alias %q", alias)
	}
	for _, r := range alias {
		if unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(shellMetaChars, r) {
			return 0, fmt.Errorf("unsafe characters in proxy alias %q", alias)
		}
	}
	if host == "" {
		return 0, fmt.Errorf("empty proxy host")
	}
	for _, r := range host {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return 0, fmt.Errorf("invalid proxy host %q", host)
		}
	}
	if portStr == "" || strings.HasPrefix(portStr, "+") || strings.HasPrefix(portStr, "-") {
		return 0, fmt.Errorf("invalid proxy port %q", portStr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("proxy port out of range: %q", portStr)
	}
	return port, nil
}

// ResolveSingleIP resolves host to a single IP address once so knocks and the final TCP dial
// always target the exact same endpoint even when DNS returns multiple records.
func ResolveSingleIP(ctx context.Context, host string, opts Options) (net.IP, error) {
	clean := host
	if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
		clean = clean[1 : len(clean)-1]
	}
	if ip := net.ParseIP(clean); ip != nil {
		return ip, nil
	}
	if opts.ResolveIP != nil {
		ip, err := opts.ResolveIP(ctx, clean)
		if err != nil {
			return nil, err
		}
		if ip == nil {
			return nil, fmt.Errorf("no IP address resolved for %q", host)
		}
		return ip, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, clean)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP address resolved for %q", host)
	}
	return addrs[0].IP, nil
}

// SendSequence sends each TCP/UDP knock packet in order to the resolved IP with Delay between steps.
func SendSequence(ctx context.Context, ip net.IP, steps []Step, opts Options) error {
	delay := opts.Delay
	if delay <= 0 {
		delay = DefaultDelay
	}
	stepTimeout := opts.StepTimeout
	if stepTimeout <= 0 {
		stepTimeout = DefaultStepTimeout
	}
	sendUDP := opts.SendUDP
	if sendUDP == nil {
		sendUDP = func(ctx context.Context, addr string) error {
			d := net.Dialer{Timeout: stepTimeout}
			conn, err := d.DialContext(ctx, "udp", addr)
			if err != nil {
				return err
			}
			defer conn.Close()
			_, err = conn.Write([]byte{0})
			return err
		}
	}

	hostIP := ip.String()
	for i, step := range steps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch step.Proto {
		case "tcp":
			conn, err := netprobe.DialOnce(ctx, hostIP, step.Port, stepTimeout, opts.DialContext)
			if err == nil && conn != nil {
				_ = conn.Close()
			}
		case "udp":
			_ = sendUDP(ctx, netprobe.FormatTarget(hostIP, step.Port))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if i+1 < len(steps) {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}
	}
	return nil
}

// WaitForPort polls the target TCP port on ip until a connection succeeds or WaitTimeout elapses.
func WaitForPort(ctx context.Context, ip net.IP, port int, opts Options) (net.Conn, error) {
	waitInterval := opts.WaitInterval
	if waitInterval <= 0 {
		waitInterval = DefaultWaitInterval
	}
	waitTimeout := opts.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = DefaultWaitTimeout
	}
	stepTimeout := opts.StepTimeout
	if stepTimeout <= 0 {
		stepTimeout = DefaultStepTimeout
	}

	hostIP := ip.String()
	deadline := time.Now().Add(waitTimeout)
	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, ErrPortNotOpen
		}
		attemptTimeout := min(rem, stepTimeout)
		conn, err := netprobe.DialOnce(ctx, hostIP, port, attemptTimeout, opts.DialContext)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rem = time.Until(deadline)
		if rem <= 0 {
			return nil, ErrPortNotOpen
		}
		sleepDur := min(waitInterval, rem)
		timer := time.NewTimer(sleepDur)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
	}
}

// Execute resolves host to a single IP, sends all knock steps, and waits for targetPort to open.
func Execute(ctx context.Context, host string, targetPort int, steps []Step, opts Options) (net.IP, net.Conn, error) {
	ip, err := ResolveSingleIP(ctx, host, opts)
	if err != nil {
		return nil, nil, err
	}
	if err := SendSequence(ctx, ip, steps, opts); err != nil {
		return ip, nil, err
	}
	conn, err := WaitForPort(ctx, ip, targetPort, opts)
	if err != nil {
		return ip, nil, err
	}
	return ip, conn, nil
}

// Relay performs raw binary bidirectional byte forwarding between in/out and conn.
// Closing in half-closes conn's write side so the remote peer can flush remaining bytes.
func Relay(ctx context.Context, conn net.Conn, in io.Reader, out io.Writer) error {
	defer conn.Close()

	inDone := make(chan struct{})
	go func() {
		defer close(inDone)
		_, _ = io.Copy(conn, in)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	outDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, conn)
		outDone <- err
	}()

	select {
	case err := <-outDone:
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		_ = conn.Close()
		return ctx.Err()
	}
}
