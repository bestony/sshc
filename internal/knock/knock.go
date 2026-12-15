// Package knock implements port-knock sequence validation, single-IP TCP/UDP knocking,
// target port polling (reusing internal/netprobe), and binary bidirectional ProxyCommand relay.
package knock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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

// Options tunes knock timing, SSH AddressFamily selection, and test network hooks.
type Options struct {
	Delay         time.Duration
	StepTimeout   time.Duration
	WaitInterval  time.Duration
	WaitTimeout   time.Duration
	AddressFamily string // "", "any", "inet", or "inet6"
	LookupIPAddrs func(ctx context.Context, host string) ([]net.IPAddr, error)
	ResolveIP     func(ctx context.Context, host string) (net.IP, error)
	DialContext   func(ctx context.Context, network, address string) (net.Conn, error)
	SendUDP       func(ctx context.Context, address string) error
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

func matchesAddressFamily(addr netip.Addr, family string) bool {
	switch strings.ToLower(strings.TrimSpace(family)) {
	case "inet":
		return addr.Is4()
	case "inet6":
		return addr.Is6()
	default:
		return true
	}
}

func ipAddrToNetip(ia net.IPAddr) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ia.IP)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if ia.Zone != "" && addr.Is6() {
		addr = addr.WithZone(ia.Zone)
	}
	return addr, true
}

// ResolveSingleAddr resolves host once to a single netip.Addr (preserving IPv6 link-local zone
// and honoring SSH AddressFamily when configured) so knocks and final TCP dials hit the same endpoint.
func ResolveSingleAddr(ctx context.Context, host string, opts Options) (netip.Addr, error) {
	clean := host
	if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
		clean = clean[1 : len(clean)-1]
	}
	family := strings.ToLower(strings.TrimSpace(opts.AddressFamily))

	if addr, err := netip.ParseAddr(clean); err == nil {
		addr = addr.Unmap()
		if !matchesAddressFamily(addr, family) {
			return netip.Addr{}, fmt.Errorf("address %q does not match AddressFamily %s", host, family)
		}
		return addr, nil
	}

	if opts.LookupIPAddrs != nil {
		addrs, err := opts.LookupIPAddrs(ctx, clean)
		if err != nil {
			return netip.Addr{}, err
		}
		for _, ia := range addrs {
			addr, ok := ipAddrToNetip(ia)
			if ok && matchesAddressFamily(addr, family) {
				return addr, nil
			}
		}
		return netip.Addr{}, fmt.Errorf("no matching IP address resolved for %q", host)
	}

	if opts.ResolveIP != nil {
		ip, err := opts.ResolveIP(ctx, clean)
		if err != nil {
			return netip.Addr{}, err
		}
		addr, ok := ipAddrToNetip(net.IPAddr{IP: ip})
		if !ok {
			return netip.Addr{}, fmt.Errorf("no IP address resolved for %q", host)
		}
		if !matchesAddressFamily(addr, family) {
			return netip.Addr{}, fmt.Errorf("resolved IP %s does not match AddressFamily %s", addr.String(), family)
		}
		return addr, nil
	}

	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, clean)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ia := range addrs {
		addr, ok := ipAddrToNetip(ia)
		if ok && matchesAddressFamily(addr, family) {
			return addr, nil
		}
	}
	if family == "inet" || family == "inet6" {
		return netip.Addr{}, fmt.Errorf("no %s IP address resolved for %q", family, host)
	}
	return netip.Addr{}, fmt.Errorf("no IP address resolved for %q", host)
}

// ResolveSingleIP resolves host to a single net.IP for callers that do not require an IPv6 zone.
func ResolveSingleIP(ctx context.Context, host string, opts Options) (net.IP, error) {
	addr, err := ResolveSingleAddr(ctx, host, opts)
	if err != nil {
		return nil, err
	}
	return net.IP(addr.AsSlice()), nil
}

// SendSequence sends each TCP/UDP knock packet in order to the resolved address (preserving IPv6 zone)
// with Delay between steps.
func SendSequence(ctx context.Context, addr netip.Addr, steps []Step, opts Options) error {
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
		sendUDP = func(ctx context.Context, target string) error {
			d := net.Dialer{Timeout: stepTimeout}
			conn, err := d.DialContext(ctx, "udp", target)
			if err != nil {
				return err
			}
			defer conn.Close()
			_, err = conn.Write([]byte{0})
			return err
		}
	}

	hostAddr := addr.String()
	for i, step := range steps {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch step.Proto {
		case "tcp":
			conn, err := netprobe.DialOnce(ctx, hostAddr, step.Port, stepTimeout, opts.DialContext)
			if err == nil && conn != nil {
				_ = conn.Close()
			}
		case "udp":
			_ = sendUDP(ctx, netprobe.FormatTarget(hostAddr, step.Port))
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

// WaitForPort polls the target TCP port on addr until a connection succeeds or WaitTimeout elapses.
func WaitForPort(ctx context.Context, addr netip.Addr, port int, opts Options) (net.Conn, error) {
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

	hostAddr := addr.String()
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
		conn, err := netprobe.DialOnce(ctx, hostAddr, port, attemptTimeout, opts.DialContext)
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

// Execute resolves host to a single address (with IPv6 zone & AddressFamily), sends all knock steps,
// and waits for targetPort to open.
func Execute(ctx context.Context, host string, targetPort int, steps []Step, opts Options) (netip.Addr, net.Conn, error) {
	addr, err := ResolveSingleAddr(ctx, host, opts)
	if err != nil {
		return netip.Addr{}, nil, err
	}
	if err := SendSequence(ctx, addr, steps, opts); err != nil {
		return addr, nil, err
	}
	conn, err := WaitForPort(ctx, addr, targetPort, opts)
	if err != nil {
		return addr, nil, err
	}
	return addr, conn, nil
}

// Relay performs raw binary bidirectional byte forwarding between in/out and conn.
// Closing in half-closes conn's write side so the remote peer can flush remaining bytes,
// and a clean peer half-close (EOF from conn) keeps forwarding in -> conn until upload completes.
func Relay(ctx context.Context, conn net.Conn, in io.Reader, out io.Writer) error {
	defer conn.Close()

	inDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, in)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
		inDone <- err
	}()

	outDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(out, conn)
		if cw, ok := out.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		if errors.Is(err, net.ErrClosed) {
			err = nil
		}
		outDone <- err
	}()

	var inErr, outErr error
	inFinished := false
	outFinished := false

	for !inFinished || !outFinished {
		select {
		case err := <-inDone:
			inFinished = true
			inErr = err
			if inErr != nil {
				_ = conn.Close()
			}
		case err := <-outDone:
			outFinished = true
			outErr = err
			if outErr != nil {
				_ = conn.Close()
			}
		case <-ctx.Done():
			_ = conn.Close()
			return ctx.Err()
		}
	}

	if outErr != nil {
		return outErr
	}
	return inErr
}
