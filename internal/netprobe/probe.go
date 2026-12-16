// Package netprobe provides concurrent, single-attempt TCP port reachability checks
// decoupled from CLI and TUI presentation so check, knock, and future GUIs can reuse it.
package netprobe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultTimeout is the per-host TCP dial timeout used when Options.Timeout is unset.
	DefaultTimeout = 3 * time.Second
	// DefaultMaxConcurrency caps concurrent TCP dials to stay well below platform FD limits.
	DefaultMaxConcurrency = 32
)

// Status classifies the outcome of a single TCP port probe.
type Status string

const (
	StatusOpen     Status = "open"
	StatusRefused  Status = "refused"
	StatusTimeout  Status = "timeout"
	StatusDNSError Status = "dns_error"
	StatusError    Status = "error"
)

// Target describes one resolved host and port to probe.
type Target struct {
	Alias           string
	Host            string
	Port            int
	KnockConfigured bool
	HasProxyJump    bool
	ViaJump         bool
	JumpHost        string
	MatchAffected   bool
}

// Result captures the JSON-serializable outcome of probing a single Target.
type Result struct {
	Alias           string  `json:"alias"`
	Host            string  `json:"host"`
	Port            int     `json:"port"`
	Status          Status  `json:"status"`
	LatencyMS       int64   `json:"latency_ms"`
	Error           *string `json:"error"`
	KnockConfigured bool    `json:"knock_configured"`
	ViaJump         bool    `json:"via_jump"`
	JumpHost        *string `json:"jump_host"`
}

func jumpHostPtr(t Target) *string {
	if !t.ViaJump || t.JumpHost == "" {
		return nil
	}
	v := t.JumpHost
	return &v
}

// Summary aggregates counts across a slice of probe results.
type Summary struct {
	Total       int `json:"total"`
	Open        int `json:"open"`
	Unreachable int `json:"unreachable"`
}

// Options configures single or batch TCP probing.
type Options struct {
	Timeout        time.Duration
	MaxConcurrency int
	DialContext    func(ctx context.Context, network, address string) (net.Conn, error)
}

// FormatTarget renders host and port using standard IPv6 bracket notation when needed.
func FormatTarget(host string, port int) string {
	clean := host
	if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
		inner := clean[1 : len(clean)-1]
		if _, err := netip.ParseAddr(inner); err == nil {
			clean = inner
		}
	}
	return net.JoinHostPort(clean, strconv.Itoa(port))
}

// FormatDuration formats a measured latency for concise human-readable display.
func FormatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d >= time.Second {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%dms", d.Milliseconds())
}

// DialOnce performs a single TCP connection attempt with timeout and returns the live connection.
// Callers such as sshc proxy reuse the connection directly, while check probes close it immediately.
func DialOnce(ctx context.Context, host string, port int, timeout time.Duration, dialFn func(ctx context.Context, network, address string) (net.Conn, error)) (net.Conn, error) {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if dialFn == nil {
		var d net.Dialer
		dialFn = d.DialContext
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return dialFn(dialCtx, "tcp", FormatTarget(host, port))
}

// Probe performs a single TCP connection attempt against target without retries or SSH handshake.
func Probe(ctx context.Context, target Target, opts Options) Result {
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	dial := opts.DialContext
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}

	addr := FormatTarget(target.Host, target.Port)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	conn, err := dial(probeCtx, "tcp", addr)
	elapsed := time.Since(start)

	res := Result{
		Alias:           target.Alias,
		Host:            target.Host,
		Port:            target.Port,
		LatencyMS:       elapsed.Milliseconds(),
		KnockConfigured: target.KnockConfigured,
		ViaJump:         target.ViaJump,
		JumpHost:        jumpHostPtr(target),
	}
	if err == nil {
		_ = conn.Close()
		res.Status = StatusOpen
		return res
	}

	status, msg := classifyError(err, probeCtx.Err(), timeout)
	res.Status = status
	res.Error = &msg
	return res
}

// CheckAll probes targets concurrently up to MaxConcurrency while preserving input order.
func CheckAll(ctx context.Context, targets []Target, opts Options) []Result {
	results := make([]Result, len(targets))
	if len(targets) == 0 {
		return results
	}

	limit := opts.MaxConcurrency
	if limit <= 0 {
		limit = DefaultMaxConcurrency
	}
	if limit > len(targets) {
		limit = len(targets)
	}

	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, tgt Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				msg := ctx.Err().Error()
				status := StatusError
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					status = StatusTimeout
				}
				results[idx] = Result{
					Alias:           tgt.Alias,
					Host:            tgt.Host,
					Port:            tgt.Port,
					Status:          status,
					Error:           &msg,
					KnockConfigured: tgt.KnockConfigured,
					ViaJump:         tgt.ViaJump,
					JumpHost:        jumpHostPtr(tgt),
				}
				return
			}
			results[idx] = Probe(ctx, tgt, opts)
		}(i, target)
	}
	wg.Wait()
	return results
}

// Summarize computes total, open, and unreachable counts from probe results.
func Summarize(results []Result) Summary {
	s := Summary{Total: len(results)}
	for _, r := range results {
		if r.Status == StatusOpen {
			s.Open++
		}
	}
	s.Unreachable = s.Total - s.Open
	return s
}

func classifyError(err, ctxErr error, timeout time.Duration) (Status, string) {
	if errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return StatusTimeout, fmt.Sprintf("no response within %s", formatTimeout(timeout))
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return StatusTimeout, fmt.Sprintf("no response within %s", formatTimeout(timeout))
		}
		return StatusDNSError, dnsErr.Error()
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StatusTimeout, fmt.Sprintf("no response within %s", formatTimeout(timeout))
	}
	if isConnRefused(err) {
		return StatusRefused, "connection refused"
	}
	return StatusError, err.Error()
}

func formatTimeout(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return d.String()
}
