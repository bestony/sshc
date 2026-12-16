package netprobe

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestFormatTargetAndDuration(t *testing.T) {
	t.Parallel()
	cases := []struct {
		host string
		port int
		want string
	}{
		{"db.internal", 2222, "db.internal:2222"},
		{"10.0.1.11", 22, "10.0.1.11:22"},
		{"::1", 22, "[::1]:22"},
		{"[::1]", 2222, "[::1]:2222"},
		{"2001:db8::1", 443, "[2001:db8::1]:443"},
	}
	for _, tc := range cases {
		if got := FormatTarget(tc.host, tc.port); got != tc.want {
			t.Errorf("FormatTarget(%q, %d) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}
	if got := FormatDuration(38 * time.Millisecond); got != "38ms" {
		t.Errorf("FormatDuration(38ms) = %q, want 38ms", got)
	}
	if got := FormatDuration(2 * time.Second); got != "2.0s" {
		t.Errorf("FormatDuration(2s) = %q, want 2.0s", got)
	}
}

func TestProbeOpenAndRefused(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	accepted := make(chan []byte, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		data, _ := io.ReadAll(conn)
		accepted <- data
	}()

	res := Probe(context.Background(), Target{
		Alias:           "local-open",
		Host:            "127.0.0.1",
		Port:            tcpAddr.Port,
		KnockConfigured: true,
	}, Options{Timeout: 2 * time.Second})

	if res.Status != StatusOpen || res.Error != nil || res.Alias != "local-open" || res.Port != tcpAddr.Port || !res.KnockConfigured {
		t.Fatalf("unexpected open result: %+v", res)
	}
	select {
	case data := <-accepted:
		if len(data) != 0 {
			t.Fatalf("probe sent unexpected bytes %q; must close immediately without SSH handshake", string(data))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("listener did not observe immediate close")
	}

	// Obtain a closed ephemeral port by binding and closing it before probing.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	refused := Probe(context.Background(), Target{
		Alias: "local-closed",
		Host:  "127.0.0.1",
		Port:  closedPort,
	}, Options{Timeout: 2 * time.Second})
	if refused.Status != StatusRefused || refused.Error == nil || *refused.Error == "" {
		t.Fatalf("unexpected refused result: %+v", refused)
	}
}

func TestProbeStatusClassificationAndSingleAttempt(t *testing.T) {
	t.Parallel()

	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		res := Probe(context.Background(), Target{Alias: "slow", Host: "10.0.1.12", Port: 22}, Options{
			Timeout: 80 * time.Millisecond,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				attempts.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			},
		})
		if res.Status != StatusTimeout || res.Error == nil || attempts.Load() != 1 {
			t.Fatalf("timeout result = %+v attempts=%d", res, attempts.Load())
		}
	})

	t.Run("dns_timeout_counts_as_timeout", func(t *testing.T) {
		t.Parallel()
		res := Probe(context.Background(), Target{Alias: "slow-dns", Host: "slow.example", Port: 22}, Options{
			Timeout: 100 * time.Millisecond,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.DNSError{Err: "i/o timeout", Name: "slow.example", IsTimeout: true}
			},
		})
		if res.Status != StatusTimeout || res.Error == nil {
			t.Fatalf("dns timeout result = %+v", res)
		}
	})

	t.Run("dns_error", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		res := Probe(context.Background(), Target{Alias: "missing", Host: "nonexistent.invalid", Port: 22}, Options{
			Timeout: time.Second,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				attempts.Add(1)
				return nil, &net.DNSError{Err: "no such host", Name: "nonexistent.invalid", IsNotFound: true}
			},
		})
		if res.Status != StatusDNSError || res.Error == nil || attempts.Load() != 1 {
			t.Fatalf("dns_error result = %+v attempts=%d", res, attempts.Load())
		}
	})

	t.Run("generic_error", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		res := Probe(context.Background(), Target{Alias: "unreach", Host: "198.51.100.1", Port: 22}, Options{
			Timeout: time.Second,
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				attempts.Add(1)
				return nil, errors.New("network is unreachable")
			},
		})
		if res.Status != StatusError || res.Error == nil || *res.Error != "network is unreachable" || attempts.Load() != 1 {
			t.Fatalf("generic error result = %+v attempts=%d", res, attempts.Load())
		}
	})
}

func TestCheckAllPreservesOrderAndCapsConcurrency(t *testing.T) {
	t.Parallel()

	targets := make([]Target, 12)
	for i := range targets {
		targets[i] = Target{
			Alias: "host-" + string(rune('a'+i)),
			Host:  "127.0.0.1",
			Port:  2200 + i,
		}
	}

	var active, peak atomic.Int32
	results := CheckAll(context.Background(), targets, Options{
		Timeout:        time.Second,
		MaxConcurrency: 4,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			cur := active.Add(1)
			for {
				prev := peak.Load()
				if cur <= prev || peak.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer active.Add(-1)

			// Complete later targets faster to prove output stays in input order.
			_, portStr, _ := net.SplitHostPort(addr)
			delay := 25 * time.Millisecond
			if portStr == "2211" || portStr == "2210" {
				delay = 2 * time.Millisecond
			}
			time.Sleep(delay)
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	})

	if len(results) != len(targets) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(targets))
	}
	if peak.Load() > 4 {
		t.Fatalf("peak concurrency = %d, exceeded limit 4", peak.Load())
	}
	for i, want := range targets {
		if results[i].Alias != want.Alias || results[i].Port != want.Port || results[i].Status != StatusOpen {
			t.Fatalf("results[%d] = %+v, want alias=%s port=%d open", i, results[i], want.Alias, want.Port)
		}
	}
	sum := Summarize(results)
	if sum.Total != 12 || sum.Open != 12 || sum.Unreachable != 0 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
}

func TestProbeAndCheckAllPropagateViaJumpMetadata(t *testing.T) {
	t.Parallel()

	okDial := func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	direct := Probe(context.Background(), Target{Alias: "direct", Host: "10.0.0.1", Port: 22}, Options{DialContext: okDial})
	if direct.ViaJump || direct.JumpHost != nil {
		t.Fatalf("direct target should have ViaJump=false JumpHost=nil, got %+v", direct)
	}

	jumped := Probe(context.Background(), Target{Alias: "web-1", Host: "203.0.113.10", Port: 2222, ViaJump: true, JumpHost: "edge"}, Options{DialContext: okDial})
	if !jumped.ViaJump || jumped.JumpHost == nil || *jumped.JumpHost != "edge" {
		t.Fatalf("jumped target should propagate ViaJump=true JumpHost=edge, got %+v", jumped)
	}

	// Verify canceled CheckAll context also preserves ViaJump and JumpHost.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := CheckAll(ctx, []Target{{Alias: "web-1", Host: "203.0.113.10", Port: 2222, ViaJump: true, JumpHost: "edge"}}, Options{DialContext: okDial})
	if len(canceled) != 1 || !canceled[0].ViaJump || canceled[0].JumpHost == nil || *canceled[0].JumpHost != "edge" {
		t.Fatalf("canceled CheckAll result did not preserve jump fields: %+v", canceled)
	}
}
