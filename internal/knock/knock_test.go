package knock

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseStepsAndValidateProxyArgs(t *testing.T) {
	t.Parallel()

	steps, err := ParseSteps([]string{"TCP:7000", "udp:8000", "tcp:9000"})
	if err != nil || len(steps) != 3 || steps[0].String() != "tcp:7000" || steps[1].String() != "udp:8000" {
		t.Fatalf("ParseSteps valid: %+v err=%v", steps, err)
	}
	for _, bad := range [][]string{
		nil,
		{"icmp:7000"},
		{"tcp:0"},
		{"tcp:65536"},
		{"tcp:+22"},
		{"tcp"},
		make([]string, 17),
	} {
		if _, err := ParseSteps(bad); err == nil {
			t.Errorf("expected error for %v", bad)
		}
	}

	port, err := ValidateProxyArgs("web-1", "10.0.1.11", "22")
	if err != nil || port != 22 {
		t.Fatalf("ValidateProxyArgs valid: port=%d err=%v", port, err)
	}
	for _, tc := range [][3]string{
		{"", "10.0.1.11", "22"},
		{"-bad", "10.0.1.11", "22"},
		{"web 1", "10.0.1.11", "22"},
		{"web;id", "10.0.1.11", "22"},
		{"web$(id)", "10.0.1.11", "22"},
		{"web`id`", "10.0.1.11", "22"},
		{"web|sh", "10.0.1.11", "22"},
		{"web\n1", "10.0.1.11", "22"},
		{"web-1", "", "22"},
		{"web-1", "10.0.1.11", "0"},
		{"web-1", "10.0.1.11", "70000"},
		{"web-1", "10.0.1.11", "ssh"},
	} {
		if _, err := ValidateProxyArgs(tc[0], tc[1], tc[2]); err == nil {
			t.Errorf("expected ValidateProxyArgs rejection for %v", tc)
		}
	}
}

func TestExecuteFakeKnockDaemonOrderIntervalAndFailure(t *testing.T) {
	t.Parallel()

	// Start a synthetic local knock daemon listening on TCP -> UDP -> TCP;
	// only after receiving all 3 hits in order does it open the target TCP port.
	tcp1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp1.Close()
	udp2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp2.Close()
	tcp3, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp3.Close()

	// Reserve a target port (closed until knock succeeds).
	targetProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	targetPort := targetProbe.Addr().(*net.TCPAddr).Port
	_ = targetProbe.Close()

	type hit struct {
		step string
		at   time.Time
	}
	var mu sync.Mutex
	var hits []hit
	var targetLn net.Listener
	openTarget := func() {
		ln, lErr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", targetProbe.Addr().(*net.TCPAddr).String()[len("127.0.0.1:"):]))
		if lErr == nil {
			targetLn = ln
			go func() {
				for {
					c, aErr := ln.Accept()
					if aErr != nil {
						return
					}
					_ = c.Close()
				}
			}()
		}
	}
	defer func() {
		mu.Lock()
		if targetLn != nil {
			_ = targetLn.Close()
		}
		mu.Unlock()
	}()

	record := func(label string) {
		mu.Lock()
		defer mu.Unlock()
		hits = append(hits, hit{step: label, at: time.Now()})
		if len(hits) == 3 && hits[0].step == "tcp1" && hits[1].step == "udp2" && hits[2].step == "tcp3" {
			openTarget()
		}
	}

	go func() {
		for {
			c, aErr := tcp1.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
			record("tcp1")
		}
	}()
	go func() {
		buf := make([]byte, 16)
		for {
			n, _, rErr := udp2.ReadFrom(buf)
			if rErr != nil {
				return
			}
			if n >= 1 {
				record("udp2")
			}
		}
	}()
	go func() {
		for {
			c, aErr := tcp3.Accept()
			if aErr != nil {
				return
			}
			_ = c.Close()
			record("tcp3")
		}
	}()

	steps := []Step{
		{Proto: "tcp", Port: tcp1.Addr().(*net.TCPAddr).Port},
		{Proto: "udp", Port: udp2.LocalAddr().(*net.UDPAddr).Port},
		{Proto: "tcp", Port: tcp3.Addr().(*net.TCPAddr).Port},
	}

	var resolveCalls atomic.Int32
	ip, conn, err := Execute(context.Background(), "roundrobin.example", targetPort, steps, Options{
		Delay:        80 * time.Millisecond,
		StepTimeout:  300 * time.Millisecond,
		WaitInterval: 50 * time.Millisecond,
		WaitTimeout:  2 * time.Second,
		ResolveIP: func(context.Context, string) (net.IP, error) {
			resolveCalls.Add(1)
			return net.ParseIP("127.0.0.1"), nil
		},
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	_ = conn.Close()
	if ip.String() != "127.0.0.1" || resolveCalls.Load() != 1 {
		t.Fatalf("expected single IP resolution (127.0.0.1), got ip=%v calls=%d", ip, resolveCalls.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(hits) != 3 || hits[0].step != "tcp1" || hits[1].step != "udp2" || hits[2].step != "tcp3" {
		t.Fatalf("unexpected knock order: %+v", hits)
	}
	if d1 := hits[1].at.Sub(hits[0].at); d1 < 50*time.Millisecond {
		t.Fatalf("interval 0->1 too short: %v", d1)
	}
	if d2 := hits[2].at.Sub(hits[1].at); d2 < 50*time.Millisecond {
		t.Fatalf("interval 1->2 too short: %v", d2)
	}

	// Wrong sequence does not open a closed port -> ErrPortNotOpen.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	_, _, err = Execute(context.Background(), "127.0.0.1", closedPort, []Step{{Proto: "tcp", Port: closedPort}}, Options{
		Delay:        10 * time.Millisecond,
		StepTimeout:  50 * time.Millisecond,
		WaitInterval: 30 * time.Millisecond,
		WaitTimeout:  120 * time.Millisecond,
	})
	if !errors.Is(err, ErrPortNotOpen) {
		t.Fatalf("expected ErrPortNotOpen, got %v", err)
	}
}

func TestRelayBinaryIntegrityAndHalfClose(t *testing.T) {
	t.Parallel()

	// Echo server that reads until client half-closes (CloseWrite), verifies SHA-256,
	// then echoes all raw bytes (including NUL, \r\n, \n, 0xFF) back and closes.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	payload := make([]byte, 512*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	// Embed explicit CRLF/LF/NUL bytes to prove zero newline translation.
	copy(payload[:12], []byte{0x00, '\r', '\n', '\n', '\r', 0xFF, 0x1B, '[', '3', '1', 'm', 0x00})
	wantSum := sha256.Sum256(payload)

	serverErr := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			serverErr <- aErr
			return
		}
		defer conn.Close()
		got, rErr := io.ReadAll(conn)
		if rErr != nil {
			serverErr <- rErr
			return
		}
		_, wErr := conn.Write(got)
		serverErr <- wErr
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Relay(context.Background(), clientConn, bytes.NewReader(payload), &out); err != nil {
		t.Fatalf("Relay error: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatalf("server error: %v", err)
	}
	if gotSum := sha256.Sum256(out.Bytes()); gotSum != wantSum || out.Len() != len(payload) {
		t.Fatalf("binary relay mismatch: len=%d (want %d) checksums equal=%v", out.Len(), len(payload), gotSum == wantSum)
	}
}

func TestRelayPeerHalfClosePreservesUpload(t *testing.T) {
	t.Parallel()

	// Peer immediately half-closes its write side (causing download EOF right away)
	// while reading the full 1 MiB upload from the client.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	payload := make([]byte, 1024*1024)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(payload)

	type serverResult struct {
		n   int
		sum [32]byte
		err error
	}
	srvCh := make(chan serverResult, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			srvCh <- serverResult{err: aErr}
			return
		}
		defer conn.Close()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		got, rErr := io.ReadAll(conn)
		srvCh <- serverResult{n: len(got), sum: sha256.Sum256(got), err: rErr}
	}()

	clientConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Relay(context.Background(), clientConn, bytes.NewReader(payload), &out); err != nil {
		t.Fatalf("Relay failed on peer half-close: %v", err)
	}
	res := <-srvCh
	if res.err != nil {
		t.Fatalf("server read error: %v", res.err)
	}
	if res.n != len(payload) || res.sum != wantSum {
		t.Fatalf("upload truncated on peer half-close: got %d bytes (want %d), checksum equal=%v", res.n, len(payload), res.sum == wantSum)
	}
}

func TestIPv6ZoneAndAddressFamily(t *testing.T) {
	t.Parallel()

	// 1. Scoped IPv6 link-local literal preserves %eth0 zone in both TCP/UDP knocks and final TCP dial.
	var tcpAddrs, udpAddrs []string
	addr, conn, err := Execute(context.Background(), "fe80::1234%eth0", 22, []Step{
		{Proto: "tcp", Port: 7000},
		{Proto: "udp", Port: 8000},
	}, Options{
		Delay:        5 * time.Millisecond,
		StepTimeout:  50 * time.Millisecond,
		WaitInterval: 10 * time.Millisecond,
		WaitTimeout:  200 * time.Millisecond,
		DialContext: func(_ context.Context, _, target string) (net.Conn, error) {
			tcpAddrs = append(tcpAddrs, target)
			if target == "[fe80::1234%eth0]:22" {
				c1, c2 := net.Pipe()
				_ = c2.Close()
				return c1, nil
			}
			return nil, errors.New("refused")
		},
		SendUDP: func(_ context.Context, target string) error {
			udpAddrs = append(udpAddrs, target)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("scoped IPv6 Execute failed: %v", err)
	}
	_ = conn.Close()
	if addr.String() != "fe80::1234%eth0" {
		t.Fatalf("addr = %q, want fe80::1234%%eth0", addr.String())
	}
	if len(tcpAddrs) != 2 || tcpAddrs[0] != "[fe80::1234%eth0]:7000" || tcpAddrs[1] != "[fe80::1234%eth0]:22" {
		t.Fatalf("TCP dial targets lost IPv6 zone: %v", tcpAddrs)
	}
	if len(udpAddrs) != 1 || udpAddrs[0] != "[fe80::1234%eth0]:8000" {
		t.Fatalf("UDP knock targets lost IPv6 zone: %v", udpAddrs)
	}

	// 2. Dual-stack lookup with wrong family first honors AddressFamily=inet and AddressFamily=inet6 (including zone).
	dualLookup := func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("fe80::cafe"), Zone: "en0"},
			{IP: net.ParseIP("192.0.2.10")},
		}, nil
	}
	got4, err := ResolveSingleAddr(context.Background(), "dual.example", Options{
		AddressFamily: "inet",
		LookupIPAddrs: dualLookup,
	})
	if err != nil || got4.String() != "192.0.2.10" {
		t.Fatalf("AddressFamily=inet: got=%q err=%v", got4, err)
	}
	got6, err := ResolveSingleAddr(context.Background(), "dual.example", Options{
		AddressFamily: "inet6",
		LookupIPAddrs: dualLookup,
	})
	if err != nil || got6.String() != "fe80::cafe%en0" {
		t.Fatalf("AddressFamily=inet6: got=%q err=%v", got6, err)
	}
	if _, err := ResolveSingleAddr(context.Background(), "fe80::1%eth0", Options{AddressFamily: "inet"}); err == nil {
		t.Fatal("expected AddressFamily=inet mismatch error for IPv6 literal")
	}
}
