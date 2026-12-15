package sshagent

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func startMockUnixAgent(t *testing.T, sockPath string, nkeys uint32) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req [5]byte
				if _, err := c.Read(req[:]); err != nil {
					return
				}
				if req[4] != sshAgentRequestIdentities {
					return
				}
				// Payload: [12][uint32 nkeys]
				var resp [9]byte
				binary.BigEndian.PutUint32(resp[0:4], 5)
				resp[4] = sshAgentIdentitiesAnswer
				binary.BigEndian.PutUint32(resp[5:9], nkeys)
				_, _ = c.Write(resp[:])
			}(conn)
		}
	}()
}

type mockRW struct {
	io.Reader
	io.Writer
}

func TestQueryIdentitiesProtocolAndSafetyCap(t *testing.T) {
	// Valid response with 3 keys.
	var resp bytes.Buffer
	_ = binary.Write(&resp, binary.BigEndian, uint32(5))
	resp.WriteByte(sshAgentIdentitiesAnswer)
	_ = binary.Write(&resp, binary.BigEndian, uint32(3))

	var writeBuf bytes.Buffer
	rw := mockRW{Reader: bytes.NewReader(resp.Bytes()), Writer: &writeBuf}
	n, err := QueryIdentitiesCount(rw)
	if err != nil || n != 3 {
		t.Fatalf("QueryIdentitiesCount=%d err=%v, want 3", n, err)
	}
	if !bytes.Equal(writeBuf.Bytes(), []byte{0, 0, 0, 1, 11}) {
		t.Fatalf("unexpected request frame: %x", writeBuf.Bytes())
	}

	// Oversized length (>4MiB) must be rejected immediately without huge allocation.
	var huge bytes.Buffer
	_ = binary.Write(&huge, binary.BigEndian, uint32(maxAgentResponseBytes+1))
	rwHuge := mockRW{Reader: bytes.NewReader(huge.Bytes()), Writer: &bytes.Buffer{}}
	if _, err := QueryIdentitiesCount(rwHuge); err == nil {
		t.Fatal("expected error for oversized agent response")
	}
}

func TestListUnixRealSocketsAndZeroSideEffects(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix socket test")
	}
	// Keep temp dir short for Unix domain socket path limit.
	tmp, err := os.MkdirTemp("", "sshc-ag-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })

	sysSock := filepath.Join(tmp, "sys.sock")
	startMockUnixAgent(t, sysSock, 0)

	opDir := filepath.Join(tmp, ".1password")
	if err := os.MkdirAll(opDir, 0700); err != nil {
		t.Fatal(err)
	}
	opSock := filepath.Join(opDir, "agent.sock")
	startMockUnixAgent(t, opSock, 2)

	res, err := List(ListOptions{
		TargetOS: "linux",
		Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return sysSock
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return tmp, nil },
		Timeout:     time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Agents) != 2 {
		t.Fatalf("expected 2 agents, got %d", len(res.Agents))
	}
	if res.Agents[0].Name != AgentSystem || res.Agents[0].Status != StatusRunning || res.Agents[0].Keys == nil || *res.Agents[0].Keys != 0 {
		t.Fatalf("unexpected system agent: %+v", res.Agents[0])
	}
	if res.Agents[1].Name != Agent1Password || res.Agents[1].Status != StatusRunning || res.Agents[1].Keys == nil || *res.Agents[1].Keys != 2 || res.Agents[1].ConfigValue != Linux1PasswordConfigVal {
		t.Fatalf("unexpected 1password agent: %+v", res.Agents[1])
	}

	// Clean home directory: List must never create any files or directories.
	cleanHome := t.TempDir()
	resClean, err := List(ListOptions{
		TargetOS:    "darwin",
		Getenv:      func(string) string { return "" },
		UserHomeDir: func() (string, error) { return cleanHome, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if resClean.Agents[0].Status != StatusUnavailable || resClean.Agents[1].Status != StatusNotRunning || resClean.Agents[1].ConfigValue != MacOS1PasswordConfigVal {
		t.Fatalf("unexpected clean darwin result: %+v", resClean.Agents)
	}
	entries, _ := os.ReadDir(cleanHome)
	if len(entries) != 0 {
		t.Fatalf("List created files in clean home: %v", entries)
	}
}

func TestListWindowsSharedPipeAndPermissionDeniedIsolation(t *testing.T) {
	two := 2
	one := 1

	// Case A: Windows ssh-agent service is running -> owns shared pipe.
	resSys, err := List(ListOptions{
		TargetOS: "windows",
		Getenv:   func(string) string { return "" },
		ProbeEndpoint: func(path string, _ time.Duration) ProbeOutcome {
			if path == WindowsOpenSSHPipe {
				return ProbeOutcome{Status: StatusRunning, Keys: &one}
			}
			return ProbeOutcome{Status: StatusNotRunning}
		},
		WinSSHAgentRunning: func() (bool, error) { return true, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resSys.Agents[0].SharedPipe || resSys.Agents[0].Status != StatusRunning || *resSys.Agents[0].Keys != 1 {
		t.Fatalf("expected system agent owning Windows pipe, got %+v", resSys.Agents[0])
	}
	if !resSys.Agents[1].SharedPipe || resSys.Agents[1].Status != StatusNotRunning || resSys.Agents[1].ConfigValue != WindowsOpenSSHPipe {
		t.Fatalf("expected 1password not running while ssh-agent service runs, got %+v", resSys.Agents[1])
	}
	if len(resSys.Warnings) == 0 || resSys.Warnings[0].Code != "windows_shared_pipe" {
		t.Fatalf("expected windows_shared_pipe warning, got %+v", resSys.Warnings)
	}

	// Case B: Windows ssh-agent service stopped -> active named pipe attributed to 1Password.
	res1P, err := List(ListOptions{
		TargetOS: "windows",
		Getenv:   func(string) string { return "" },
		ProbeEndpoint: func(path string, _ time.Duration) ProbeOutcome {
			if path == WindowsOpenSSHPipe {
				return ProbeOutcome{Status: StatusRunning, Keys: &two}
			}
			return ProbeOutcome{Status: StatusNotRunning}
		},
		WinSSHAgentRunning: func() (bool, error) { return false, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res1P.Agents[0].Status != StatusNotRunning || res1P.Agents[1].Status != StatusRunning || *res1P.Agents[1].Keys != 2 {
		t.Fatalf("expected 1password owning Windows pipe when service stopped, got %+v", res1P.Agents)
	}

	// Case C: Permission denied on one socket must not abort probing the other agent.
	resPerm, err := List(ListOptions{
		TargetOS: "linux",
		Getenv: func(k string) string {
			if k == "SSH_AUTH_SOCK" {
				return "/restricted.sock"
			}
			return ""
		},
		UserHomeDir: func() (string, error) { return "/home/dev", nil },
		ProbeEndpoint: func(path string, _ time.Duration) ProbeOutcome {
			if path == "/restricted.sock" {
				return ProbeOutcome{Status: StatusPermissionDenied, ErrMsg: "permission denied"}
			}
			if strings.HasSuffix(path, "agent.sock") {
				return ProbeOutcome{Status: StatusRunning, Keys: &two}
			}
			return ProbeOutcome{Status: StatusNotRunning}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resPerm.Agents[0].Status != StatusPermissionDenied || resPerm.Agents[1].Status != StatusRunning || *resPerm.Agents[1].Keys != 2 {
		t.Fatalf("permission_denied isolation failed: %+v", resPerm.Agents)
	}
}
