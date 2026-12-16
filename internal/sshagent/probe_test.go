package sshagent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildIdentitiesAnswer(ids []AgentIdentity) []byte {
	var body bytes.Buffer
	body.WriteByte(sshAgentIdentitiesAnswer)
	_ = binary.Write(&body, binary.BigEndian, uint32(len(ids)))
	for _, id := range ids {
		_ = binary.Write(&body, binary.BigEndian, uint32(len(id.KeyBlob)))
		body.Write(id.KeyBlob)
		_ = binary.Write(&body, binary.BigEndian, uint32(len(id.Comment)))
		body.WriteString(id.Comment)
	}
	var frame bytes.Buffer
	_ = binary.Write(&frame, binary.BigEndian, uint32(body.Len()))
	frame.Write(body.Bytes())
	return frame.Bytes()
}

func startMockUnixAgentWithIdentities(t *testing.T, sockPath string, ids []AgentIdentity) {
	t.Helper()
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	frame := buildIdentitiesAnswer(ids)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req [5]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				if req[4] != sshAgentRequestIdentities {
					return
				}
				_, _ = c.Write(frame)
			}(conn)
		}
	}()
}

func startMockUnixAgent(t *testing.T, sockPath string, nkeys uint32) {
	t.Helper()
	ids := make([]AgentIdentity, 0, nkeys)
	for i := uint32(0); i < nkeys; i++ {
		ids = append(ids, AgentIdentity{
			KeyBlob: []byte(fmt.Sprintf("synthetic-key-blob-%d", i)),
			Comment: fmt.Sprintf("key-%d@example", i),
		})
	}
	startMockUnixAgentWithIdentities(t, sockPath, ids)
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
	if len(res.Agents[1].LoadedIdentities) != 2 || res.Agents[1].LoadedIdentities[0].Comment != "key-0@example" {
		t.Fatalf("expected loaded identities propagated, got %+v", res.Agents[1].LoadedIdentities)
	}
	rawJSON, err := json.Marshal(res.Agents[1])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawJSON), "LoadedIdentities") || strings.Contains(string(rawJSON), "EndpointExists") || strings.Contains(string(rawJSON), "key-0@example") {
		t.Fatalf("internal identity fields leaked into AgentInfo JSON: %s", rawJSON)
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

func TestQueryIdentitiesFullProtocolAndValidation(t *testing.T) {
	want := []AgentIdentity{
		{KeyBlob: []byte{0, 0, 0, 11, 's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9', 0, 0, 0, 4, 1, 2, 3, 4}, Comment: "alice@dev"},
		{KeyBlob: []byte{0, 0, 0, 7, 's', 's', 'h', '-', 'r', 's', 'a', 0, 0, 0, 2, 5, 6}, Comment: ""},
	}
	frame := buildIdentitiesAnswer(want)
	var writeBuf bytes.Buffer
	got, err := QueryIdentities(mockRW{Reader: bytes.NewReader(frame), Writer: &writeBuf})
	if err != nil {
		t.Fatalf("QueryIdentities failed: %v", err)
	}
	if !bytes.Equal(writeBuf.Bytes(), []byte{0, 0, 0, 1, sshAgentRequestIdentities}) {
		t.Fatalf("unexpected request frame: %x", writeBuf.Bytes())
	}
	if len(got) != len(want) {
		t.Fatalf("got %d identities, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].KeyBlob, want[i].KeyBlob) || got[i].Comment != want[i].Comment {
			t.Fatalf("identity[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}

	// Zero keys.
	emptyFrame := buildIdentitiesAnswer(nil)
	gotEmpty, err := QueryIdentities(mockRW{Reader: bytes.NewReader(emptyFrame), Writer: &bytes.Buffer{}})
	if err != nil || len(gotEmpty) != 0 {
		t.Fatalf("expected 0 identities, got %+v err=%v", gotEmpty, err)
	}

	// Truncated declared count (claims 2 keys but provides 0 bytes).
	var trunc bytes.Buffer
	_ = binary.Write(&trunc, binary.BigEndian, uint32(5))
	trunc.WriteByte(sshAgentIdentitiesAnswer)
	_ = binary.Write(&trunc, binary.BigEndian, uint32(2))
	if _, err := QueryIdentities(mockRW{Reader: bytes.NewReader(trunc.Bytes()), Writer: &bytes.Buffer{}}); err == nil {
		t.Fatal("expected error for truncated identities payload")
	}

	// Oversized length (>4MiB).
	var huge bytes.Buffer
	_ = binary.Write(&huge, binary.BigEndian, uint32(maxAgentResponseBytes+1))
	if _, err := QueryIdentities(mockRW{Reader: bytes.NewReader(huge.Bytes()), Writer: &bytes.Buffer{}}); err == nil {
		t.Fatal("expected error for oversized identities response")
	}
}
