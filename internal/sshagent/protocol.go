package sshagent

import (
	"encoding/binary"
	"fmt"
	"io"
)

const (
	sshAgentRequestIdentities = 11
	sshAgentIdentitiesAnswer  = 12
	maxAgentResponseBytes     = 4 << 20 // 4 MiB DoS cap
)

// AgentIdentity holds a single public key wire blob and comment returned by an SSH agent.
type AgentIdentity struct {
	KeyBlob []byte
	Comment string
}

func requestIdentitiesPayload(rw io.ReadWriter) ([]byte, error) {
	req := [5]byte{0, 0, 0, 1, sshAgentRequestIdentities}
	if _, err := rw.Write(req[:]); err != nil {
		return nil, err
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(rw, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := binary.BigEndian.Uint32(lenBuf[:])
	if msgLen == 0 || msgLen > maxAgentResponseBytes {
		return nil, fmt.Errorf("invalid ssh-agent response length: %d", msgLen)
	}

	payload := make([]byte, msgLen)
	if _, err := io.ReadFull(rw, payload); err != nil {
		return nil, err
	}
	if payload[0] != sshAgentIdentitiesAnswer {
		return nil, fmt.Errorf("unexpected ssh-agent response type: %d", payload[0])
	}
	if len(payload) < 5 {
		return nil, fmt.Errorf("truncated ssh-agent identities response")
	}
	return payload, nil
}

// QueryIdentitiesCount speaks the minimal OpenSSH agent protocol
// (SSH_AGENTC_REQUEST_IDENTITIES -> SSH_AGENT_IDENTITIES_ANSWER) over rw and
// returns the number of loaded identities.
func QueryIdentitiesCount(rw io.ReadWriter) (int, error) {
	payload, err := requestIdentitiesPayload(rw)
	if err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint32(payload[1:5])), nil
}

// QueryIdentities speaks SSH_AGENTC_REQUEST_IDENTITIES -> SSH_AGENT_IDENTITIES_ANSWER
// over rw and returns all loaded public key blobs and comments with strict bounds checking.
func QueryIdentities(rw io.ReadWriter) ([]AgentIdentity, error) {
	payload, err := requestIdentitiesPayload(rw)
	if err != nil {
		return nil, err
	}
	count := binary.BigEndian.Uint32(payload[1:5])
	// Each identity requires at least 8 bytes (two uint32 length prefixes).
	maxPossible := uint64(len(payload)-5) / 8
	if uint64(count) > maxPossible {
		return nil, fmt.Errorf("truncated ssh-agent identities response: declared %d keys", count)
	}

	identities := make([]AgentIdentity, 0, count)
	off := 5
	for i := uint32(0); i < count; i++ {
		blob, nextOff, ok := readAgentWireString(payload, off)
		if !ok {
			return nil, fmt.Errorf("truncated ssh-agent key blob at index %d", i)
		}
		commentBytes, nextOff, ok := readAgentWireString(payload, nextOff)
		if !ok {
			return nil, fmt.Errorf("truncated ssh-agent key comment at index %d", i)
		}
		blobCopy := make([]byte, len(blob))
		copy(blobCopy, blob)
		identities = append(identities, AgentIdentity{
			KeyBlob: blobCopy,
			Comment: string(commentBytes),
		})
		off = nextOff
	}
	return identities, nil
}

func readAgentWireString(buf []byte, off int) ([]byte, int, bool) {
	if off < 0 || uint64(off)+4 > uint64(len(buf)) {
		return nil, 0, false
	}
	n := binary.BigEndian.Uint32(buf[off : off+4])
	end := uint64(off) + 4 + uint64(n)
	if end > uint64(len(buf)) {
		return nil, 0, false
	}
	return buf[off+4 : int(end)], int(end), true
}
