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

// QueryIdentitiesCount speaks the minimal OpenSSH agent protocol
// (SSH_AGENTC_REQUEST_IDENTITIES -> SSH_AGENT_IDENTITIES_ANSWER) over rw and
// returns the number of loaded identities.
func QueryIdentitiesCount(rw io.ReadWriter) (int, error) {
	req := [5]byte{0, 0, 0, 1, sshAgentRequestIdentities}
	if _, err := rw.Write(req[:]); err != nil {
		return 0, err
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(rw, lenBuf[:]); err != nil {
		return 0, err
	}
	msgLen := binary.BigEndian.Uint32(lenBuf[:])
	if msgLen == 0 || msgLen > maxAgentResponseBytes {
		return 0, fmt.Errorf("invalid ssh-agent response length: %d", msgLen)
	}

	payload := make([]byte, msgLen)
	if _, err := io.ReadFull(rw, payload); err != nil {
		return 0, err
	}
	if payload[0] != sshAgentIdentitiesAnswer {
		return 0, fmt.Errorf("unexpected ssh-agent response type: %d", payload[0])
	}
	if len(payload) < 5 {
		return 0, fmt.Errorf("truncated ssh-agent identities response")
	}
	return int(binary.BigEndian.Uint32(payload[1:5])), nil
}
