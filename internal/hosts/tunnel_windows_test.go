//go:build windows

package hosts

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	sc "github.com/bestony/sshc/internal/sshconfig"
)

func TestPlanTunnelWindowsACLPreservation(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("XDG_STATE_HOME", stateDir)

	orig := "\ufeff# header\r\n# sshc: tags=prod\r\nHost prod-db\r\n    HostName 10.0.1.10\r\n"
	c := fixture(t, map[string]string{"config": orig})
	cfgPath := c.Tree.RootPath

	beforeACL, err := permissions(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	res, err := c.PlanTunnel(TunnelRequest{
		Command: "tunnel-add",
		Alias:   "prod-db",
		Name:    "db",
		Type:    TunnelLocal,
		Spec:    "5432:localhost:5432",
	})
	if err != nil || res.Plan.Capture() != nil {
		t.Fatalf("tunnel-add plan/capture: %v", err)
	}
	res.Plan.Verify = VerifyOptions{Disabled: true}
	if _, err := res.Plan.Commit(); err != nil {
		t.Fatalf("tunnel-add commit: %v", err)
	}
	afterAddACL, err := permissions(cfgPath)
	if err != nil || afterAddACL != beforeACL {
		t.Fatalf("tunnel-add altered Windows ACL: got %q want %q (err=%v)", afterAddACL, beforeACL, err)
	}

	tree2, err := sc.LoadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	c2 := Index(tree2)
	rmRes, err := c2.PlanTunnel(TunnelRequest{
		Command: "tunnel-rm",
		Alias:   "prod-db",
		Name:    "db",
	})
	if err != nil || rmRes.Plan.Capture() != nil {
		t.Fatalf("tunnel-rm plan/capture: %v", err)
	}
	rmRes.Plan.Verify = VerifyOptions{Disabled: true}
	if _, err := rmRes.Plan.Commit(); err != nil {
		t.Fatalf("tunnel-rm commit: %v", err)
	}
	afterRmACL, err := permissions(cfgPath)
	if err != nil || afterRmACL != beforeACL {
		t.Fatalf("tunnel-rm altered Windows ACL: got %q want %q (err=%v)", afterRmACL, beforeACL, err)
	}
	got, err := os.ReadFile(cfgPath)
	if err != nil || !bytes.Equal(got, []byte(orig)) {
		t.Fatalf("Windows round-trip mismatch: got %q want %q (err=%v)", string(got), orig, err)
	}
}
