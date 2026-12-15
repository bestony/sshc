//go:build !windows

package connect

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRunnerSignals(t *testing.T) {
	if path := os.Getenv("SSHC_TEST_SIGNAL_READY"); path != "" {
		child := exec.Command("sh", "-c", `trap 'exit 47' INT QUIT; : > "$SSHC_TEST_SIGNAL_READY"; while :; do sleep 0.05; done`)
		status, e := Run(child)
		if e != nil {
			os.Exit(99)
		}
		os.Exit(status)
	}
	for _, tc := range []struct {
		sig   syscall.Signal
		group bool
		want  int
	}{{syscall.SIGINT, true, 47}, {syscall.SIGQUIT, true, 47}, {syscall.SIGHUP, false, 129}, {syscall.SIGTERM, false, 143}} {
		p := filepath.Join(t.TempDir(), "ready")
		runner := exec.Command(os.Args[0], "-test.run=^TestRunnerSignals$")
		runner.Env = append(os.Environ(), "SSHC_TEST_SIGNAL_READY="+p)
		runner.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if e := runner.Start(); e != nil {
			t.Fatal(e)
		}
		pid := runner.Process.Pid
		t.Cleanup(func() {
			if runner.ProcessState == nil {
				syscall.Kill(-pid, syscall.SIGKILL)
				runner.Wait()
			}
		})
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, e := os.Stat(p); e == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("runner not ready")
			}
			time.Sleep(10 * time.Millisecond)
		}
		target := pid
		if tc.group {
			target = -pid
		}
		if e := syscall.Kill(target, tc.sig); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- runner.Wait() }()
		select {
		case <-done:
			if runner.ProcessState.ExitCode() != tc.want {
				t.Fatalf("%v: %v", tc.sig, runner.ProcessState)
			}
		case <-time.After(5 * time.Second):
			syscall.Kill(-pid, syscall.SIGKILL)
			<-done
			t.Fatal("runner failed to terminate")
		}
	}
}
