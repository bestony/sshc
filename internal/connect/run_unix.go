//go:build !windows

package connect

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func Run(cmd *exec.Cmd) (int, error) {
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	if err := cmd.Start(); err != nil {
		return 0, fileError(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case s := <-signals:
			if s == syscall.SIGTERM || s == syscall.SIGHUP {
				_ = cmd.Process.Signal(s)
			}
		case err := <-done:
			if cmd.ProcessState != nil {
				status := cmd.ProcessState.Sys().(syscall.WaitStatus)
				if status.Signaled() {
					return 128 + int(status.Signal()), nil
				}
				return cmd.ProcessState.ExitCode(), nil
			}
			return 0, err
		}
	}
}
