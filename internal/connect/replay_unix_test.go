//go:build !windows

package connect

import "os/exec"

func setCmdLine(*exec.Cmd, string) {}
