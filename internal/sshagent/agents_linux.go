//go:build !darwin && !windows

package sshagent

// defaultPlatformOS returns the native platform identifier for Linux/Unix builds.
func defaultPlatformOS() string { return "linux" }
