//go:build darwin

package sshagent

// defaultPlatformOS returns the native platform identifier for macOS builds.
func defaultPlatformOS() string { return "darwin" }
