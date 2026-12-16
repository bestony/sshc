//go:build !linux && !darwin && !windows

package askpass

import "os"

func inspectParentOS() ParentInfo {
	return ParentInfo{PID: os.Getppid()}
}
