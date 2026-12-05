//go:build !windows

package wifi

import (
	"os/exec"
	"syscall"
)

// setPgid puts the child in its own process group so a whole tool tree
// (airodump, hcxdumptool and their helpers) can be signalled together.
func setPgid(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killGroup kills the child's process group, so nothing is left behind.
func killGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
