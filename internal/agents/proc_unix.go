//go:build !windows

package agents

import (
	"os/exec"
	"syscall"
	"time"
)

// ownGroup runs the agent in its own process group, so stopping it also
// stops every program it started.
func ownGroup(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} }

// stopGroup asks the agent's process group to stop, then forces it.
func stopGroup(cmd *exec.Cmd) {
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	time.Sleep(3 * time.Second)
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
