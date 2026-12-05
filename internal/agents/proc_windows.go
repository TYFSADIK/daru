//go:build windows

package agents

import "os/exec"

func ownGroup(*exec.Cmd) {}

// stopGroup stops the agent. Windows has no process groups here, so
// programs it started may keep running.
func stopGroup(cmd *exec.Cmd) { _ = cmd.Process.Kill() }
