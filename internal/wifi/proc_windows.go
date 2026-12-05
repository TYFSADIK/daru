//go:build windows

package wifi

import "os/exec"

// Wi-Fi monitor-mode tooling is Linux-only; these are no-ops so the package
// still builds on Windows for cross-compilation checks.
func setPgid(cmd *exec.Cmd) {}

func killGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
