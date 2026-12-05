package wifi

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// runShort runs a short command and returns combined output, with a timeout.
func runShort(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- fixed tool name with validated argv; no shell
	return string(out), err
}

// StartMonitor puts an interface into monitor mode in place, after handing it
// off from NetworkManager so the rest of the system keeps its connection. It
// refuses an interface that is carrying the default route, so the operator does
// not cut their own internet by accident.
func (m *Manager) StartMonitor(ctx context.Context, iface string) (string, error) {
	if !validIface(iface) {
		return "", errors.New("that interface name is not valid")
	}
	if hasDefaultRouteVia(iface) {
		return "", fmt.Errorf("%s is carrying this computer's internet; pick the USB adapter instead", iface)
	}
	var log strings.Builder
	step := func(name string, args ...string) {
		out, err := runShort(ctx, name, args...)
		fmt.Fprintf(&log, "$ %s %s\n%s", name, strings.Join(args, " "), out)
		if err != nil {
			fmt.Fprintf(&log, "(%v)\n", err)
		}
	}
	// Hand the interface off from NetworkManager (best effort), then switch it.
	step("nmcli", "device", "set", iface, "managed", "no")
	step("ip", "link", "set", iface, "down")
	out, err := runShort(ctx, "iw", "dev", iface, "set", "type", "monitor")
	log.WriteString(out)
	if err != nil {
		// Some drivers prefer `set monitor control`.
		if out2, err2 := runShort(ctx, "iw", iface, "set", "monitor", "control"); err2 != nil {
			step("ip", "link", "set", iface, "up")
			return log.String(), fmt.Errorf("could not switch %s to monitor mode: %w (%s)", iface, err, strings.TrimSpace(out2))
		}
	}
	step("ip", "link", "set", iface, "up")
	// Confirm.
	info, _ := runShort(ctx, "iw", "dev", iface, "info")
	if !strings.Contains(info, "type monitor") {
		return log.String(), fmt.Errorf("%s did not report monitor mode; check the adapter and driver", iface)
	}
	m.mu.Lock()
	m.monIface = iface
	m.monBase = iface
	m.mu.Unlock()
	return log.String(), nil
}

// StopMonitor returns an interface to managed mode and gives it back to
// NetworkManager.
func (m *Manager) StopMonitor(ctx context.Context, iface string) (string, error) {
	if !validIface(iface) {
		return "", errors.New("that interface name is not valid")
	}
	var log strings.Builder
	step := func(name string, args ...string) {
		out, err := runShort(ctx, name, args...)
		fmt.Fprintf(&log, "$ %s %s\n%s", name, strings.Join(args, " "), out)
		if err != nil {
			fmt.Fprintf(&log, "(%v)\n", err)
		}
	}
	step("ip", "link", "set", iface, "down")
	step("iw", "dev", iface, "set", "type", "managed")
	step("ip", "link", "set", iface, "up")
	step("nmcli", "device", "set", iface, "managed", "yes")
	m.mu.Lock()
	if m.monIface == iface {
		m.monIface, m.monBase = "", ""
	}
	m.mu.Unlock()
	return log.String(), nil
}

// SetChannel tunes a monitor interface to a channel.
func (m *Manager) SetChannel(ctx context.Context, iface string, ch int) (string, error) {
	if !validIface(iface) {
		return "", errors.New("that interface name is not valid")
	}
	if ch < 1 || ch > 196 {
		return "", errors.New("channel out of range")
	}
	return runShort(ctx, "iw", "dev", iface, "set", "channel", fmt.Sprint(ch))
}

// MonitorIface returns the interface Daru currently has in monitor mode, if any.
func (m *Manager) MonitorIface() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.monIface
}

// SetMAC changes an interface's hardware address with macchanger (random with
// -r, a specific address, or -p to restore the permanent one). The interface
// is brought down and up around the change.
func (m *Manager) SetMAC(ctx context.Context, iface, mode, mac string) (string, error) {
	if !validIface(iface) {
		return "", errors.New("that interface name is not valid")
	}
	var arg string
	switch mode {
	case "random":
		arg = "-r"
	case "permanent":
		arg = "-p"
	case "set":
		if !isMAC(mac) {
			return "", errors.New("that is not a valid hardware address")
		}
		arg = "-m"
	default:
		return "", errors.New("unknown mode")
	}
	var log strings.Builder
	down, _ := runShort(ctx, "ip", "link", "set", iface, "down")
	log.WriteString(down)
	var out string
	var err error
	if arg == "-m" {
		out, err = runShort(ctx, "macchanger", "-m", mac, iface)
	} else {
		out, err = runShort(ctx, "macchanger", arg, iface)
	}
	log.WriteString(out)
	up, _ := runShort(ctx, "ip", "link", "set", iface, "up")
	log.WriteString(up)
	return log.String(), err
}

// isMAC reports whether s looks like a MAC address.
func isMAC(s string) bool {
	parts := strings.Split(s, ":")
	if len(parts) != 6 {
		return false
	}
	for _, p := range parts {
		if len(p) != 2 {
			return false
		}
		for _, r := range p {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
	}
	return true
}
