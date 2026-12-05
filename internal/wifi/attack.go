package wifi

import (
	"context"
	"fmt"
	"strconv"
)

// Deauth sends deauthentication frames, for testing the resilience of a network
// you own. engine is "aireplay" or "mdk4". count 0 means continuous until the
// job is stopped. An optional client confines it to one station.
func (m *Manager) Deauth(ctx context.Context, iface, bssid, client string, count int, engine string) (*Job, error) {
	if !validIface(iface) || !isMAC(bssid) {
		return nil, errBadIface
	}
	if client != "" && !isMAC(client) {
		return nil, errBadIface
	}
	if count < 0 || count > 100000 {
		return nil, errBadIface
	}
	var bin string
	var args []string
	switch engine {
	case "mdk4":
		bin = resolve("mdk4")
		args = []string{iface, "d", "-B", bssid}
	default: // aireplay
		bin = resolve("aireplay-ng")
		args = []string{"--deauth", strconv.Itoa(count), "-a", bssid}
		if client != "" {
			args = append(args, "-c", client)
		}
		args = append(args, iface)
	}
	if bin == "" {
		return nil, errNotInstalled(map[string]string{"mdk4": "mdk4"}[engine])
	}
	j := &Job{Iface: iface, Target: bssid}
	return m.start(ctx, "deauth", "Deauth test against "+bssid, j, bin, args)
}

// StartWashScan scans for WPS-enabled access points.
func (m *Manager) StartWashScan(ctx context.Context, iface string) (*Job, error) {
	bin := resolve("wash")
	if bin == "" {
		return nil, errNotInstalled("wash")
	}
	if !validIface(iface) {
		return nil, errBadIface
	}
	j := &Job{Iface: iface}
	return m.start(ctx, "wash", "Scanning for WPS", j, bin, []string{"-i", iface})
}

// StartWPS runs a WPS PIN test against an access point you own, with Reaver or
// Bully. pixie enables the offline pixie-dust path (Reaver -K / Bully -d).
func (m *Manager) StartWPS(ctx context.Context, iface, bssid string, channel int, tool string, pixie bool) (*Job, error) {
	if !validIface(iface) || !isMAC(bssid) {
		return nil, errBadIface
	}
	var bin string
	var args []string
	switch tool {
	case "bully":
		bin = resolve("bully")
		args = []string{iface, "-b", bssid}
		if channel > 0 {
			args = append(args, "-c", strconv.Itoa(channel))
		}
		if pixie {
			args = append(args, "-d")
		}
	default: // reaver
		bin = resolve("reaver")
		args = []string{"-i", iface, "-b", bssid, "-vv"}
		if channel > 0 {
			args = append(args, "-c", strconv.Itoa(channel))
		}
		if pixie {
			args = append(args, "-K", "1")
		}
	}
	if bin == "" {
		return nil, errNotInstalled(tool)
	}
	j := &Job{Iface: iface, Target: bssid}
	return m.start(ctx, "wps", "WPS test against "+bssid, j, bin, args)
}

// StartBeaconFlood runs an mdk4 beacon flood to test how a network and its
// clients cope with many fake SSIDs around them.
func (m *Manager) StartBeaconFlood(ctx context.Context, iface string) (*Job, error) {
	bin := resolve("mdk4")
	if bin == "" {
		return nil, errNotInstalled("mdk4")
	}
	if !validIface(iface) {
		return nil, errBadIface
	}
	j := &Job{Iface: iface}
	return m.start(ctx, "flood", "Beacon flood test", j, bin, []string{iface, "b"})
}

// StartFramework launches one of the larger tools. Kismet and Bettercap run as
// background services with their own web interface (see the tool's WebUI).
// Wifite runs non-interactively. The menu-driven tools (airgeddon, fern,
// wifiphisher, eaphammer, hostapd-wpe) start here too; if a tool needs a
// terminal it says so in its output, and the operator runs it in a terminal
// on this computer with the command Daru shows.
func (m *Manager) StartFramework(ctx context.Context, id, iface string) (*Job, error) {
	t, ok := ToolByID(id)
	if !ok {
		return nil, errBadIface
	}
	if t.NeedsMonitor && !validIface(iface) {
		return nil, errBadIface
	}
	bin := resolve(t.Binary)
	if bin == "" {
		return nil, errNotInstalled(id)
	}
	var args []string
	switch id {
	case "kismet":
		args = []string{"-c", iface}
	case "bettercap":
		args = []string{"-iface", iface, "-caplet", "http-ui"}
	case "wifite":
		args = []string{"-i", iface, "--kill"}
	case "horst":
		args = []string{"-i", iface}
	case "wavemon":
		args = []string{} // reads the managed interface; terminal UI
	default:
		args = nil
	}
	j := &Job{Iface: iface}
	title := "Running " + t.Name
	if t.WebUI != "" {
		title = t.Name + " (open " + t.WebUI + ")"
	}
	job, err := m.start(ctx, "framework", title, j, bin, args)
	if err != nil {
		return nil, err
	}
	if t.WebUI != "" {
		job.mu.Lock()
		job.Result = t.WebUI
		job.mu.Unlock()
	}
	return job, nil
}

// InstallScript returns a shell script that installs every missing tool, using
// the package source each tool declares. The operator runs it once, as root.
func InstallScript() string {
	s := "#!/bin/sh\n# Install Daru's Wi-Fi tools. Run as root on Fedora.\nset -e\n\n"
	s += "dnf install -y dnf-plugins-core || true\n"
	s += "dnf install -y https://mirrors.rpmfusion.org/free/fedora/rpmfusion-free-release-$(rpm -E %fedora).noarch.rpm || true\n\n"
	repo, fusion, copr, pip, git := "", "", map[string]bool{}, "", ""
	for _, t := range Catalog {
		if t.Installed() || t.Package == "" && t.Source == "repo" {
			continue
		}
		switch {
		case t.Source == "repo":
			repo += " " + t.Package
		case t.Source == "rpmfusion":
			fusion += " " + t.Package
		case len(t.Source) > 5 && t.Source[:5] == "copr:":
			copr[t.Source[5:]] = true
			fusion += " " + t.Package
		case t.Source == "pip":
			pip += " " + t.Package
		case len(t.Source) > 4 && t.Source[:4] == "git:":
			git += fmt.Sprintf("git clone --depth 1 %s /opt/wifi/%s || true\n", t.Source[4:], t.ID)
			git += fmt.Sprintf("ln -sf /opt/wifi/%s/%s /opt/wifi/bin/%s 2>/dev/null || true\n", t.ID, gitLauncher(t.ID), t.Binary)
		}
	}
	if repo != "" {
		s += "dnf install -y --skip-unavailable" + repo + " || true\n"
	}
	for c := range copr {
		s += "dnf copr enable -y " + c + " || true\n"
	}
	if fusion != "" {
		s += "dnf install -y --skip-unavailable" + fusion + " || true\n"
	}
	if pip != "" {
		s += "python3 -m pip install --break-system-packages" + pip + " || pipx install" + pip + " || true\n"
	}
	if git != "" {
		s += "mkdir -p /opt/wifi/bin\n" + git
		s += "echo 'Cloned frameworks are in /opt/wifi; a few (airgeddon, eaphammer, fern) may need their own setup step from their README.'\n"
	}
	s += "echo 'Done. Reconnect the adapter if a tool reports it is busy.'\n"
	return s
}

// gitLauncher maps a git-installed tool to the file to link onto PATH.
func gitLauncher(id string) string {
	switch id {
	case "airgeddon":
		return "airgeddon.sh"
	case "eaphammer":
		return "eaphammer"
	case "fern":
		return "fern-wifi-cracker"
	default:
		return id
	}
}
