package wifi

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Adapter is one wireless interface and what it can do.
type Adapter struct {
	Iface        string   `json:"iface"`
	Phy          string   `json:"phy"`
	Driver       string   `json:"driver"`
	MAC          string   `json:"mac"`
	Mode         string   `json:"mode"`                // managed, monitor, AP, ...
	Modes        []string `json:"modes"`               // supported interface modes
	Channel      int      `json:"channel,omitempty"`   // current channel when known
	Bands        []string `json:"bands,omitempty"`     // "2.4 GHz", "5 GHz", "6 GHz"
	Connected    string   `json:"connected,omitempty"` // SSID if associated
	MonitorReady bool     `json:"monitor_ready"`
	// CarriesInternet is true for the interface currently associated to a
	// network, so the page warns before taking it into monitor mode.
	CarriesInternet bool `json:"carries_internet"`
	USB             bool `json:"usb"`
}

// isExec reports whether a path is an executable file.
func isExec(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

// Adapters lists wireless interfaces with their capabilities. It shells out to
// iw (read-only) and reads sysfs, so it works for a normal user.
func Adapters(ctx context.Context) []Adapter {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	dev, _ := exec.CommandContext(ctx, "iw", "dev").Output() // #nosec G204 -- fixed argv, no input
	ads := parseIWDev(string(dev))
	for i := range ads {
		a := &ads[i]
		a.Driver = ifaceDriver(a.Iface)
		a.USB = ifaceIsUSB(a.Iface)
		if a.Phy != "" {
			info, _ := exec.CommandContext(ctx, "iw", "phy", a.Phy, "info").Output() // #nosec G204 -- phy name from iw dev
			a.Modes, a.Bands = parsePhyInfo(string(info))
		}
		for _, m := range a.Modes {
			if m == "monitor" {
				a.MonitorReady = true
			}
		}
		a.CarriesInternet = a.Connected != "" || a.Mode == "managed" && hasDefaultRouteVia(a.Iface)
	}
	return ads
}

// parseIWDev reads `iw dev` output into adapters. Named interfaces only.
func parseIWDev(out string) []Adapter {
	var ads []Adapter
	var phy string
	var cur *Adapter
	flush := func() {
		if cur != nil && cur.Iface != "" {
			cur.Phy = phy
			ads = append(ads, *cur)
		}
		cur = nil
	}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "phy#"):
			flush()
			phy = "phy" + strings.TrimPrefix(line, "phy#")
		case strings.HasPrefix(line, "Interface "):
			flush()
			cur = &Adapter{Iface: strings.TrimSpace(strings.TrimPrefix(line, "Interface "))}
		case cur == nil:
			// Unnamed/non-netdev interface (e.g. P2P-device): ignore.
			continue
		case strings.HasPrefix(line, "addr "):
			cur.MAC = strings.TrimSpace(strings.TrimPrefix(line, "addr "))
		case strings.HasPrefix(line, "type "):
			cur.Mode = strings.TrimSpace(strings.TrimPrefix(line, "type "))
		case strings.HasPrefix(line, "ssid "):
			cur.Connected = strings.TrimSpace(strings.TrimPrefix(line, "ssid "))
		case strings.HasPrefix(line, "channel "):
			cur.Channel = firstInt(strings.TrimPrefix(line, "channel "))
		}
	}
	flush()
	return ads
}

// parsePhyInfo extracts supported interface modes and bands from `iw phy info`.
func parsePhyInfo(out string) (modes, bands []string) {
	lines := strings.Split(out, "\n")
	inModes := false
	seenBand := map[string]bool{}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "Supported interface modes:") {
			inModes = true
			continue
		}
		if inModes {
			if strings.HasPrefix(line, "* ") {
				modes = append(modes, strings.TrimSpace(strings.TrimPrefix(line, "*")))
				continue
			}
			inModes = false
		}
		// Frequencies tell us which bands exist.
		if strings.Contains(line, "MHz") && strings.HasPrefix(line, "* ") {
			mhz := firstInt(strings.TrimPrefix(line, "* "))
			b := bandOf(mhz)
			if b != "" && !seenBand[b] {
				seenBand[b] = true
				bands = append(bands, b)
			}
		}
	}
	return modes, bands
}

// bandOf names the Wi-Fi band for a centre frequency in MHz.
func bandOf(mhz int) string {
	switch {
	case mhz >= 2400 && mhz < 2500:
		return "2.4 GHz"
	case mhz >= 5000 && mhz < 5900:
		return "5 GHz"
	case mhz >= 5925 && mhz <= 7125:
		return "6 GHz"
	}
	return ""
}

// firstInt returns the first integer in s, or 0.
func firstInt(s string) int {
	n := ""
	for _, r := range s {
		if r >= '0' && r <= '9' {
			n += string(r)
		} else if n != "" {
			break
		}
	}
	v, _ := strconv.Atoi(n)
	return v
}

// ifaceDriver reads the driver module name for an interface from sysfs.
func ifaceDriver(iface string) string {
	p, err := filepath.EvalSymlinks("/sys/class/net/" + iface + "/device/driver/module")
	if err != nil {
		if p2, err2 := filepath.EvalSymlinks("/sys/class/net/" + iface + "/device/driver"); err2 == nil {
			return filepath.Base(p2)
		}
		return ""
	}
	return filepath.Base(p)
}

// ifaceIsUSB reports whether an interface sits on the USB bus.
func ifaceIsUSB(iface string) bool {
	p, err := filepath.EvalSymlinks("/sys/class/net/" + iface)
	return err == nil && strings.Contains(p, "/usb")
}

// hasDefaultRouteVia reports whether the default route uses this interface.
func hasDefaultRouteVia(iface string) bool {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == iface && f[1] == "00000000" {
			return true
		}
	}
	return false
}

// validIface guards interface names used in commands: letters, digits, and a
// few separators only, so nothing shell-special can slip through even though
// Daru never uses a shell.
func validIface(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' || r == ':') {
			return false
		}
	}
	return true
}
