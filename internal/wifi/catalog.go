// Package wifi drives monitor-mode Wi-Fi analysis: adapter and monitor-mode
// control, live scanning, handshake and PMKID capture, WPS, authorized active
// testing, and offline cracking. Every tool is run as an argv list (no shell)
// and every active operation is confined to networks the operator confirms
// they own or are authorized to test. All of it is person-only and audited by
// the API layer; the agents' account can never drive it.
package wifi

import (
	"os/exec"
	"sort"
)

// Group names a shelf of related tools in the UI.
type Group string

const (
	GroupCapture   Group = "Monitor and capture"
	GroupScan      Group = "Scanning and discovery"
	GroupWPS       Group = "WPS testing"
	GroupActive    Group = "Active testing"
	GroupRogue     Group = "Rogue AP and evil twin"
	GroupCrack     Group = "Password recovery"
	GroupFramework Group = "Frameworks"
	GroupUtility   Group = "Utilities"
)

// Tool is one Wi-Fi program Daru knows how to install, check and (for most)
// drive from the page.
type Tool struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Group Group  `json:"group"`
	// Binary is the command Daru looks for to decide if the tool is installed.
	Binary string `json:"binary"`
	Desc   string `json:"desc"`
	// Package is the name to install, when a package exists.
	Package string `json:"package,omitempty"`
	// Source says where it comes from on Fedora: "repo", "rpmfusion", "copr:<x>",
	// "pip", or "git:<url>". The install card uses it to build the command.
	Source string `json:"source"`
	// Offensive marks tools whose active use needs the authorization gate:
	// deauthentication, rogue APs, credential capture, and WPS attacks.
	Offensive bool `json:"offensive"`
	// NeedsMonitor marks tools that need a monitor-mode interface.
	NeedsMonitor bool `json:"needs_monitor"`
	// WebUI, when set, is the local URL the tool serves its own interface on
	// once started (kismet, bettercap), shown as a link.
	WebUI string `json:"web_ui,omitempty"`
	// Provides lists extra binaries the package installs, so a package that
	// ships several commands (aircrack-ng) reports them all.
	Provides []string `json:"provides,omitempty"`
}

// Catalog is every Wi-Fi tool Daru supports, in display order within groups.
var Catalog = []Tool{
	// Monitor and capture
	{ID: "aircrack-ng", Name: "Aircrack-ng suite", Group: GroupCapture, Binary: "airmon-ng", Package: "aircrack-ng", Source: "repo",
		Desc:         "The core suite: airmon-ng (monitor mode), airodump-ng (scan and capture), aireplay-ng (injection), aircrack-ng (crack).",
		NeedsMonitor: true, Provides: []string{"airmon-ng", "airodump-ng", "aireplay-ng", "aircrack-ng"}},
	{ID: "hcxdumptool", Name: "hcxdumptool", Group: GroupCapture, Binary: "hcxdumptool", Package: "hcxdumptool", Source: "copr:caiobruno/fedora-packages",
		Desc: "Capture PMKIDs and handshakes straight into a hashcat-ready file, no client needed.", NeedsMonitor: true, Offensive: true},
	{ID: "kismet", Name: "Kismet", Group: GroupCapture, Binary: "kismet", Package: "kismet", Source: "repo",
		Desc: "Wireless detector and sniffer with its own web interface; logs every AP and client it sees.", NeedsMonitor: true, WebUI: "http://127.0.0.1:2501"},
	{ID: "wireshark", Name: "Wireshark / tshark", Group: GroupCapture, Binary: "tshark", Package: "wireshark-cli", Source: "repo",
		Desc: "Decode captured frames in depth. Daru's Live Monitor already uses tshark; here it opens monitor-mode captures.", Provides: []string{"tshark", "dumpcap"}},
	{ID: "horst", Name: "horst", Group: GroupCapture, Binary: "horst", Source: "git:https://github.com/br101/horst.git",
		Desc: "Lightweight 802.11 analyzer: a fast live view of nodes, signal and channel use in the terminal.", NeedsMonitor: true},

	// Scanning and discovery
	{ID: "wavemon", Name: "wavemon", Group: GroupScan, Binary: "wavemon", Package: "wavemon", Source: "repo",
		Desc: "Live signal, noise and link quality for a managed interface. Good for aiming an antenna."},
	{ID: "wash", Name: "Wash", Group: GroupScan, Binary: "wash", Package: "reaver", Source: "repo",
		Desc: "Scan for access points with WPS enabled and show whether they are locked.", NeedsMonitor: true, Provides: []string{"wash", "reaver"}},

	// WPS testing
	{ID: "reaver", Name: "Reaver", Group: GroupWPS, Binary: "reaver", Package: "reaver", Source: "repo",
		Desc: "Test WPS PIN strength on an access point you own.", NeedsMonitor: true, Offensive: true},
	{ID: "bully", Name: "Bully", Group: GroupWPS, Binary: "bully", Package: "bully", Source: "copr:caiobruno/fedora-packages",
		Desc: "An alternative WPS PIN tester, sometimes more reliable than Reaver.", NeedsMonitor: true, Offensive: true},
	{ID: "pixiewps", Name: "Pixiewps", Group: GroupWPS, Binary: "pixiewps", Package: "pixiewps", Source: "repo",
		Desc: "Offline WPS PIN recovery (pixie-dust) from data Reaver or Bully collect.", Offensive: true},

	// Active testing
	{ID: "mdk4", Name: "MDK4", Group: GroupActive, Binary: "mdk4", Package: "mdk4", Source: "copr:caiobruno/fedora-packages",
		Desc: "Stress-test your own 802.11: deauthentication, beacon and authentication floods. Resilience testing only.", NeedsMonitor: true, Offensive: true},

	// Rogue AP and evil twin
	{ID: "wifiphisher", Name: "Wifiphisher", Group: GroupRogue, Binary: "wifiphisher", Package: "wifiphisher", Source: "pip",
		Desc: "Rogue-AP framework that runs phishing pages, to test whether people on your network can be fooled.", NeedsMonitor: true, Offensive: true},
	{ID: "eaphammer", Name: "EAPHammer", Group: GroupRogue, Binary: "eaphammer", Source: "git:https://github.com/s0lst1c3/eaphammer.git",
		Desc: "Test WPA2-Enterprise: evil-twin captures of RADIUS credentials against networks you run.", NeedsMonitor: true, Offensive: true},
	{ID: "hostapd-wpe", Name: "hostapd-wpe", Group: GroupRogue, Binary: "hostapd-wpe", Package: "hostapd-wpe", Source: "copr:caiobruno/fedora-packages",
		Desc: "A patched hostapd that acts as a rogue enterprise AP to capture credentials for testing.", NeedsMonitor: true, Offensive: true},

	// Password recovery
	{ID: "hashcat", Name: "Hashcat", Group: GroupCrack, Binary: "hashcat", Package: "hashcat", Source: "repo",
		Desc: "Recover Wi-Fi passwords from a captured handshake or PMKID. Uses the GPU when one is available."},
	{ID: "john", Name: "John the Ripper", Group: GroupCrack, Binary: "john", Package: "john", Source: "repo",
		Desc: "A second cracking engine with flexible word mangling rules.", Provides: []string{"john"}},
	{ID: "cowpatty", Name: "coWPAtty", Group: GroupCrack, Binary: "cowpatty", Package: "cowpatty", Source: "repo",
		Desc: "A focused WPA-PSK dictionary attack against a captured handshake."},
	{ID: "hcxtools", Name: "hcxtools", Group: GroupCrack, Binary: "hcxpcapngtool", Package: "hcxtools", Source: "repo",
		Desc: "Convert captures into hashcat and John formats (hcxpcapngtool) and inspect them.", Provides: []string{"hcxpcapngtool", "hcxhashtool"}},
	{ID: "crunch", Name: "Crunch", Group: GroupCrack, Binary: "crunch", Package: "crunch", Source: "copr:caiobruno/fedora-packages",
		Desc: "Generate wordlists from a pattern (length, character set) for a dictionary attack."},

	// Frameworks
	{ID: "wifite", Name: "Wifite2", Group: GroupFramework, Binary: "wifite", Package: "wifite", Source: "copr:caiobruno/fedora-packages",
		Desc: "An automated attack runner that drives the Aircrack suite, Reaver and others against targets you choose.", NeedsMonitor: true, Offensive: true},
	{ID: "airgeddon", Name: "Airgeddon", Group: GroupFramework, Binary: "airgeddon", Package: "airgeddon", Source: "copr:caiobruno/fedora-packages",
		Desc: "A menu-driven wrapper over the whole Wi-Fi toolkit. Daru launches it in a terminal; it runs its own menus.", NeedsMonitor: true, Offensive: true},
	{ID: "fern", Name: "Fern Wifi Cracker", Group: GroupFramework, Binary: "fern-wifi-cracker", Source: "git:https://github.com/savio-code/fern-wifi-cracker.git",
		Desc: "A graphical cracker for WEP/WPA/WPS. It has its own window, launched on this computer.", NeedsMonitor: true, Offensive: true},
	{ID: "bettercap", Name: "Bettercap", Group: GroupFramework, Binary: "bettercap", Package: "bettercap", Source: "copr:caiobruno/fedora-packages",
		Desc: "A network and Wi-Fi attack framework with its own web interface (the ui caplet).", NeedsMonitor: true, Offensive: true, WebUI: "http://127.0.0.1:8083"},

	// Utilities
	{ID: "macchanger", Name: "macchanger", Group: GroupUtility, Binary: "macchanger", Package: "macchanger", Source: "repo",
		Desc: "Change an adapter's hardware address before testing, then put it back."},
}

// byID indexes the catalog.
var byID = func() map[string]Tool {
	m := make(map[string]Tool, len(Catalog))
	for _, t := range Catalog {
		m[t.ID] = t
	}
	return m
}()

// ToolByID returns a tool and whether it is known.
func ToolByID(id string) (Tool, bool) { t, ok := byID[id]; return t, ok }

// Groups returns the group order for the UI.
func Groups() []Group {
	return []Group{GroupCapture, GroupScan, GroupWPS, GroupActive, GroupRogue, GroupCrack, GroupFramework, GroupUtility}
}

// Installed reports whether a tool's binary is on PATH (or in a common extra
// location). Frameworks installed by git report on their launcher being linked.
func (t Tool) Installed() bool { return resolve(t.Binary) != "" }

// resolve finds a binary on PATH or in common sbin/local locations that a
// service PATH often misses.
func resolve(name string) string {
	if name == "" {
		return ""
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin", "/opt/wifi/bin"} {
		p := d + "/" + name
		if isExec(p) {
			return p
		}
	}
	return ""
}

// Resolve is where a Wi-Fi program was found, or "" when it is missing.
func Resolve(name string) string { return resolve(name) }

// ToolStatus is the installed state of a tool for the page.
type ToolStatus struct {
	Tool
	IsInstalled bool     `json:"installed"`
	Missing     []string `json:"missing,omitempty"` // provided binaries not found
}

// Status returns every tool with its installed state.
func Status() []ToolStatus {
	out := make([]ToolStatus, 0, len(Catalog))
	for _, t := range Catalog {
		st := ToolStatus{Tool: t, IsInstalled: t.Installed()}
		for _, b := range t.Provides {
			if resolve(b) == "" {
				st.Missing = append(st.Missing, b)
			}
		}
		out = append(out, st)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Group < out[j].Group })
	return out
}
