package wifi

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// AP is one access point seen in a scan.
type AP struct {
	BSSID     string `json:"bssid"`
	ESSID     string `json:"essid"`
	Channel   int    `json:"channel"`
	Power     int    `json:"power"` // dBm, negative; higher (closer to 0) is stronger
	Privacy   string `json:"privacy"`
	Cipher    string `json:"cipher"`
	Auth      string `json:"auth"`
	Beacons   int    `json:"beacons"`
	Data      int    `json:"data"`
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
	Clients   int    `json:"clients"`
}

// Client is one station (device) seen in a scan.
type Client struct {
	MAC       string   `json:"mac"`
	BSSID     string   `json:"bssid"` // (not associated) when roaming
	Power     int      `json:"power"`
	Packets   int      `json:"packets"`
	FirstSeen string   `json:"first_seen,omitempty"`
	Probes    []string `json:"probes,omitempty"`
	LastSeen  string   `json:"last_seen,omitempty"`
}

// ScanResult is a snapshot of a running scan.
type ScanResult struct {
	APs     []AP     `json:"aps"`
	Clients []Client `json:"clients"`
}

// StartScan runs airodump-ng on a monitor interface, writing CSV that Daru
// parses on demand. Pass a channel to lock to one, or 0 to hop all channels.
// band is "", "bg" (2.4 GHz) or "a" (5 GHz).
func (m *Manager) StartScan(ctx context.Context, iface string, channel int, band string) (*Job, error) {
	bin := resolve("airodump-ng")
	if bin == "" {
		return nil, errNotInstalled("aircrack-ng")
	}
	if !validIface(iface) {
		return nil, errBadIface
	}
	dir, err := os.MkdirTemp(wifiDir("scans"), "scan-")
	if err != nil {
		return nil, err
	}
	prefix := filepath.Join(dir, "scan")
	args := []string{"--output-format", "csv", "--write-interval", "1", "-w", prefix}
	if channel > 0 {
		args = append(args, "--channel", strconv.Itoa(channel))
	}
	if band == "bg" || band == "a" || band == "abg" {
		args = append(args, "--band", band)
	}
	args = append(args, iface)
	j := &Job{Iface: iface, outDir: dir}
	return m.start(ctx, "scan", "Scanning the air", j, bin, args)
}

// ScanResult reads and parses the latest CSV for a scan job.
func (m *Manager) ScanResult(id string) (ScanResult, bool) {
	j, ok := m.Get(id)
	if !ok {
		return ScanResult{}, false
	}
	j.mu.Lock()
	dir := j.outDir
	j.mu.Unlock()
	if dir == "" {
		return ScanResult{}, false
	}
	// airodump writes scan-01.csv, scan-02.csv, ...; read the newest.
	matches, _ := filepath.Glob(filepath.Join(dir, "scan-*.csv"))
	if len(matches) == 0 {
		return ScanResult{}, true
	}
	newest := matches[len(matches)-1]
	b, err := os.ReadFile(newest) // #nosec G304 -- path is a file Daru itself wrote in its own temp dir
	if err != nil {
		return ScanResult{}, true
	}
	return parseAirodumpCSV(string(b)), true
}

// parseAirodumpCSV parses airodump-ng CSV output into APs and clients.
func parseAirodumpCSV(s string) ScanResult {
	var res ScanResult
	// The file has two sections separated by a blank line and a second header.
	lines := strings.Split(s, "\n")
	section := 0 // 0 before AP header, 1 in APs, 2 in clients
	clientCount := map[string]int{}
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "BSSID,") {
			section = 1
			continue
		}
		if strings.HasPrefix(trimmed, "Station MAC,") {
			section = 2
			continue
		}
		f := splitCSV(line)
		switch section {
		case 1:
			if len(f) < 14 || !isMAC(f[0]) {
				continue
			}
			// airodump emits a placeholder row (channel -1) for an AP it has
			// not resolved yet; skip it so the table stays clean.
			if atoi(f[3]) < 1 {
				continue
			}
			ap := AP{
				BSSID:     f[0],
				FirstSeen: f[1],
				LastSeen:  f[2],
				Channel:   atoi(f[3]),
				Privacy:   f[5],
				Cipher:    f[6],
				Auth:      f[7],
				Power:     atoi(f[8]),
				Beacons:   atoi(f[9]),
				Data:      atoi(f[10]),
				ESSID:     f[13],
			}
			if ap.ESSID == "" {
				ap.ESSID = "(hidden)"
			}
			res.APs = append(res.APs, ap)
		case 2:
			if len(f) < 6 || !isMAC(f[0]) {
				continue
			}
			cl := Client{
				MAC:       f[0],
				FirstSeen: f[1],
				LastSeen:  f[2],
				Power:     atoi(f[3]),
				Packets:   atoi(f[4]),
				BSSID:     strings.TrimSpace(f[5]),
			}
			if len(f) > 6 {
				for _, p := range f[6:] {
					if p = strings.TrimSpace(p); p != "" {
						cl.Probes = append(cl.Probes, p)
					}
				}
			}
			if isMAC(cl.BSSID) {
				clientCount[cl.BSSID]++
			}
			res.Clients = append(res.Clients, cl)
		}
	}
	for i := range res.APs {
		res.APs[i].Clients = clientCount[res.APs[i].BSSID]
	}
	return res
}

// splitCSV splits an airodump CSV line and trims each field.
func splitCSV(line string) []string {
	parts := strings.Split(line, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func atoi(s string) int {
	v, _ := strconv.Atoi(strings.TrimSpace(s))
	return v
}
