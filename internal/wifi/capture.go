package wifi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Capture is a saved capture file on disk.
type Capture struct {
	Name      string    `json:"name"`
	Path      string    `json:"-"`
	Size      int64     `json:"size"`
	Modified  time.Time `json:"modified"`
	Kind      string    `json:"kind"`      // cap, pcapng, 22000, hccapx, ...
	Handshake bool      `json:"handshake"` // set by Inspect
	PMKID     bool      `json:"pmkid"`     // set by Inspect
	ESSID     string    `json:"essid,omitempty"`
}

var captureExts = map[string]bool{".cap": true, ".pcap": true, ".pcapng": true, ".hccapx": true, ".22000": true, ".hc22000": true, ".hccap": true}

// safeName lets a handler map a client-supplied file name back to a capture
// without any path traversal: it must be a plain base name with a known ext.
func safeName(name string) bool {
	if name == "" || name != filepath.Base(name) || strings.Contains(name, "..") {
		return false
	}
	return captureExts[strings.ToLower(filepath.Ext(name))]
}

// Captures lists saved captures, newest first.
func Captures() []Capture {
	dir := CapturesDir()
	ents, _ := os.ReadDir(dir)
	var out []Capture
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if !captureExts[ext] {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Capture{
			Name: e.Name(), Path: filepath.Join(dir, e.Name()),
			Size: info.Size(), Modified: info.ModTime(), Kind: strings.TrimPrefix(ext, "."),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified.After(out[j].Modified) })
	return out
}

// CapturePath maps a validated file name to its full path.
func CapturePath(name string) (string, bool) {
	if !safeName(name) {
		return "", false
	}
	p := filepath.Join(CapturesDir(), name)
	if _, err := os.Stat(p); err != nil {
		return "", false
	}
	return p, true
}

var reHandshake = regexp.MustCompile(`(?i)\b(\d+)\s+handshake`)

// Inspect checks a capture for a usable WPA handshake using aircrack-ng.
func Inspect(ctx context.Context, name string) (Capture, error) {
	p, ok := CapturePath(name)
	if !ok {
		return Capture{}, errBadIface
	}
	c := Capture{Name: name, Path: p, Kind: strings.TrimPrefix(strings.ToLower(filepath.Ext(name)), ".")}
	bin := resolve("aircrack-ng")
	if bin == "" {
		return c, errNotInstalled("aircrack-ng")
	}
	out, _ := runShort(ctx, bin, p)
	if m := reHandshake.FindStringSubmatch(out); m != nil && m[1] != "0" {
		c.Handshake = true
	}
	if strings.Contains(strings.ToLower(out), "pmkid") {
		c.PMKID = true
	}
	return c, nil
}

// StartHandshakeCapture records frames from one access point so a WPA handshake
// can be caught (pair it with a deauth to speed it up). It is confined to a
// BSSID the operator chose.
func (m *Manager) StartHandshakeCapture(ctx context.Context, iface, bssid string, channel int, essid string) (*Job, error) {
	bin := resolve("airodump-ng")
	if bin == "" {
		return nil, errNotInstalled("aircrack-ng")
	}
	if !validIface(iface) || !isMAC(bssid) {
		return nil, errBadIface
	}
	prefix := filepath.Join(CapturesDir(), "hs-"+safeStamp(essid))
	args := []string{"--bssid", bssid, "-w", prefix, "--output-format", "pcap"}
	if channel > 0 {
		args = append(args, "--channel", fmt.Sprint(channel))
	}
	args = append(args, iface)
	j := &Job{Iface: iface, Target: bssid, Result: prefix + "-01.cap"}
	return m.start(ctx, "capture", "Capturing handshake "+display(essid, bssid), j, bin, args)
}

// StartPMKID captures PMKIDs straight into a hashcat-ready file with
// hcxdumptool. This actively probes nearby APs, so it is gated and audited.
func (m *Manager) StartPMKID(ctx context.Context, iface string) (*Job, error) {
	bin := resolve("hcxdumptool")
	if bin == "" {
		return nil, errNotInstalled("hcxdumptool")
	}
	if !validIface(iface) {
		return nil, errBadIface
	}
	out := filepath.Join(CapturesDir(), "pmkid-"+time.Now().Format("20060102-150405")+".pcapng")
	j := &Job{Iface: iface, Result: out}
	return m.start(ctx, "pmkid", "Capturing PMKIDs", j, bin, []string{"-i", iface, "-w", out})
}

// Convert turns a capture into a hashcat 22000 file with hcxpcapngtool.
func (m *Manager) Convert(ctx context.Context, name string) (string, error) {
	in, ok := CapturePath(name)
	if !ok {
		return "", errBadIface
	}
	bin := resolve("hcxpcapngtool")
	if bin == "" {
		return "", errNotInstalled("hcxtools")
	}
	out := strings.TrimSuffix(in, filepath.Ext(in)) + ".22000"
	res, err := runShort(ctx, bin, "-o", out, in)
	if err != nil {
		return res, err
	}
	// hcxpcapngtool only writes the output file when it actually extracts a
	// usable PMKID or handshake, so check rather than claim success.
	if info, statErr := os.Stat(out); statErr != nil || info.Size() == 0 {
		return res, errors.New("no usable handshake or PMKID in that capture, so nothing was written; capture again while a device reconnects (a deauth forces this on a network you own)")
	}
	return "Wrote " + filepath.Base(out) + "\n" + res, nil
}

// display returns a human label for an AP.
func display(essid, bssid string) string {
	if essid != "" && essid != "(hidden)" {
		return essid
	}
	return bssid
}

var reUnsafe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// safeStamp builds a filename fragment from an ESSID plus a timestamp.
func safeStamp(essid string) string {
	s := reUnsafe.ReplaceAllString(essid, "_")
	if len(s) > 24 {
		s = s[:24]
	}
	if s == "" {
		s = "ap"
	}
	return s + "-" + time.Now().Format("150405")
}
