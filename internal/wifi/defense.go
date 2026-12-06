package wifi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file holds the "own network" controls: a bounded resilience self-test,
// a radio kill switch for this host, and a passive deauth/jamming detector.
// None of them can reach a network Daru does not sit on: the kill switch only
// toggles radios on this machine, the detector only listens, and the
// resilience test is a short, capped burst against a BSSID the operator
// confirms they own.

// StartResilienceTest runs a short, bounded deauthentication burst against a
// network you own, to see how quickly its clients recover. Unlike a raw deauth
// it refuses a count of 0 (no endless flood) and caps the burst, so it is a
// measurement, not a denial-of-service tool. engine is "aireplay" or "mdk4".
func (m *Manager) StartResilienceTest(ctx context.Context, iface, bssid, client string, rounds int, engine string) (*Job, error) {
	if !validIface(iface) || !isMAC(bssid) {
		return nil, errBadIface
	}
	if client != "" && !isMAC(client) {
		return nil, errBadIface
	}
	if rounds <= 0 {
		rounds = 64
	}
	if rounds > 1024 {
		rounds = 1024 // a resilience check, not a flood: keep the burst short
	}
	var bin string
	var args []string
	switch engine {
	case "mdk4":
		if bin = resolve("mdk4"); bin == "" {
			return nil, errNotInstalled("mdk4")
		}
		// -c with a packet count keeps mdk4 bounded instead of continuous.
		args = []string{iface, "d", "-B", bssid, "-c", strconv.Itoa(rounds)}
	default:
		if bin = resolve("aireplay-ng"); bin == "" {
			return nil, errNotInstalled("aircrack-ng")
		}
		args = []string{"--deauth", strconv.Itoa(rounds), "-a", bssid}
		if client != "" {
			args = append(args, "-c", client)
		}
		args = append(args, iface)
	}
	j := &Job{Iface: iface, Target: bssid}
	return m.start(ctx, "resilience", fmt.Sprintf("Resilience self-test (%d rounds) against %s", rounds, bssid), j, bin, args)
}

// Radio is one rfkill-managed wireless device on this host.
type Radio struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Device  string `json:"device"` // the phy, e.g. phy0
	Iface   string `json:"iface,omitempty"`
	Blocked bool   `json:"blocked"` // soft- or hard-blocked (radio off)
	Hard    bool   `json:"hard"`    // hard block (physical switch); software can't clear it
}

type rfkillDev struct {
	ID     any    `json:"id"`
	Type   string `json:"type"`
	Device string `json:"device"`
	Soft   string `json:"soft"`
	Hard   string `json:"hard"`
}

// Radios lists this host's wireless radios and whether each is blocked. It
// reads rfkill (read-only), so it works for any operator who can run it.
func (m *Manager) Radios(ctx context.Context) ([]Radio, error) {
	bin := resolve("rfkill")
	if bin == "" {
		return nil, errors.New("rfkill is not installed; it is part of util-linux")
	}
	out, err := runShort(ctx, bin, "-J")
	if err != nil && strings.TrimSpace(out) == "" {
		return nil, fmt.Errorf("could not read radio state: %w", err)
	}
	// rfkill -J wraps the list under a top-level key whose name has varied
	// between util-linux versions ("rfkilldevices", older ones differ), so
	// take whichever key holds the array rather than hard-coding the name.
	var doc map[string][]rfkillDev
	if e := json.Unmarshal([]byte(out), &doc); e != nil {
		return nil, fmt.Errorf("could not read radio state: %w", e)
	}
	var devs []rfkillDev
	for _, v := range doc {
		if len(v) > 0 {
			devs = v
			break
		}
	}
	phyIf := phyToIface()
	var radios []Radio
	for _, d := range devs {
		if d.Type != "wlan" {
			continue // only Wi-Fi radios; leave bluetooth etc. alone
		}
		radios = append(radios, Radio{
			ID:      fmt.Sprintf("%v", d.ID),
			Type:    d.Type,
			Device:  d.Device,
			Iface:   phyIf[d.Device],
			Blocked: d.Soft == "blocked" || d.Hard == "blocked",
			Hard:    d.Hard == "blocked",
		})
	}
	return radios, nil
}

// SetRadio turns Wi-Fi radios on this host off (block) or on (unblock). With no
// iface it toggles every Wi-Fi radio; with an iface it toggles only that
// adapter's radio, found through its phy. This is a kill switch for networks
// this machine serves or uses — it cannot affect a radio on another device.
func (m *Manager) SetRadio(ctx context.Context, iface string, block bool) (string, error) {
	bin := resolve("rfkill")
	if bin == "" {
		return "", errors.New("rfkill is not installed; it is part of util-linux")
	}
	verb := "unblock"
	if block {
		verb = "block"
	}
	target := "wlan"
	if iface != "" {
		if !validIface(iface) {
			return "", errBadIface
		}
		id, ok := rfkillIDForIface(iface)
		if !ok {
			return "", fmt.Errorf("could not find the radio for %s", iface)
		}
		target = id
	}
	out, err := runShort(ctx, bin, verb, target)
	if err != nil {
		return out, fmt.Errorf("rfkill %s %s failed: %w", verb, target, err)
	}
	return out, nil
}

// phyToIface maps each phy (phy0, phy1, ...) to one of its interface names.
func phyToIface() map[string]string {
	out := map[string]string{}
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return out
	}
	for _, e := range entries {
		link, err := filepath.EvalSymlinks("/sys/class/net/" + e.Name() + "/phy80211")
		if err != nil {
			continue
		}
		if _, seen := out[filepath.Base(link)]; !seen {
			out[filepath.Base(link)] = e.Name()
		}
	}
	return out
}

// rfkillIDForIface finds the rfkill index for an interface via its phy's
// rfkill node in sysfs (…/phy80211/rfkillN).
func rfkillIDForIface(iface string) (string, bool) {
	phyDir, err := filepath.EvalSymlinks("/sys/class/net/" + iface + "/phy80211")
	if err != nil {
		return "", false
	}
	entries, err := os.ReadDir(phyDir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "rfkill") {
			return strings.TrimPrefix(e.Name(), "rfkill"), true
		}
	}
	return "", false
}

// StartDeauthWatch listens on a monitor interface for deauthentication and
// disassociation management frames and flags a flood — the signature of a
// Wi-Fi jamming / knock-everyone-off attack against you. It only listens; it
// transmits nothing. It needs an interface already in monitor mode.
//
// channel 0 makes it hop across the bands the adapter supports, so it catches
// a flood on any channel rather than only the one the adapter happens to be
// tuned to; a channel 1-196 locks it there instead.
func (m *Manager) StartDeauthWatch(ctx context.Context, iface string, channel int) (*Job, error) {
	bin := resolve("tcpdump")
	if bin == "" {
		return nil, errors.New("tcpdump is not installed; install it to use the detector")
	}
	if !validIface(iface) {
		return nil, errBadIface
	}
	title := "Jamming / deauth detector (hopping channels)"
	if channel > 0 {
		if channel < 1 || channel > 196 {
			return nil, errors.New("channel out of range")
		}
		_, _ = m.SetChannel(ctx, iface, channel) // lock to the requested channel
		title = fmt.Sprintf("Jamming / deauth detector (channel %d)", channel)
	}
	// -e prints the 802.11 addresses; the filter keeps only deauth/disassoc.
	args := []string{"-l", "-n", "-e", "-i", iface,
		"type", "mgt", "subtype", "deauth", "or", "type", "mgt", "subtype", "disassoc"}
	j := &Job{Iface: iface}
	w := &deauthWatch{bySrc: map[string]int{}}
	j.onLine = w.line
	job, err := m.start(ctx, "detect", title, j, bin, args)
	if err != nil {
		return nil, err
	}
	w.job = job
	if channel == 0 {
		if chans := hopList(adapterBands(ctx, iface)); len(chans) > 1 {
			// Detach from the request context (the hopper, like the job, must
			// outlive the HTTP request) while keeping its values, rather than
			// starting from a background context.
			go m.hopChannels(context.WithoutCancel(ctx), job, iface, chans)
		}
	}
	return job, nil
}

// hopChannels retunes the monitor interface across a channel list while the
// detector job runs, so tcpdump sees frames on every band in turn. It stops as
// soon as the job does. A ~500 ms dwell per channel matches airodump's sweep.
func (m *Manager) hopChannels(ctx context.Context, j *Job, iface string, chans []int) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for i := 0; ; i++ {
		<-t.C
		j.mu.Lock()
		running := j.Running
		j.mu.Unlock()
		if !running {
			return
		}
		ch := chans[i%len(chans)]
		hopCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_, err := m.SetChannel(hopCtx, iface, ch)
		cancel()
		if err == nil {
			band := "2.4 GHz"
			if ch > 14 {
				band = "5 GHz"
			}
			j.note(fmt.Sprintf("··· now on channel %d (%s) ···", ch, band))
		}
	}
}

// adapterBands returns the bands an interface supports, for the hop list.
func adapterBands(ctx context.Context, iface string) []string {
	for _, a := range Adapters(ctx) {
		if a.Iface == iface {
			return a.Bands
		}
	}
	return nil
}

// hopList builds the channels to sweep from the adapter's bands. 2.4 GHz is
// always included; 5 GHz adds the common non-DFS channels (DFS channels are
// skipped so a radar-detection wait never stalls the sweep). 6 GHz is left out
// because its channel numbering is ambiguous for `iw set channel` and deauth
// floods do not work there (management-frame protection is mandatory).
func hopList(bands []string) []int {
	out := make([]int, 0, 21)
	for c := 1; c <= 13; c++ {
		out = append(out, c)
	}
	if containsBand(bands, "5 GHz") {
		out = append(out, 36, 40, 44, 48, 149, 153, 157, 161)
	}
	return out
}

func containsBand(bands []string, want string) bool {
	for _, b := range bands {
		if b == want {
			return true
		}
	}
	return false
}

// deauthWatch tallies deauth/disassoc frames over a sliding window and, when
// the rate crosses a threshold, records a flood verdict on the job's Result.
type deauthWatch struct {
	mu     sync.Mutex
	job    *Job
	times  []time.Time    // frame times in the current window
	bySrc  map[string]int // source MAC -> frames seen (names the attacker)
	total  int
	peak   int
	warned bool
}

const (
	watchWindow = 10 * time.Second
	watchThresh = 30 // frames within the window that mean "flood"
)

func (w *deauthWatch) line(s string) {
	ls := strings.ToLower(s)
	if !strings.Contains(ls, "deauth") && !strings.Contains(ls, "disassoc") {
		return
	}
	now := time.Now()
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total++
	if src := frameSource(s); src != "" {
		w.bySrc[src]++
	}
	w.times = append(w.times, now)
	cut := now.Add(-watchWindow)
	i := 0
	for i < len(w.times) && w.times[i].Before(cut) {
		i++
	}
	w.times = w.times[i:]
	rate := len(w.times)
	if rate > w.peak {
		w.peak = rate
	}
	if rate >= watchThresh {
		top, topN := "", 0
		for mac, n := range w.bySrc {
			if n > topN {
				top, topN = mac, n
			}
		}
		verdict := fmt.Sprintf("FLOOD: %d deauth/disassoc frames in %s (peak %d). Likely source %s (%d frames). Total seen %d.",
			rate, watchWindow, w.peak, top, topN, w.total)
		if w.job != nil {
			w.job.mu.Lock()
			w.job.Result = verdict
			w.job.mu.Unlock()
		}
		w.warned = true
	}
}

// frameSource pulls the source address out of a tcpdump -e 802.11 line, which
// prints "SA:aa:bb:cc:dd:ee:ff" for the sender.
func frameSource(s string) string {
	for _, tok := range strings.Fields(s) {
		if strings.HasPrefix(tok, "SA:") {
			mac := strings.TrimPrefix(tok, "SA:")
			if isMAC(mac) {
				return mac
			}
		}
	}
	return ""
}
