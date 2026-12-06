package wifi

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Wordlist is a dictionary file available for cracking.
type Wordlist struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
	// System marks a list found in a standard system location, not uploaded.
	System bool `json:"system"`
}

// systemWordlists are common locations distributions keep dictionaries.
var systemWordlists = []string{
	"/usr/share/wordlists/rockyou.txt",
	"/usr/share/wordlists/rockyou.txt.gz",
	"/usr/share/dict/words",
	"/usr/share/seclists/Passwords/Common-Credentials/10-million-password-list-top-1000000.txt",
}

// Wordlists returns dictionaries in Daru's folder plus known system lists.
func Wordlists() []Wordlist {
	var out []Wordlist
	dir := WordlistsDir()
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if info, err := e.Info(); err == nil {
			out = append(out, Wordlist{Name: e.Name(), Path: filepath.Join(dir, e.Name()), Size: info.Size()})
		}
	}
	for _, p := range systemWordlists {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			out = append(out, Wordlist{Name: filepath.Base(p), Path: p, Size: info.Size(), System: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// resolveWordlist maps a client-supplied name to a real path: a plain file in
// Daru's wordlist folder, or one of the known system lists by full path.
func resolveWordlist(name string) (string, bool) {
	for _, w := range Wordlists() {
		if w.Name == name || w.Path == name {
			return w.Path, true
		}
	}
	return "", false
}

var (
	reKeyFound = regexp.MustCompile(`KEY FOUND!\s*\[\s*(.+?)\s*\]`)
	reHashcat  = regexp.MustCompile(`(?m)^[0-9a-fA-F*:]+:(.+)$`)
	reCowpatty = regexp.MustCompile(`The PSK is "(.+)"`)
)

// StartCrack runs a dictionary attack against a capture with the chosen engine
// and wordlist. It is a long job; the found key (if any) lands in Result.
func (m *Manager) StartCrack(ctx context.Context, engine, capture, wordlist, essid, bssid string) (*Job, error) {
	capPath, ok := CapturePath(capture)
	if !ok {
		return nil, errNoCapture
	}
	wl, ok := resolveWordlist(wordlist)
	if !ok {
		return nil, errNoWordlist
	}
	var bin string
	var args []string
	switch engine {
	case "aircrack":
		bin = resolve("aircrack-ng")
		args = []string{"-w", wl}
		if isMAC(bssid) {
			args = append(args, "-b", bssid)
		}
		args = append(args, capPath)
	case "hashcat":
		bin = resolve("hashcat")
		args = []string{"-m", "22000", "-a", "0", "--status", "--status-timer", "5", capPath, wl}
	case "cowpatty":
		bin = resolve("cowpatty")
		if essid == "" {
			return nil, errNeedESSID
		}
		args = []string{"-r", capPath, "-f", wl, "-s", essid}
	case "john":
		bin = resolve("john")
		args = []string{"--wordlist=" + wl, "--format=wpapsk", capPath}
	default:
		return nil, errBadEngine
	}
	if bin == "" {
		return nil, errNotInstalled(engine)
	}
	j := &Job{Target: display(essid, bssid)}
	job, err := m.start(ctx, "crack", "Cracking "+display(essid, bssid)+" with "+engine, j, bin, args)
	if err != nil {
		return nil, err
	}
	// Watch output for the key.
	job.mu.Lock()
	job.onLine = func(line string) {
		var key string
		switch engine {
		case "aircrack":
			if mm := reKeyFound.FindStringSubmatch(line); mm != nil {
				key = mm[1]
			}
		case "cowpatty":
			if mm := reCowpatty.FindStringSubmatch(line); mm != nil {
				key = mm[1]
			}
		case "hashcat":
			if mm := reHashcat.FindStringSubmatch(strings.TrimSpace(line)); mm != nil && strings.Count(line, ":") >= 4 {
				key = mm[1]
			}
		}
		if key != "" {
			job.mu.Lock()
			job.Result = "Password found: " + key
			job.mu.Unlock()
		}
	}
	job.mu.Unlock()
	return job, nil
}

// Crunch generates a wordlist from a length range and character set into Daru's
// wordlist folder. It refuses a combination that would be absurdly large.
func (m *Manager) Crunch(ctx context.Context, min, max int, charset, name string) (string, error) {
	bin := resolve("crunch")
	if bin == "" {
		return "", errNotInstalled("crunch")
	}
	if min < 1 || max < min || max > 16 {
		return "", errBadIface
	}
	cs := charset
	if cs == "" {
		cs = "abcdefghijklmnopqrstuvwxyz0123456789"
	}
	// Guard against a runaway file: |charset|^max must stay modest.
	if estimate(len(cs), max) > 5_000_000_000 {
		return "", errTooBig
	}
	name = reUnsafe.ReplaceAllString(name, "_")
	if name == "" {
		name = "crunch-" + time.Now().Format("150405")
	}
	out := filepath.Join(WordlistsDir(), name+".txt")
	res, err := runShort(ctx, bin, strconv.Itoa(min), strconv.Itoa(max), cs, "-o", out)
	if err != nil {
		return res, err
	}
	return "Wrote " + filepath.Base(out) + "\n" + res, nil
}

// estimate returns n^p capped so it never overflows for the size guard.
func estimate(n, p int) int64 {
	if n <= 0 {
		return 0
	}
	var v int64 = 1
	for i := 0; i < p; i++ {
		v *= int64(n)
		if v > 1_000_000_000_000 {
			return v
		}
	}
	return v
}
