// Package intel keeps lists of known-bad internet addresses and domains from
// free public feeds, and raises an incident when any of them shows up in
// Daru's events: a connection from this computer, a DNS lookup or flow seen
// by the network monitor, or a packet capture.
package intel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

// Feed is one public blocklist.
type Feed struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"` // ip or domain
	URL   string `json:"url"`
	About string `json:"about"`
	parse func(line string) string
}

// Feeds are free, need no key, and send nothing about this network: Daru
// only downloads them.
var Feeds = []Feed{
	{Name: "feodo-tracker", Kind: "ip", URL: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
		About: "abuse.ch: servers that control banking malware and botnets (Emotet, QakBot, and similar).", parse: plainIP},
	{Name: "et-compromised", Kind: "ip", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
		About: "Proofpoint Emerging Threats: hosts known to be compromised and attacking others.", parse: plainIP},
	{Name: "cins-army", Kind: "ip", URL: "https://cinsscore.com/list/ci-badguys.txt",
		About: "CINS Army: addresses with a poor reputation from attack sensors worldwide.", parse: plainIP},
	{Name: "hagezi-tif", Kind: "domain", URL: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
		About: "HaGeZi Threat Intelligence: active malware, command-and-control, scam and cryptojacking domains, merged from many sources.", parse: domainLine},
	{Name: "phishing-army", Kind: "domain", URL: "https://phishing.army/download/phishing_army_blocklist.txt",
		About: "Phishing Army: domains used by phishing sites, gathered from PhishTank, OpenPhish and others.", parse: domainLine},
	{Name: "openphish", Kind: "domain", URL: "https://openphish.com/feed.txt",
		About: "OpenPhish: active phishing sites that steal passwords.", parse: urlHost},
}

func plainIP(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return ""
	}
	if f := strings.Fields(line); len(f) > 0 {
		line = f[0]
	}
	if ip := net.ParseIP(line); ip != nil && ip.To4() != nil {
		return ip.String()
	}
	return ""
}

// hostsLine reads "0.0.0.0 domain" hosts-file lines.
func hostsLine(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' {
		return ""
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return ""
	}
	return cleanDomain(f[1])
}

func domainLine(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || line[0] == '#' || line[0] == '!' {
		return ""
	}
	f := strings.Fields(line)
	d := f[0]
	if len(f) > 1 && (d == "0.0.0.0" || d == "127.0.0.1") {
		d = f[1]
	}
	return cleanDomain(strings.TrimPrefix(d, "*."))
}

func urlHost(line string) string {
	line = strings.TrimSpace(line)
	if i := strings.Index(line, "://"); i >= 0 {
		line = line[i+3:]
	}
	if i := strings.IndexAny(line, "/?#"); i >= 0 {
		line = line[:i]
	}
	if i := strings.LastIndex(line, ":"); i >= 0 {
		line = line[:i]
	}
	return cleanDomain(line)
}

// sharedHosts are big platforms that phishing pages live on; listing the
// whole domain would flag every normal visit.
var sharedHosts = map[string]bool{"docs.google.com": true, "drive.google.com": true, "sites.google.com": true, "github.io": true,
	"forms.gle": true, "storage.googleapis.com": true, "firebasestorage.googleapis.com": true, "dropbox.com": true, "www.dropbox.com": true,
	"onedrive.live.com": true, "1drv.ms": true, "web.app": true, "pages.dev": true, "netlify.app": true, "vercel.app": true, "weebly.com": true,
	"wixsite.com": true, "blogspot.com": true, "ipfs.io": true, "r2.dev": true, "workers.dev": true, "glitch.me": true, "000webhostapp.com": true}

func cleanDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if d == "" || d == "localhost" || !strings.Contains(d, ".") || sharedHosts[d] || len(d) > 253 {
		return ""
	}
	if net.ParseIP(d) != nil {
		return d
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return ""
		}
	}
	return d
}

// Service downloads the feeds and checks events against them.
type Service struct {
	st  *store.Store
	log *slog.Logger

	mu       sync.Mutex
	lastRun  time.Time
	errors   map[string]string
	alerted  map[string]time.Time
	updating bool
}

// New creates the service.
func New(st *store.Store, log *slog.Logger) *Service {
	return &Service{st: st, log: log, errors: map[string]string{}, alerted: map[string]time.Time{}}
}

// Status describes the feeds for the UI.
type Status struct {
	Feeds    []FeedStatus `json:"feeds"`
	LastRun  string       `json:"last_run"`
	Updating bool         `json:"updating"`
}

// FeedStatus is one feed's state.
type FeedStatus struct {
	Feed
	Count   int64  `json:"count"`
	Updated string `json:"updated"`
	Error   string `json:"error,omitempty"`
}

// Status returns counts and errors per feed.
func (s *Service) Status(ctx context.Context) Status {
	counts, _ := s.st.IntelCounts(ctx)
	byName := map[string]store.IntelFeedCount{}
	for _, c := range counts {
		byName[c.Source] = c
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Updating: s.updating}
	if !s.lastRun.IsZero() {
		st.LastRun = s.lastRun.UTC().Format(time.RFC3339)
	}
	for _, f := range Feeds {
		c := byName[f.Name]
		st.Feeds = append(st.Feeds, FeedStatus{Feed: f, Count: c.Count, Updated: c.Updated, Error: s.errors[f.Name]})
	}
	return st
}

// Update downloads every feed now.
func (s *Service) Update(ctx context.Context) {
	s.mu.Lock()
	if s.updating {
		s.mu.Unlock()
		return
	}
	s.updating = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.updating, s.lastRun = false, time.Now()
		s.mu.Unlock()
	}()
	client := &http.Client{Timeout: 90 * time.Second}
	for _, f := range Feeds {
		n, err := s.fetch(ctx, client, f)
		s.mu.Lock()
		if err != nil {
			s.errors[f.Name] = err.Error()
			s.log.Warn("intel: feed failed", "feed", f.Name, "err", err)
		} else {
			delete(s.errors, f.Name)
			s.log.Info("intel: feed updated", "feed", f.Name, "indicators", n)
		}
		s.mu.Unlock()
	}
}

func (s *Service) fetch(ctx context.Context, client *http.Client, f Feed) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "daru-threat-feeds/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s", resp.Status)
	}
	seen := map[string]bool{}
	var list []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 64<<20))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		if v := f.parse(sc.Text()); v != "" && !seen[v] {
			seen[v] = true
			list = append(list, v)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	if len(list) == 0 {
		return 0, fmt.Errorf("the feed was empty; keeping the previous list")
	}
	return len(list), s.st.ReplaceIntel(ctx, f.Name, f.Kind, list)
}

// Run updates the feeds every 12 hours and checks new events every minute.
func (s *Service) Run(ctx context.Context) {
	go func() {
		for {
			s.Update(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(12 * time.Hour):
			}
		}
	}()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.match(ctx)
		}
	}
}

func (s *Service) match(ctx context.Context) {
	hits, err := s.st.RecentIntelHits(ctx, 2*time.Minute)
	if err != nil {
		s.log.Warn("intel: match failed", "err", err)
		return
	}
	now := time.Now()
	for _, h := range hits {
		s.mu.Lock()
		recent := now.Sub(s.alerted[h.Indicator]) < 6*time.Hour
		if !recent {
			s.alerted[h.Indicator] = now
		}
		s.mu.Unlock()
		if recent {
			continue
		}
		raw := h.Raw
		if len(raw) > 200 {
			raw = raw[:200] + "..."
		}
		_ = s.st.InsertNotable(ctx, store.NotableEvent{
			RuleName: "Contact with a known-bad address", Severity: "high", Entity: h.Indicator, Mitre: "T1071",
			Detail: fmt.Sprintf("%s is on the %s blocklist and appeared %d time(s) in the %s logs from %s. Find which device or program made this connection and check it for malware. Example: %s",
				h.Indicator, h.Sources, h.Count, h.Index, h.Host, raw),
		})
	}
}
