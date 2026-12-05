// Package collect gathers this computer's own activity into Daru: the
// system journal (sign-ins, sudo, services, kernel and firewall messages)
// and a regular snapshot of which programs are listening for network
// connections. It also raises incidents for repeated failed sign-ins and
// for new listening services.
package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

// Index is where collected events are stored.
const Index = "system"

// Collector runs the journal follower and the listening-port snapshot.
type Collector struct {
	st   *store.Store
	log  *slog.Logger
	host string

	mu       sync.Mutex
	buf      []store.Event
	failures map[string][]time.Time // source -> recent failure times
	connSeen map[string]time.Time   // program|ip|port -> last recorded
	alerted  map[string]time.Time
	cursor   string // journal position of the last line read
	stats    Stats
}

// Stats is shown on the Admin page.
type Stats struct {
	Running       bool   `json:"running"`
	Journal       bool   `json:"journal"`
	Events        int64  `json:"events"`
	LastEvent     string `json:"last_event"`
	Listening     int    `json:"listening"`
	LastPortCheck string `json:"last_port_check"`
	Error         string `json:"error,omitempty"`
}

// New creates a Collector.
func New(st *store.Store, log *slog.Logger) *Collector {
	h, _ := os.Hostname()
	return &Collector{st: st, log: log, host: h, failures: map[string][]time.Time{}, alerted: map[string]time.Time{}, connSeen: map[string]time.Time{}}
}

// Stats returns a copy of the current counters.
func (c *Collector) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

// Run starts collection and blocks until ctx is done.
func (c *Collector) Run(ctx context.Context) {
	if err := c.st.RegisterIndex(ctx, Index, 90); err != nil {
		c.log.Warn("collector: could not register index", "err", err)
	}
	c.mu.Lock()
	c.stats.Running = true
	c.mu.Unlock()
	go c.flushLoop(ctx) // #nosec G118 -- runs for the life of Daru; the final save must finish after shutdown
	go c.portsLoop(ctx)
	go c.connLoop(ctx)
	for ctx.Err() == nil {
		err := c.followJournal(ctx)
		if ctx.Err() != nil {
			return
		}
		c.setErr(err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (c *Collector) setErr(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stats.Journal = false
	if err != nil {
		c.stats.Error = err.Error()
		c.log.Warn("collector: journal reader stopped", "err", err)
	}
}

// skipUnits are Daru's own services; reading their logs back in would loop.
var skipIdent = map[string]bool{"daru": true, "clickhouse-server": true, "clickhouse": true}

func (c *Collector) followJournal(ctx context.Context) error {
	bin, err := exec.LookPath("journalctl")
	if err != nil {
		return fmt.Errorf("journalctl not found: %w", err)
	}
	// Start with the last hour so the page is not empty on first run, then
	// follow. Priority 0-6 skips debug noise.
	// Resume after the last line stored, so a restart never stores a line
	// twice; the very first run starts with the last hour.
	args := []string{"-f", "-o", "json", "--no-pager", "-p", "0..6"}
	if cur, _ := c.st.GetSetting(ctx, cursorKey); cur != "" {
		args = append(args, "--after-cursor="+cur)
	} else {
		args = append(args, "--since", "-1h")
	}
	cmd := exec.CommandContext(ctx, bin, args...) // #nosec G204 -- fixed collector programs (journalctl, ss) chosen by Daru
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.mu.Lock()
	c.stats.Journal, c.stats.Error = true, ""
	c.mu.Unlock()
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		c.handleLine(ctx, sc.Bytes())
	}
	_ = cmd.Wait()
	if err := sc.Err(); err != nil {
		return err
	}
	return fmt.Errorf("journalctl exited")
}

var prioName = []string{"emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"}

func (c *Collector) handleLine(ctx context.Context, line []byte) {
	var j map[string]any
	if json.Unmarshal(line, &j) != nil {
		return
	}
	get := func(k string) string {
		switch v := j[k].(type) {
		case string:
			return v
		case []any: // binary or repeated fields
			return ""
		}
		return ""
	}
	ident := get("SYSLOG_IDENTIFIER")
	if ident == "" {
		ident = get("_COMM")
	}
	if skipIdent[ident] || get("_SYSTEMD_USER_UNIT") == "daru.service" || get("_SYSTEMD_UNIT") == "clickhouse-server.service" {
		return
	}
	if cur := get("__CURSOR"); cur != "" {
		c.mu.Lock()
		c.cursor = cur
		c.mu.Unlock()
	}
	msg := get("MESSAGE")
	if msg == "" {
		return
	}
	ts := time.Now()
	if us, err := strconv.ParseInt(get("__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		ts = time.UnixMicro(us)
	}
	prio, _ := strconv.Atoi(get("PRIORITY"))
	level := "info"
	if prio >= 0 && prio < len(prioName) {
		level = prioName[prio]
	}
	unit := firstNonEmpty(get("_SYSTEMD_UNIT"), get("_SYSTEMD_USER_UNIT"))
	if get("_TRANSPORT") == "kernel" {
		ident = "kernel"
	}
	category := classify(ident, msg)
	fields := map[string]string{"program": ident, "level": level, "unit": unit, "pid": get("_PID"),
		"uid": get("_UID"), "category": category, "transport": get("_TRANSPORT")}
	if m := reSrcIP.FindStringSubmatch(msg); m != nil {
		fields["src_ip"] = m[1]
	}
	if m := reUser.FindStringSubmatch(msg); m != nil {
		fields["user"] = firstNonEmpty(m[1], m[2], m[3])
	}
	// sudo lines start with the user who ran the command: "taki : TTY=...".
	if ident == "sudo" {
		if i := strings.Index(msg, " : "); i > 0 && !strings.ContainsAny(msg[:i], " =") {
			fields["user"] = strings.TrimSpace(msg[:i])
		}
		if i := strings.Index(msg, "COMMAND="); i >= 0 {
			fields["command"] = msg[i+8:]
		}
	}
	ev := store.Event{
		Time: ts, Index: Index, Host: c.host, Source: "journald:" + ident, Sourcetype: "journald",
		Raw: fmt.Sprintf("%s %s[%s]: %s", level, ident, get("_PID"), msg), Fields: fields,
	}
	c.mu.Lock()
	c.buf = append(c.buf, ev)
	c.stats.Events++
	c.stats.LastEvent = ts.UTC().Format(time.RFC3339)
	c.mu.Unlock()
	if category == "auth_failure" && time.Since(ts) < 10*time.Minute {
		c.authFailure(ctx, firstNonEmpty(fields["src_ip"], fields["user"], "local"), fields["user"], msg)
	}
}

var (
	reSrcIP = regexp.MustCompile(`(?:from|rhost=|SRC=)\s*([0-9a-fA-F:.]{3,45})`)
	reUser  = regexp.MustCompile(`(?:for (?:invalid user )?([\w.@-]+)|user[= ]([\w.@-]+)|logname=([\w.@-]+))`)
)

// classify gives a plain category so searches and alerts are simple.
func classify(ident, msg string) string {
	m := strings.ToLower(msg)
	switch {
	case strings.Contains(m, "authentication failure") || strings.Contains(m, "failed password") ||
		strings.Contains(m, "invalid user") || strings.Contains(m, "incorrect password") ||
		strings.Contains(m, "auth could not identify password") || strings.Contains(m, "failed login"):
		return "auth_failure"
	case ident == "sudo" && strings.Contains(m, "command="):
		return "sudo"
	case strings.Contains(m, "accepted password") || strings.Contains(m, "accepted publickey") ||
		strings.Contains(m, "session opened for user"):
		return "auth_success"
	case ident == "kernel" && (strings.Contains(msg, "SRC=") && strings.Contains(msg, "DST=")):
		return "firewall"
	case strings.Contains(ident, "firewalld"):
		return "firewall"
	case strings.Contains(m, "usb") && (strings.Contains(m, "new ") || strings.Contains(m, "connected")):
		return "usb"
	case strings.Contains(m, "segfault") || strings.Contains(m, "core dump") || strings.Contains(m, "oom-kill") || strings.Contains(m, "out of memory"):
		return "crash"
	case ident == "systemd" && (strings.Contains(m, "failed") || strings.Contains(m, "failure")):
		return "service_failure"
	case strings.Contains(ident, "NetworkManager") || strings.Contains(ident, "wpa_supplicant"):
		return "network"
	}
	return "general"
}

// authFailure raises one incident when a source fails 5 times in 5 minutes.
func (c *Collector) authFailure(ctx context.Context, src, user, msg string) {
	now := time.Now()
	c.mu.Lock()
	list := append(c.failures[src], now)
	cut := now.Add(-5 * time.Minute)
	for len(list) > 0 && list[0].Before(cut) {
		list = list[1:]
	}
	c.failures[src] = list
	fire := len(list) >= 5 && now.Sub(c.alerted[src]) > 30*time.Minute
	if fire {
		c.alerted[src] = now
	}
	n := len(list)
	c.mu.Unlock()
	if !fire {
		return
	}
	who := ""
	if user != "" {
		who = " for user " + user
	}
	_ = c.st.InsertNotable(ctx, store.NotableEvent{
		RuleName: "Repeated failed sign-ins on this computer", Severity: "high", Entity: src, Mitre: "T1110",
		Detail: fmt.Sprintf("%d failed sign-in attempts%s from %s in 5 minutes. Someone may be guessing a password. Last message: %s", n, who, src, truncate(msg, 160)),
	})
}

func (c *Collector) flushLoop(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			c.flush(context.Background())
			return
		case <-t.C:
			c.flush(ctx)
		}
	}
}

const cursorKey = "collect.journal_cursor"

func (c *Collector) flush(ctx context.Context) {
	c.mu.Lock()
	batch, cur := c.buf, c.cursor
	c.buf = nil
	c.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	if _, err := c.st.InsertEvents(ctx, batch); err != nil {
		c.log.Warn("collector: could not store events", "n", len(batch), "err", err)
		return
	}
	// The cursor is saved only after the lines before it are stored.
	if cur != "" {
		_ = c.st.SetSetting(ctx, cursorKey, cur)
	}
}

// --- listening ports ---

const listenSetting = "collect.listening"

func (c *Collector) portsLoop(ctx context.Context) {
	c.checkPorts(ctx)
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.checkPorts(ctx)
		}
	}
}

// Listener is one program accepting network connections.
type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    string `json:"port"`
	Program string `json:"program"`
}

func (l Listener) key() string { return l.Proto + "/" + l.Port + "/" + l.Program }

// Listening runs ss and returns listening sockets reachable from outside
// this machine (loopback-only ones are left out).
func Listening(ctx context.Context) ([]Listener, error) {
	out, err := exec.CommandContext(ctx, "ss", "-H", "-tuln", "-p").Output()
	if err != nil {
		return nil, err
	}
	reProg := regexp.MustCompile(`users:\(\("([^"]+)"`)
	seen := map[string]bool{}
	var res []Listener
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		local := f[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		addr, port := strings.Trim(local[:i], "[]"), local[i+1:]
		if j := strings.Index(addr, "%"); j >= 0 {
			addr = addr[:j]
		}
		if strings.HasPrefix(addr, "127.") || addr == "::1" {
			continue
		}
		prog := ""
		if m := reProg.FindStringSubmatch(line); m != nil {
			prog = m[1]
		}
		l := Listener{Proto: f[0], Addr: addr, Port: port, Program: prog}
		if !seen[l.key()] {
			seen[l.key()] = true
			res = append(res, l)
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].key() < res[j].key() })
	return res, nil
}

func (c *Collector) checkPorts(ctx context.Context) {
	ls, err := Listening(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	var evs []store.Event
	for _, l := range ls {
		prog := firstNonEmpty(l.Program, "unknown program")
		evs = append(evs, store.Event{Time: now, Index: Index, Host: c.host, Source: "listening-ports", Sourcetype: "listening_port",
			Raw:    fmt.Sprintf("%s listening on %s %s:%s", prog, l.Proto, l.Addr, l.Port),
			Fields: map[string]string{"program": l.Program, "proto": l.Proto, "port": l.Port, "bind": l.Addr, "category": "listening"}})
	}
	if len(evs) > 0 {
		_, _ = c.st.InsertEvents(ctx, evs)
	}
	prevRaw, _ := c.st.GetSetting(ctx, listenSetting)
	prev := map[string]bool{}
	for _, k := range strings.Split(prevRaw, "\n") {
		if k != "" {
			prev[k] = true
		}
	}
	keys := make([]string, 0, len(ls))
	for _, l := range ls {
		keys = append(keys, l.key())
		// The first run only records a baseline.
		if prevRaw != "" && !prev[l.key()] {
			_ = c.st.InsertNotable(ctx, store.NotableEvent{
				RuleName: "New listening service on this computer", Severity: "medium", Entity: c.host + ":" + l.Port, Mitre: "T1543",
				Detail: fmt.Sprintf("%s started accepting %s connections on port %s (%s). If you did not start it, find out what it is.",
					firstNonEmpty(l.Program, "An unknown program"), strings.ToUpper(l.Proto), l.Port, l.Addr),
			})
		}
	}
	// Keep known keys too, so a service that restarts is not "new" again.
	for k := range prev {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	keys = dedupe(keys)
	if len(keys) > 500 {
		keys = keys[len(keys)-500:]
	}
	_ = c.st.SetSetting(ctx, listenSetting, strings.Join(keys, "\n"))
	c.mu.Lock()
	c.stats.Listening = len(ls)
	c.stats.LastPortCheck = now.UTC().Format(time.RFC3339)
	c.mu.Unlock()
}

func dedupe(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// --- outbound connections ---

// Conn is one established connection from this computer to elsewhere.
type Conn struct {
	Program    string `json:"program"`
	LocalPort  string `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort string `json:"remote_port"`
}

// Connections lists established TCP connections to non-loopback addresses.
func Connections(ctx context.Context) ([]Conn, error) {
	out, err := exec.CommandContext(ctx, "ss", "-H", "-tnp", "state", "established").Output()
	if err != nil {
		return nil, err
	}
	reProg := regexp.MustCompile(`users:\(\("([^"]+)"`)
	var res []Conn
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		lh, lp := splitHostPort(f[2])
		rh, rp := splitHostPort(f[3])
		_ = lh
		if rh == "" || strings.HasPrefix(rh, "127.") || rh == "::1" {
			continue
		}
		rh = strings.TrimPrefix(rh, "::ffff:")
		c := Conn{LocalPort: lp, RemoteIP: rh, RemotePort: rp}
		if m := reProg.FindStringSubmatch(line); m != nil {
			c.Program = m[1]
		}
		res = append(res, c)
	}
	return res, nil
}

func splitHostPort(s string) (string, string) {
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return s, ""
	}
	h := strings.Trim(s[:i], "[]")
	if j := strings.Index(h, "%"); j >= 0 {
		h = h[:j]
	}
	return h, s[i+1:]
}

func (c *Collector) connLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		c.checkConns(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// checkConns records each distinct connection at most once an hour, so the
// map and the threat feeds see every destination without flooding storage.
func (c *Collector) checkConns(ctx context.Context) {
	conns, err := Connections(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	var evs []store.Event
	c.mu.Lock()
	for k, t := range c.connSeen {
		if now.Sub(t) > time.Hour {
			delete(c.connSeen, k)
		}
	}
	for _, cn := range conns {
		key := cn.Program + "|" + cn.RemoteIP + "|" + cn.RemotePort
		if _, ok := c.connSeen[key]; ok {
			continue
		}
		c.connSeen[key] = now
		prog := firstNonEmpty(cn.Program, "unknown program")
		evs = append(evs, store.Event{Time: now, Index: Index, Host: c.host, Source: "connections", Sourcetype: "connection",
			Raw:    fmt.Sprintf("%s connected to %s port %s", prog, cn.RemoteIP, cn.RemotePort),
			Fields: map[string]string{"program": cn.Program, "remote_ip": cn.RemoteIP, "remote_port": cn.RemotePort, "local_port": cn.LocalPort, "category": "connection"}})
	}
	c.mu.Unlock()
	if len(evs) > 0 {
		_, _ = c.st.InsertEvents(ctx, evs)
	}
}
