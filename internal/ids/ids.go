// Package ids reads Suricata's eve.json, the always-on network monitor, into
// Daru: alerts become incidents, and DNS, TLS, HTTP, anomaly and flow
// records become searchable events in the "ids" index.
package ids

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TYFSADIK/daru/internal/homenet"
	"github.com/TYFSADIK/daru/internal/store"
)

// Index is where IDS events are stored.
const Index = "ids"

const offsetKey = "ids.eve_offset"

// Reader follows eve.json.
type Reader struct {
	st   *store.Store
	log  *slog.Logger
	path string
	host string

	mu      sync.Mutex
	stats   Stats
	alerted map[string]time.Time
}

// Stats is shown in the UI.
type Stats struct {
	Path      string         `json:"path"`
	Readable  bool           `json:"readable"`
	Events    int64          `json:"events"`
	Alerts    int64          `json:"alerts"`
	LastEvent string         `json:"last_event"`
	ByType    map[string]int `json:"by_type"`
	Error     string         `json:"error,omitempty"`
}

// New creates a reader for path.
func New(st *store.Store, log *slog.Logger, path string) *Reader {
	h, _ := os.Hostname()
	return &Reader{st: st, log: log, path: path, host: h, alerted: map[string]time.Time{}, stats: Stats{Path: path, ByType: map[string]int{}}}
}

// Stats returns a copy of the counters.
func (r *Reader) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	s.ByType = map[string]int{}
	for k, v := range r.stats.ByType {
		s.ByType[k] = v
	}
	return s
}

func (r *Reader) setErr(msg string, readable bool) {
	r.mu.Lock()
	r.stats.Error, r.stats.Readable = msg, readable
	r.mu.Unlock()
}

// Run follows the file until ctx ends, surviving rotation and waiting while
// Suricata is not installed yet.
func (r *Reader) Run(ctx context.Context) {
	if err := r.st.RegisterIndex(ctx, Index, 30); err != nil {
		r.log.Warn("ids: could not register index", "err", err)
	}
	ino, off := r.loadOffset(ctx)
	for ctx.Err() == nil {
		f, err := os.Open(r.path)
		if err != nil {
			msg := "waiting for Suricata: " + err.Error()
			if os.IsNotExist(err) {
				msg = "Suricata is not installed or has not written " + r.path + " yet. Install it from Daru, Control center (needs your password once)."
			} else if os.IsPermission(err) {
				msg = "Daru may not read " + r.path + ". Run scripts/setup-suricata.sh, which grants read access."
			}
			r.setErr(msg, false)
			if sleep(ctx, 30*time.Second) {
				return
			}
			continue
		}
		fi, _ := f.Stat()
		curIno := inode(fi)
		if curIno != ino || fi.Size() < off {
			// A new or rotated file: start from its beginning, but never
			// replay more than the last 5 MB on first contact.
			off = 0
			if ino == 0 && fi.Size() > 5<<20 {
				off = fi.Size() - 5<<20
			}
			ino = curIno
		}
		r.setErr("", true)
		off = r.follow(ctx, f, ino, off)
		_ = f.Close()
	}
}

// follow reads new lines until the file is rotated or ctx ends, and
// returns the offset reached.
func (r *Reader) follow(ctx context.Context, f *os.File, ino uint64, off int64) int64 {
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0
	}
	br := bufio.NewReaderSize(f, 256<<10)
	var batch []store.Event
	lastSave := time.Now()
	flush := func() {
		if len(batch) > 0 {
			if _, err := r.st.InsertEvents(ctx, batch); err != nil {
				r.log.Warn("ids: could not store events", "err", err)
			}
			batch = batch[:0]
		}
		if time.Since(lastSave) > 10*time.Second {
			r.saveOffset(ctx, ino, off)
			lastSave = time.Now()
		}
	}
	var partial []byte
	for ctx.Err() == nil {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 && line[len(line)-1] == '\n' {
			full := append(partial, line...)
			partial = partial[:0]
			off += int64(len(line))
			if ev, ok := r.parse(ctx, full); ok {
				batch = append(batch, ev)
			}
			if len(batch) >= 2000 {
				flush()
			}
			continue
		}
		partial = append(partial, line...)
		off += int64(len(line))
		if err != nil && err != io.EOF {
			break
		}
		flush()
		r.saveOffset(ctx, ino, off-int64(len(partial)))
		if sleep(ctx, time.Second) {
			break
		}
		// Rotated or truncated: go back to Run to reopen.
		if fi, err := os.Stat(r.path); err != nil || inode(fi) != ino || fi.Size() < off {
			break
		}
	}
	flush()
	off -= int64(len(partial))
	r.saveOffset(context.Background(), ino, off)
	return off
}

type eve struct {
	Timestamp string `json:"timestamp"`
	EventType string `json:"event_type"`
	SrcIP     string `json:"src_ip"`
	SrcPort   int    `json:"src_port"`
	DestIP    string `json:"dest_ip"`
	DestPort  int    `json:"dest_port"`
	Proto     string `json:"proto"`
	AppProto  string `json:"app_proto"`
	InIface   string `json:"in_iface"`
	Alert     *struct {
		Action    string `json:"action"`
		Signature string `json:"signature"`
		SigID     int    `json:"signature_id"`
		Category  string `json:"category"`
		Severity  int    `json:"severity"`
	} `json:"alert"`
	DNS *struct {
		Type   string `json:"type"`
		RRName string `json:"rrname"`
		RRType string `json:"rrtype"`
		Rcode  string `json:"rcode"`
	} `json:"dns"`
	TLS *struct {
		SNI     string `json:"sni"`
		Version string `json:"version"`
		Subject string `json:"subject"`
		Issuer  string `json:"issuerdn"`
		JA3     *struct {
			Hash string `json:"hash"`
		} `json:"ja3"`
	} `json:"tls"`
	HTTP *struct {
		Hostname  string `json:"hostname"`
		URL       string `json:"url"`
		Method    string `json:"http_method"`
		Status    int    `json:"status"`
		UserAgent string `json:"http_user_agent"`
	} `json:"http"`
	Anomaly *struct {
		Type  string `json:"type"`
		Event string `json:"event"`
	} `json:"anomaly"`
	Flow *struct {
		BytesToServer int64  `json:"bytes_toserver"`
		BytesToClient int64  `json:"bytes_toclient"`
		State         string `json:"state"`
	} `json:"flow"`
}

// keep lists the event types worth storing; stats and the rest are noise.
var keep = map[string]bool{"alert": true, "dns": true, "tls": true, "http": true, "anomaly": true, "flow": true, "ssh": true, "fileinfo": true, "smb": true, "quic": true}

func (r *Reader) parse(ctx context.Context, line []byte) (store.Event, bool) {
	var e eve
	if json.Unmarshal(line, &e) != nil || !keep[e.EventType] {
		return store.Event{}, false
	}
	// DNS answers repeat the queries; keep only the questions.
	if e.DNS != nil && e.DNS.Type == "answer" {
		return store.Event{}, false
	}
	ts, err := time.Parse("2006-01-02T15:04:05.999999-0700", e.Timestamp)
	if err != nil {
		ts = time.Now()
	}
	f := map[string]string{"event_type": e.EventType, "src_ip": e.SrcIP, "dest_ip": e.DestIP, "proto": e.Proto, "app_proto": e.AppProto, "iface": e.InIface}
	if e.SrcPort > 0 {
		f["src_port"] = strconv.Itoa(e.SrcPort)
	}
	if e.DestPort > 0 {
		f["dest_port"] = strconv.Itoa(e.DestPort)
	}
	raw := fmt.Sprintf("%s %s:%d -> %s:%d %s", e.EventType, e.SrcIP, e.SrcPort, e.DestIP, e.DestPort, e.Proto)
	switch {
	case e.Alert != nil:
		f["alert_signature"], f["alert_category"], f["alert_action"] = e.Alert.Signature, e.Alert.Category, e.Alert.Action
		f["alert_severity"], f["signature_id"] = strconv.Itoa(e.Alert.Severity), strconv.Itoa(e.Alert.SigID)
		f["severity"] = sevName(e.Alert.Severity)
		raw = fmt.Sprintf("ALERT [%s] %s (%s) %s:%d -> %s:%d", f["severity"], e.Alert.Signature, e.Alert.Category, e.SrcIP, e.SrcPort, e.DestIP, e.DestPort)
		r.alert(ctx, e)
	case e.DNS != nil:
		f["dns_query"], f["dns_type"], f["dns_rcode"] = strings.ToLower(e.DNS.RRName), e.DNS.RRType, e.DNS.Rcode
		raw = fmt.Sprintf("DNS %s asked %s (%s)", e.SrcIP, e.DNS.RRName, e.DNS.RRType)
	case e.TLS != nil:
		f["tls_sni"], f["tls_version"], f["tls_subject"], f["tls_issuer"] = strings.ToLower(e.TLS.SNI), e.TLS.Version, e.TLS.Subject, e.TLS.Issuer
		if e.TLS.JA3 != nil {
			f["ja3"] = e.TLS.JA3.Hash
		}
		raw = fmt.Sprintf("TLS %s -> %s (%s) %s", e.SrcIP, e.TLS.SNI, e.DestIP, e.TLS.Version)
	case e.HTTP != nil:
		f["http_host"], f["http_url"], f["http_method"], f["http_status"], f["http_user_agent"] = strings.ToLower(e.HTTP.Hostname), e.HTTP.URL, e.HTTP.Method, strconv.Itoa(e.HTTP.Status), e.HTTP.UserAgent
		raw = fmt.Sprintf("HTTP %s %s %s%s -> %d", e.SrcIP, e.HTTP.Method, e.HTTP.Hostname, e.HTTP.URL, e.HTTP.Status)
	case e.Anomaly != nil:
		f["anomaly_type"], f["anomaly_event"] = e.Anomaly.Type, e.Anomaly.Event
		raw = fmt.Sprintf("ANOMALY %s %s %s -> %s", e.Anomaly.Type, e.Anomaly.Event, e.SrcIP, e.DestIP)
	case e.Flow != nil:
		f["bytes_out"], f["bytes_in"], f["flow_state"] = strconv.FormatInt(e.Flow.BytesToServer, 10), strconv.FormatInt(e.Flow.BytesToClient, 10), e.Flow.State
		raw = fmt.Sprintf("FLOW %s:%d -> %s:%d %s %s, %d bytes out, %d in", e.SrcIP, e.SrcPort, e.DestIP, e.DestPort, e.Proto, e.AppProto, e.Flow.BytesToServer, e.Flow.BytesToClient)
	}
	// Which home this was seen in, and which device (by hardware address).
	if n := homenet.Current(); n.ID != "" {
		f["net_id"], f["net_name"] = n.ID, n.SSID
	}
	if e.SrcIP != "" {
		f["src_mac"] = homenet.DeviceKey(e.SrcIP)
	}
	for k, v := range f {
		if v == "" || v == "0" && k != "alert_severity" {
			delete(f, k)
		}
	}
	r.mu.Lock()
	r.stats.Events++
	r.stats.ByType[e.EventType]++
	r.stats.LastEvent = ts.UTC().Format(time.RFC3339)
	if e.Alert != nil {
		r.stats.Alerts++
	}
	r.mu.Unlock()
	return store.Event{Time: ts, Index: Index, Host: r.host, Source: "suricata", Sourcetype: "suricata:" + e.EventType, Raw: raw, Fields: f}, true
}

// sevName maps Suricata priority (1 is worst) to Daru's words.
func sevName(p int) string {
	switch p {
	case 1:
		return "high"
	case 2:
		return "medium"
	case 3:
		return "low"
	}
	return "info"
}

// alert raises an incident for priority 1 and 2 alerts, at most once an
// hour per signature and pair of addresses.
func (r *Reader) alert(ctx context.Context, e eve) {
	if e.Alert.Severity > 2 || e.Alert.Severity < 1 {
		return
	}
	key := fmt.Sprintf("%d|%s|%s", e.Alert.SigID, e.SrcIP, e.DestIP)
	r.mu.Lock()
	if time.Since(r.alerted[key]) < time.Hour {
		r.mu.Unlock()
		return
	}
	r.alerted[key] = time.Now()
	if len(r.alerted) > 5000 {
		r.alerted = map[string]time.Time{}
	}
	r.mu.Unlock()
	_ = r.st.InsertNotable(ctx, store.NotableEvent{
		RuleName: "Network monitor: " + e.Alert.Signature, Severity: sevName(e.Alert.Severity), Entity: e.SrcIP, Mitre: "T1071",
		Detail: fmt.Sprintf("Suricata saw %s traffic from %s:%d to %s:%d that matches \"%s\" (%s, rule %d).",
			strings.ToUpper(e.Proto), e.SrcIP, e.SrcPort, e.DestIP, e.DestPort, e.Alert.Signature, e.Alert.Category, e.Alert.SigID),
	})
}

func (r *Reader) loadOffset(ctx context.Context) (uint64, int64) {
	v, _ := r.st.GetSetting(ctx, offsetKey)
	var ino uint64
	var off int64
	_, _ = fmt.Sscanf(v, "%d:%d", &ino, &off)
	return ino, off
}

func (r *Reader) saveOffset(ctx context.Context, ino uint64, off int64) {
	_ = r.st.SetSetting(ctx, offsetKey, fmt.Sprintf("%d:%d", ino, off))
}

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}
