// Package netdns is Daru's network DNS server. Devices on the home network
// that use it for name lookups show up in Live traffic with the websites and
// services they reach. It forwards every question to an upstream resolver
// and answers only devices on the allowed networks, so it is never an open
// resolver.
package netdns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TYFSADIK/daru/internal/homenet"
	"github.com/TYFSADIK/daru/internal/store"
)

// Index is where lookups are stored.
const Index = "dns"

// Stats describe the server for the page.
type Stats struct {
	Listen   string         `json:"listen"`
	Upstream string         `json:"upstream"`
	Running  bool           `json:"running"`
	Error    string         `json:"error,omitempty"`
	Queries  int64          `json:"queries"`
	Refused  int64          `json:"refused"`
	Failed   int64          `json:"failed"`
	Clients  map[string]int `json:"-"`
	Devices  int            `json:"devices"`
	Started  string         `json:"started,omitempty"`
}

// Server is the DNS forwarder.
type Server struct {
	st       *store.Store
	log      *slog.Logger
	listen   string
	upstream string
	allow    []netip.Prefix
	host     string

	mu      sync.Mutex
	stats   Stats
	buckets map[netip.Addr]*bucket
	out     chan store.Event
	sem     chan struct{}
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New builds a server. listen is like "0.0.0.0:5354"; upstream like
// "127.0.0.53:53"; allow lists the networks that may ask.
func New(st *store.Store, log *slog.Logger, listen, upstream string, allow []netip.Prefix) *Server {
	host, _ := os.Hostname()
	if upstream == "" {
		upstream = DefaultUpstream()
	}
	if !strings.Contains(upstream, ":") || strings.HasSuffix(upstream, "]") {
		upstream = net.JoinHostPort(strings.Trim(upstream, "[]"), "53")
	}
	return &Server{st: st, log: log, listen: listen, upstream: upstream, allow: allow, host: host,
		stats:   Stats{Listen: listen, Upstream: upstream, Clients: map[string]int{}},
		buckets: map[netip.Addr]*bucket{}, out: make(chan store.Event, 8192), sem: make(chan struct{}, 512)}
}

// DefaultUpstream is the resolver this computer uses (systemd-resolved on
// most Linux systems), or Cloudflare when none is found.
func DefaultUpstream() string {
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
				if ip, err := netip.ParseAddr(f[1]); err == nil {
					return net.JoinHostPort(ip.String(), "53")
				}
			}
		}
	}
	return "1.1.1.1:53"
}

// ParseAllow reads a comma list of networks. Empty means the private ranges
// (home networks) and this computer.
func ParseAllow(s string) ([]netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		s = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fd00::/8,fe80::/10"
	}
	var out []netip.Prefix
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if a, err := netip.ParseAddr(p); err == nil {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
				continue
			}
		}
		pr, err := netip.ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("network %q: %w", p, err)
		}
		if pr.Bits() == 0 {
			return nil, fmt.Errorf("network %q would let the whole internet use the DNS server", p)
		}
		out = append(out, pr.Masked())
	}
	return out, nil
}

func (s *Server) allowed(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, p := range s.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// limit allows each device 100 questions a second (bursts of 400).
func (s *Server) limit(a netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := s.buckets[a]
	now := time.Now()
	if b == nil {
		if len(s.buckets) > 10000 {
			s.buckets = map[netip.Addr]*bucket{}
		}
		b = &bucket{tokens: 400, last: now}
		s.buckets[a] = b
	}
	b.tokens = min(400, b.tokens+now.Sub(b.last).Seconds()*100)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Stats returns a copy of the counters.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.Devices = len(s.stats.Clients)
	st.Clients = nil
	return st
}

// Run serves until ctx ends.
func (s *Server) Run(ctx context.Context) {
	if err := s.st.RegisterIndex(ctx, Index, 30); err != nil {
		s.log.Warn("dns: could not register index", "err", err)
	}
	go s.writer(ctx)
	pc, err := net.ListenPacket("udp", s.listen)
	if err != nil {
		s.fail(err)
		return
	}
	ln, err := net.Listen("tcp", s.listen)
	if err != nil {
		_ = pc.Close()
		s.fail(err)
		return
	}
	s.mu.Lock()
	s.stats.Running, s.stats.Error, s.stats.Started = true, "", time.Now().UTC().Format(time.RFC3339)
	s.mu.Unlock()
	s.log.Info("network DNS listening", "addr", s.listen, "upstream", s.upstream)
	go func() { <-ctx.Done(); _ = pc.Close(); _ = ln.Close() }()
	go s.serveTCP(ctx, ln)
	s.serveUDP(ctx, pc)
	s.mu.Lock()
	s.stats.Running = false
	s.mu.Unlock()
}

func (s *Server) fail(err error) {
	s.log.Warn("network DNS could not start", "addr", s.listen, "err", err)
	s.mu.Lock()
	s.stats.Error = err.Error()
	s.mu.Unlock()
}

func (s *Server) serveUDP(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		ua, ok := addr.(*net.UDPAddr)
		if !ok || n < 12 {
			continue
		}
		client := ua.AddrPort().Addr().Unmap()
		if !s.allowed(client) {
			s.count(func(st *Stats) { st.Refused++ })
			continue
		}
		if !s.limit(client) {
			continue
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case s.sem <- struct{}{}:
		default:
			continue // too busy; the device retries
		}
		go func() {
			defer func() { <-s.sem }()
			resp, err := s.forwardUDP(q)
			if err != nil {
				s.count(func(st *Stats) { st.Failed++ })
				resp = servfail(q)
			}
			if resp != nil {
				_, _ = pc.WriteTo(resp, addr)
			}
			s.record(client, q, resp)
		}()
	}
}

func (s *Server) forwardUDP(q []byte) ([]byte, error) {
	c, err := net.DialTimeout("udp", s.upstream, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	for try := 0; try < 2; try++ {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(q); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if n >= 12 && buf[0] == q[0] && buf[1] == q[1] {
				return buf[:n], nil
			}
		}
	}
	return nil, errors.New("upstream did not answer")
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go s.handleTCP(conn)
	}
}

func (s *Server) handleTCP(conn net.Conn) {
	defer conn.Close()
	ta, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return
	}
	client := ta.AddrPort().Addr().Unmap()
	if !s.allowed(client) {
		s.count(func(st *Stats) { st.Refused++ })
		return
	}
	for i := 0; i < 100; i++ {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		q, err := readTCP(conn)
		if err != nil || len(q) < 12 || !s.limit(client) {
			return
		}
		resp, err := s.forwardTCP(q)
		if err != nil {
			s.count(func(st *Stats) { st.Failed++ })
			resp = servfail(q)
		}
		s.record(client, q, resp)
		if writeTCP(conn, resp) != nil {
			return
		}
	}
}

func (s *Server) forwardTCP(q []byte) ([]byte, error) {
	c, err := net.DialTimeout("tcp", s.upstream, 3*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeTCP(c, q); err != nil {
		return nil, err
	}
	return readTCP(c)
}

func readTCP(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err := io.ReadFull(r, b)
	return b, err
}

func writeTCP(w io.Writer, b []byte) error {
	if len(b) > 65535 {
		return errors.New("too long")
	}
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out, uint16(len(b))) // #nosec G115 -- length is checked above to fit in 16 bits
	copy(out[2:], b)
	_, err := w.Write(out)
	return err
}

// servfail turns a question into a "server failure" answer.
func servfail(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	r := append([]byte(nil), q...)
	r[2] |= 0x80               // response
	r[3] = (r[3] & 0xF0) | 0x2 // SERVFAIL
	r[3] |= 0x80               // recursion available
	return r
}

func (s *Server) count(f func(*Stats)) {
	s.mu.Lock()
	f(&s.stats)
	s.mu.Unlock()
}

var rcodes = map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

// record stores one lookup as an event.
func (s *Server) record(client netip.Addr, q, resp []byte) {
	name, qtype, ok := Question(q)
	if !ok {
		return
	}
	s.mu.Lock()
	s.stats.Queries++
	s.stats.Clients[client.String()]++
	if len(s.stats.Clients) > 5000 {
		s.stats.Clients = map[string]int{}
	}
	s.mu.Unlock()
	n := homenet.Current()
	f := map[string]string{"src_ip": client.String(), "dns_query": name, "dns_type": qtype,
		"net_id": n.ID, "net_name": n.SSID, "src_mac": homenet.DeviceKey(client.String())}
	if len(resp) >= 4 {
		f["dns_rcode"] = rcodes[int(resp[3]&0x0F)]
		if ips := Answers(resp); len(ips) > 0 {
			f["answer"] = strings.Join(ips, ",")
		}
	}
	svc := Classify(name)
	f["service"], f["category"] = svc.Name, svc.Category
	ev := store.Event{Time: time.Now(), Index: Index, Host: s.host, Source: "daru-dns", Sourcetype: "dns:query",
		Raw: fmt.Sprintf("DNS %s asked %s (%s) %s", client, name, qtype, f["dns_rcode"]), Fields: f}
	select {
	case s.out <- ev:
	default: // the database is behind; drop rather than slow down lookups
	}
}

func (s *Server) writer(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	var batch []store.Event
	flush := func() {
		if len(batch) == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if _, err := s.st.InsertEvents(wctx, batch); err != nil {
			s.log.Warn("dns: could not store lookups", "err", err, "n", len(batch))
		}
		cancel()
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			flush()
			return
		case ev := <-s.out:
			batch = append(batch, ev)
			if len(batch) >= 1000 {
				flush()
			}
		case <-t.C:
			flush()
		}
	}
}

var qtypes = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY"}

// Question reads the first question of a DNS message.
func Question(m []byte) (name, qtype string, ok bool) {
	if len(m) < 12 || binary.BigEndian.Uint16(m[4:6]) == 0 {
		return "", "", false
	}
	n, off, ok := readName(m, 12)
	if !ok || off+4 > len(m) {
		return "", "", false
	}
	t := binary.BigEndian.Uint16(m[off:])
	qt := qtypes[t]
	if qt == "" {
		qt = fmt.Sprint(t)
	}
	return strings.ToLower(n), qt, true
}

// Answers lists the addresses in a DNS response (A and AAAA records).
func Answers(m []byte) []string {
	if len(m) < 12 {
		return nil
	}
	qd, an := int(binary.BigEndian.Uint16(m[4:6])), int(binary.BigEndian.Uint16(m[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, ok := readName(m, off)
		if !ok || o+4 > len(m) {
			return nil
		}
		off = o + 4
	}
	var out []string
	for i := 0; i < an && len(out) < 8; i++ {
		_, o, ok := readName(m, off)
		if !ok || o+10 > len(m) {
			break
		}
		t := binary.BigEndian.Uint16(m[o:])
		l := int(binary.BigEndian.Uint16(m[o+8:]))
		d := o + 10
		if d+l > len(m) {
			break
		}
		if t == 1 && l == 4 || t == 28 && l == 16 {
			if a, ok := netip.AddrFromSlice(m[d : d+l]); ok {
				out = append(out, a.String())
			}
		}
		off = d + l
	}
	return out
}

// readName reads a possibly compressed name at off, returning the offset
// just after it in the original position.
func readName(m []byte, off int) (string, int, bool) {
	var labels []string
	end := -1
	for jumps := 0; jumps < 20; {
		if off >= len(m) {
			return "", 0, false
		}
		l := int(m[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.Join(labels, "."), end, true
		case l&0xC0 == 0xC0:
			if off+1 >= len(m) {
				return "", 0, false
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(m[off:]) & 0x3FFF)
			jumps++
		default:
			if off+1+l > len(m) || l > 63 {
				return "", 0, false
			}
			labels = append(labels, string(m[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", 0, false
}
