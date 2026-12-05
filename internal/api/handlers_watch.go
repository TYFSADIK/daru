package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/geo"
	"github.com/TYFSADIK/daru/internal/ids"
)

// registerWatch adds the threat feeds, the connection map and the network
// monitor status.
func (s *Server) registerWatch(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/intel", s.authed(auth.RoleUser, s.handleIntelStatus))
	mux.HandleFunc("POST /api/intel/update", s.authed(auth.RoleAdmin, s.handleIntelUpdate))
	mux.HandleFunc("GET /api/intel/check", s.authed(auth.RoleUser, s.handleIntelCheck))
	mux.HandleFunc("GET /api/geo/connections", s.authed(auth.RoleUser, s.handleGeoConnections))
	mux.HandleFunc("GET /api/ids", s.authed(auth.RoleUser, s.handleIDSStatus))
	mux.HandleFunc("GET /api/admin/lan", s.authed(auth.RoleAdmin, s.handleLANInfo))
	mux.HandleFunc("GET /daru-ca.crt", s.handleCACert)
}

func (s *Server) handleIntelStatus(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "status": s.Intel.Status(r.Context())})
}

func (s *Server) handleIntelUpdate(w http.ResponseWriter, r *http.Request) {
	if s.Intel == nil {
		writeError(w, http.StatusServiceUnavailable, "threat feeds are off")
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Minute)
		defer cancel()
		s.Intel.Update(ctx)
	}()
	s.audit(r, "intel.update", sessionFrom(r.Context()).Username)
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

// handleIntelCheck looks up addresses or domains a person pastes in.
func (s *Server) handleIntelCheck(w http.ResponseWriter, r *http.Request) {
	var items []string
	for _, v := range strings.FieldsFunc(r.URL.Query().Get("q"), func(c rune) bool { return c == ',' || c == ' ' || c == '\n' }) {
		v = strings.ToLower(strings.TrimSpace(v))
		if i := strings.Index(v, "://"); i >= 0 {
			v = v[i+3:]
		}
		v = strings.SplitN(strings.SplitN(v, "/", 2)[0], ":", 2)[0]
		if v != "" && len(items) < 50 {
			items = append(items, v)
		}
	}
	if len(items) == 0 {
		writeError(w, http.StatusBadRequest, "give one or more addresses or domains in q")
		return
	}
	hits, err := s.Store.IntelLookup(r.Context(), items)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		row := map[string]any{"value": it, "bad": len(hits[it]) > 0, "sources": hits[it]}
		if s.Geo != nil && net.ParseIP(it) != nil {
			if p, ok := s.Geo.Lookup(it); ok {
				row["place"] = p
			}
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

// handleGeoConnections places the outside addresses this network talked to.
func (s *Server) handleGeoConnections(w http.ResponseWriter, r *http.Request) {
	mins, _ := strconv.Atoi(r.URL.Query().Get("minutes"))
	if mins <= 0 || mins > 7*24*60 {
		mins = 60
	}
	eps, err := s.Store.RemoteEndpoints(r.Context(), time.Duration(mins)*time.Minute, 400)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ipsList := make([]string, len(eps))
	for i, e := range eps {
		ipsList[i] = e.IP
	}
	bad, _ := s.Store.IntelLookup(r.Context(), ipsList)
	type point struct {
		IP       string    `json:"ip"`
		Count    int64     `json:"count"`
		Programs string    `json:"programs"`
		Devices  string    `json:"devices"`
		Ports    string    `json:"ports"`
		LastSeen string    `json:"last_seen"`
		Place    geo.Place `json:"place"`
		Bad      []string  `json:"bad,omitempty"`
	}
	var pts []point
	located := 0
	for _, e := range eps {
		p := point{IP: e.IP, Count: e.Count, Programs: e.Programs, Devices: e.Devices, Ports: e.Ports, LastSeen: e.LastSeen, Bad: bad[e.IP]}
		if s.Geo != nil {
			if pl, ok := s.Geo.Lookup(e.IP); ok {
				p.Place = pl
				located++
			}
		}
		pts = append(pts, p)
	}
	sort.SliceStable(pts, func(i, j int) bool { return len(pts[i].Bad) > len(pts[j].Bad) })
	countries := map[string]int64{}
	for _, p := range pts {
		if p.Place.Country != "" {
			countries[p.Place.Country] += p.Count
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": pts, "located": located, "countries": countries,
		"geo_ready": s.Geo != nil && s.Geo.Ready(), "attribution": geo.Attribution, "minutes": mins})
}

func (s *Server) handleIDSStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"enabled": s.IDS != nil, "index": ids.Index}
	if s.IDS != nil {
		out["stats"] = s.IDS.Stats()
	}
	writeJSON(w, http.StatusOK, out)
}

// secureFor reports whether cookies on this request must be Secure: always
// over HTTPS, and everywhere when the server is configured for it.
func (s *Server) secureFor(r *http.Request) bool { return s.Secure || (r != nil && r.TLS != nil) }

// LANInfo describes the phone and home-network entrance for the UI.
type LANInfo struct {
	Listen string   `json:"listen"`
	Allow  []string `json:"allow"`
	CACert string   `json:"-"`
}

// handleCACert serves the home CA's public certificate so a phone can
// trust Daru's HTTPS entrance. It is public information.
func (s *Server) handleCACert(w http.ResponseWriter, r *http.Request) {
	if s.LAN == nil || s.LAN.CACert == "" {
		http.NotFound(w, r)
		return
	}
	b, err := os.ReadFile(s.LAN.CACert)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="daru-home-ca.crt"`)
	_, _ = w.Write(b)
}

func (s *Server) handleLANInfo(w http.ResponseWriter, r *http.Request) {
	if s.LAN == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	_, port, _ := net.SplitHostPort(s.LAN.Listen)
	var urls []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.To4() == nil || ipn.IP.IsLoopback() {
			continue
		}
		for _, c := range s.LAN.Allow {
			if _, n, err := net.ParseCIDR(c); err == nil && n.Contains(ipn.IP) {
				urls = append(urls, "https://"+net.JoinHostPort(ipn.IP.String(), port)+"/")
			}
		}
	}
	h, _ := os.Hostname()
	out := map[string]any{"enabled": true, "listen": s.LAN.Listen, "allow": s.LAN.Allow, "urls": urls,
		"name_url": "https://" + net.JoinHostPort(h+".local", port) + "/", "ca_url": "/daru-ca.crt"}
	if b, err := os.ReadFile(s.LAN.CACert); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
				sum := sha256.Sum256(c.Raw)
				out["ca_fingerprint"] = strings.ToUpper(hex.EncodeToString(sum[:]))
				out["ca_expires"] = c.NotAfter.UTC().Format(time.RFC3339)
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}
