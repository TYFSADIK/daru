package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/control"
	"github.com/TYFSADIK/daru/internal/homenet"
	"github.com/TYFSADIK/daru/internal/netdns"
	"github.com/TYFSADIK/daru/internal/recon"
)

// Who visits what: per home and per device, the websites and services it
// reaches, from Daru's network DNS server and the Suricata network monitor.
// Devices are told apart by hardware address, so the same IP in two homes
// is never mixed up.

func (s *Server) registerTraffic(mux *http.ServeMux) {
	p := func(h http.HandlerFunc) http.HandlerFunc { return s.authed(auth.RolePower, h) }
	mux.HandleFunc("GET /api/traffic/status", p(s.handleTrafficStatus))
	mux.HandleFunc("GET /api/traffic/homes", p(s.handleTrafficHomes))
	mux.HandleFunc("PUT /api/traffic/homes/{id}", p(s.handleTrafficRenameHome))
	mux.HandleFunc("PUT /api/traffic/names", p(s.handleTrafficNameDevice))
	mux.HandleFunc("POST /api/traffic/allow-phone", s.authed(auth.RoleAdmin, s.handleTrafficAllowPhone))
	mux.HandleFunc("GET /api/traffic/devices", p(s.handleTrafficDevices))
	mux.HandleFunc("GET /api/traffic/device/{key}", p(s.handleTrafficDevice))
	mux.HandleFunc("GET /api/traffic/recent", p(s.handleTrafficRecent))
}

var trafficRanges = map[string]int{"15m": 900, "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}

func trafficRange(r *http.Request) int {
	if v, ok := trafficRanges[r.URL.Query().Get("range")]; ok {
		return v
	}
	return 86400
}

func sqlQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

const isoTime = `formatDateTime(%s, '%%Y-%%m-%%dT%%H:%%i:%%SZ')`

var (
	reHome = regexp.MustCompile(`^(gw-[0-9a-f:]{17}|net-[0-9a-f.:/]{3,43})$`)
	reMAC  = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
)

// validKey accepts "self", a hardware address or an IP address.
func validKey(k string) bool {
	if k == "self" || reMAC.MatchString(k) {
		return true
	}
	_, err := netip.ParseAddr(k)
	return err == nil
}

// filter narrows lookups to a home ("" or "all" for every home) and to
// device keys.
type filter struct {
	home string
	keys []string
}

func (f filter) where() string {
	w := ""
	if f.home != "" && f.home != "all" {
		w += " AND fields['net_id'] = " + sqlQuote(f.home)
	}
	if len(f.keys) > 0 {
		var conds []string
		var q []string
		for _, k := range f.keys {
			if k == "self" {
				_, self := selfAddrs()
				var ips []string
				for a := range self {
					ips = append(ips, sqlQuote(a))
				}
				conds = append(conds, "fields['src_mac'] = 'self' OR (fields['src_mac'] = '' AND fields['src_ip'] IN ("+strings.Join(ips, ",")+"))")
				continue
			}
			q = append(q, sqlQuote(k))
		}
		if len(q) > 0 {
			conds = append(conds, "fields['src_mac'] IN ("+strings.Join(q, ",")+") OR (fields['src_mac'] = '' AND fields['src_ip'] IN ("+strings.Join(q, ",")+"))")
		}
		w += " AND (" + strings.Join(conds, " OR ") + ")"
	}
	return w
}

// trafficSource selects lookups, site names and web hosts with the device
// key (dev), its address (ip), the home (net), the name asked for (dom) and
// the time.
func trafficSource(secs int, f filter) string {
	return fmt.Sprintf(`SELECT if(fields['src_mac'] != '', fields['src_mac'], fields['src_ip']) AS dev, fields['src_ip'] AS ip, fields['net_id'] AS net,
		trimRight(lower(multiIf(fields['dns_query'] != '', fields['dns_query'], fields['tls_sni'] != '', fields['tls_sni'], fields['http_host'])), '.') AS dom,
		_time AS t, sourcetype AS st
		FROM events
		WHERE "index" IN ('dns', 'ids') AND sourcetype IN ('dns:query', 'suricata:dns', 'suricata:tls', 'suricata:http')
		  AND _time > now64(3) - INTERVAL %d SECOND AND fields['src_ip'] != ''%s`, secs, f.where())
}

// selfAddrs returns this computer's main home-network address and all its
// own addresses.
func selfAddrs() (string, map[string]bool) {
	all := map[string]bool{"127.0.0.1": true, "::1": true}
	main := ""
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				all[p.Addr().String()] = true
				if main == "" && p.Addr().Is4() && p.Addr().IsPrivate() {
					main = p.Addr().String()
				}
			}
		}
	}
	if main == "" {
		main = "127.0.0.1"
	}
	return main, all
}

// normKey turns old records (no hardware address) of this computer into
// "self".
func normKey(dev string, self map[string]bool) string {
	if self[dev] {
		return "self"
	}
	return dev
}

// namer finds a device's name: one a person gave it in that home, then the
// device inventory (matched by hardware address), then its maker.
type namer struct {
	s      *Server
	host   string
	byMAC  map[string][2]string // mac -> name, vendor
	byIP   map[string][2]string
	vendor map[string]string
}

func (s *Server) newNamer(ctx context.Context) *namer {
	n := &namer{s: s, byMAC: map[string][2]string{}, byIP: map[string][2]string{}, vendor: map[string]string{}}
	n.host, _ = os.Hostname()
	if assets, err := s.Store.ListAssets(ctx); err == nil {
		for _, a := range assets {
			v := [2]string{firstNonEmpty(a.Label, a.Hostname), a.Vendor}
			if m := strings.ToLower(a.MAC); m != "" {
				n.byMAC[m] = v
			}
			n.byIP[a.IP] = v
		}
	}
	return n
}

type devName struct {
	Name    string `json:"name"`
	Named   bool   `json:"named"` // a person named it
	Vendor  string `json:"vendor,omitempty"`
	Private bool   `json:"private,omitempty"`
}

func (n *namer) name(home, key, ip string) devName {
	if key == "self" {
		return devName{Name: "This computer (" + n.host + ")", Named: true}
	}
	if n.s.Homes != nil && home != "" {
		if h := n.s.Homes.Get(home); h != nil && h.Names[key] != "" {
			d := devName{Name: h.Names[key], Named: true}
			d.Vendor, d.Private = n.maker(key)
			return d
		}
	}
	var d devName
	if reMAC.MatchString(key) {
		if v, ok := n.byMAC[key]; ok {
			d.Name, d.Vendor = v[0], v[1]
		}
		if d.Vendor == "" {
			d.Vendor, d.Private = n.maker(key)
		}
	} else if v, ok := n.byIP[key]; ok {
		d.Name, d.Vendor = v[0], v[1]
	}
	if d.Name == "" {
		switch {
		case d.Private:
			d.Name = "Phone, tablet or laptop (" + ip + ")"
		case d.Vendor != "":
			d.Name = d.Vendor + " device (" + ip + ")"
		default:
			d.Name = ip
		}
	}
	return d
}

func (n *namer) maker(mac string) (string, bool) {
	if !reMAC.MatchString(mac) {
		return "", false
	}
	if homenet.Private(mac) {
		return "private address", true
	}
	if v, ok := n.vendor[mac]; ok {
		return v, false
	}
	v := recon.VendorForMAC(mac)
	n.vendor[mac] = v
	return v, false
}

// threats returns which of the domains are on a threat feed.
func (s *Server) threats(ctx context.Context, doms []string) map[string]bool {
	out := map[string]bool{}
	if len(doms) == 0 {
		return out
	}
	q := make([]string, 0, len(doms))
	for i, d := range doms {
		if i >= 20000 {
			break
		}
		q = append(q, sqlQuote(d))
	}
	res, err := s.Store.Query(ctx, "SELECT DISTINCT indicator FROM threat_intel FINAL WHERE indicator IN ("+strings.Join(q, ",")+")")
	if err != nil {
		return out
	}
	for _, r := range res.Rows {
		out[fmt.Sprint(r[0])] = true
	}
	return out
}

type svcCount struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Count    int64  `json:"count"`
	Sites    int    `json:"sites"`
}

type trafficDevice struct {
	Key        string           `json:"key"`
	IP         string           `json:"ip"`
	Home       string           `json:"home"`
	HomeName   string           `json:"home_name,omitempty"`
	MAC        string           `json:"mac,omitempty"`
	Lookups    int64            `json:"lookups"`
	Sites      int              `json:"sites"`
	Last       string           `json:"last"`
	Threats    int              `json:"threats"`
	Services   []svcCount       `json:"services"`
	Categories map[string]int64 `json:"categories"`
	devName
}

func homeParam(r *http.Request) (string, bool) {
	h := r.URL.Query().Get("home")
	if h == "" || h == "all" {
		return "all", true
	}
	return h, reHome.MatchString(h)
}

func (s *Server) homeName(id string) string {
	if s.Homes != nil {
		if h := s.Homes.Get(id); h != nil {
			return h.Name
		}
	}
	return ""
}

func (s *Server) handleTrafficDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	home, ok := homeParam(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown home")
		return
	}
	secs := trafficRange(r)
	sql := fmt.Sprintf(`SELECT dev, dom, count(), `+isoTime+`, argMax(ip, t), argMax(net, t) FROM (%s) WHERE dom != '' GROUP BY dev, dom ORDER BY count() DESC LIMIT 100000`, "max(t)", trafficSource(secs, filter{home: home}))
	res, err := s.Store.Query(ctx, sql)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	nm := s.newNamer(ctx)
	_, self := selfAddrs()
	devs := map[string]*trafficDevice{}
	lastSeen := map[string]string{}
	svcs := map[string]map[string]*svcCount{}
	allSvc := map[string]*svcCount{}
	var doms []string
	seen := map[string]bool{}
	type row struct {
		key, dom string
	}
	var rows []row
	for _, x := range res.Rows {
		key, dom, last, ip, net := normKey(fmt.Sprint(x[0]), self), fmt.Sprint(x[1]), fmt.Sprint(x[3]), fmt.Sprint(x[4]), fmt.Sprint(x[5])
		n := toInt64(x[2])
		rows = append(rows, row{key, dom})
		if !seen[dom] {
			seen[dom] = true
			doms = append(doms, dom)
		}
		d := devs[key]
		if d == nil {
			d = &trafficDevice{Key: key, Categories: map[string]int64{}}
			devs[key], svcs[key] = d, map[string]*svcCount{}
		}
		if last > lastSeen[key] {
			lastSeen[key], d.IP, d.Home = last, ip, net
		}
		d.Lookups += n
		sv := netdns.Classify(dom)
		if sv.Category == "Local" {
			continue
		}
		d.Sites++
		d.Categories[sv.Category] += n
		c := svcs[key][sv.Name]
		if c == nil {
			c = &svcCount{Name: sv.Name, Category: sv.Category}
			svcs[key][sv.Name] = c
		}
		c.Count += n
		c.Sites++
		a := allSvc[sv.Name]
		if a == nil {
			a = &svcCount{Name: sv.Name, Category: sv.Category}
			allSvc[sv.Name] = a
		}
		a.Count += n
		a.Sites++
	}
	bad := s.threats(ctx, doms)
	for _, x := range rows {
		if bad[x.dom] {
			devs[x.key].Threats++
		}
	}
	out := make([]*trafficDevice, 0, len(devs))
	var total int64
	for key, d := range devs {
		d.Last = lastSeen[key]
		d.Services = topSvc(svcs[key], 8)
		d.devName = nm.name(d.Home, key, d.IP)
		d.HomeName = s.homeName(d.Home)
		if reMAC.MatchString(key) {
			d.MAC = key
		}
		total += d.Lookups
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Lookups > out[j].Lookups })
	writeJSON(w, http.StatusOK, map[string]any{"devices": out, "services": topSvc(allSvc, 15), "lookups": total, "sites": len(doms)})
}

func topSvc(m map[string]*svcCount, n int) []svcCount {
	out := make([]svcCount, 0, len(m))
	for _, v := range m {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func toInt64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(fmt.Sprint(v)), 10, 64)
	return n
}

func (s *Server) handleTrafficDevice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key := strings.ToLower(r.PathValue("key"))
	home, ok := homeParam(r)
	if !validKey(key) || !ok {
		writeError(w, http.StatusBadRequest, "unknown device or home")
		return
	}
	secs := trafficRange(r)
	src := trafficSource(secs, filter{home: home, keys: []string{key}})
	res, err := s.Store.Query(ctx, fmt.Sprintf(`SELECT dom, count(), `+isoTime+`, `+isoTime+`, groupUniqArray(st) FROM (%s) WHERE dom != '' GROUP BY dom ORDER BY count() DESC LIMIT 2000`, "min(t)", "max(t)", src))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type domRow struct {
		Domain   string   `json:"domain"`
		Service  string   `json:"service"`
		Category string   `json:"category"`
		Count    int64    `json:"count"`
		First    string   `json:"first"`
		Last     string   `json:"last"`
		Threat   bool     `json:"threat"`
		Seen     []string `json:"seen_by"`
	}
	var doms []domRow
	var names []string
	svc := map[string]*svcCount{}
	for _, x := range res.Rows {
		d := fmt.Sprint(x[0])
		sv := netdns.Classify(d)
		var by []string
		if arr, ok := x[4].([]any); ok {
			for _, v := range arr {
				switch fmt.Sprint(v) {
				case "dns:query":
					by = append(by, "Daru DNS")
				case "suricata:dns":
					by = append(by, "network monitor (DNS)")
				case "suricata:tls":
					by = append(by, "network monitor (HTTPS)")
				case "suricata:http":
					by = append(by, "network monitor (HTTP)")
				}
			}
		}
		row := domRow{Domain: d, Service: sv.Name, Category: sv.Category, Count: toInt64(x[1]), First: fmt.Sprint(x[2]), Last: fmt.Sprint(x[3]), Seen: by}
		doms = append(doms, row)
		names = append(names, d)
		if sv.Category != "Local" {
			c := svc[sv.Name]
			if c == nil {
				c = &svcCount{Name: sv.Name, Category: sv.Category}
				svc[sv.Name] = c
			}
			c.Count += row.Count
			c.Sites++
		}
	}
	bad := s.threats(ctx, names)
	for i := range doms {
		doms[i].Threat = bad[doms[i].Domain]
	}
	bucket := 60
	switch {
	case secs > 2*86400:
		bucket = 3600 * 6
	case secs > 3600*3:
		bucket = 3600
	case secs > 1800:
		bucket = 300
	}
	var hours []map[string]any
	if hr, err := s.Store.Query(ctx, fmt.Sprintf(`SELECT `+isoTime+` AS b, count() FROM (%s) GROUP BY b ORDER BY b`, fmt.Sprintf("toStartOfInterval(t, INTERVAL %d SECOND)", bucket), src)); err == nil {
		for _, x := range hr.Rows {
			hours = append(hours, map[string]any{"t": fmt.Sprint(x[0]), "n": toInt64(x[1])})
		}
	}
	ip, net := key, home
	if lr, err := s.Store.Query(ctx, fmt.Sprintf(`SELECT argMax(ip, t), argMax(net, t) FROM (%s)`, src)); err == nil && len(lr.Rows) > 0 {
		ip, net = fmt.Sprint(lr.Rows[0][0]), fmt.Sprint(lr.Rows[0][1])
	}
	dn := s.newNamer(ctx).name(net, key, ip)
	mac := ""
	if reMAC.MatchString(key) {
		mac = key
	}
	writeJSON(w, http.StatusOK, map[string]any{"key": key, "ip": ip, "home": net, "home_name": s.homeName(net), "name": dn.Name, "named": dn.Named,
		"vendor": dn.Vendor, "private": dn.Private, "mac": mac, "domains": doms, "services": topSvc(svc, 100), "activity": hours, "bucket_s": bucket})
}

func (s *Server) handleTrafficRecent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	home, ok := homeParam(r)
	f := filter{home: home}
	if k := strings.ToLower(r.URL.Query().Get("key")); k != "" {
		if !validKey(k) {
			ok = false
		}
		f.keys = []string{k}
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "unknown device or home")
		return
	}
	res, err := s.Store.Query(ctx, fmt.Sprintf(`SELECT `+isoTime+`, dev, ip, net, dom, st FROM (%s) WHERE dom != '' ORDER BY t DESC LIMIT 80`, "t", trafficSource(3600, f)))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	nm := s.newNamer(ctx)
	_, self := selfAddrs()
	out := make([]map[string]any, 0, len(res.Rows))
	for _, x := range res.Rows {
		key, ip, net, d := normKey(fmt.Sprint(x[1]), self), fmt.Sprint(x[2]), fmt.Sprint(x[3]), fmt.Sprint(x[4])
		sv := netdns.Classify(d)
		out = append(out, map[string]any{"time": fmt.Sprint(x[0]), "key": key, "ip": ip, "home": net, "device": nm.name(net, key, ip).Name,
			"domain": d, "service": sv.Name, "category": sv.Category, "source": fmt.Sprint(x[5])})
	}
	writeJSON(w, http.StatusOK, map[string]any{"recent": out})
}

// handleTrafficHomes lists the homes this computer has been on, with how
// many devices use Daru in each, and where it is now.
func (s *Server) handleTrafficHomes(w http.ResponseWriter, r *http.Request) {
	cur := homenet.Current()
	counts := map[string][2]int64{}
	q := `SELECT fields['net_id'] AS net, uniqExact(if(fields['src_mac'] != '', fields['src_mac'], fields['src_ip'])), count()
		FROM events WHERE "index" = 'dns' AND sourcetype = 'dns:query' AND _time > now64(3) - INTERVAL 7 DAY
		  AND fields['net_id'] != '' AND fields['src_mac'] != 'self' GROUP BY net`
	if res, err := s.Store.Query(r.Context(), q); err == nil {
		for _, x := range res.Rows {
			counts[fmt.Sprint(x[0])] = [2]int64{toInt64(x[1]), toInt64(x[2])}
		}
	}
	type homeOut struct {
		homenet.Home
		Here    bool  `json:"here"`
		Devices int64 `json:"devices"`
		Lookups int64 `json:"lookups"`
	}
	var homes []homeOut
	if s.Homes != nil {
		if cur.ID != "" {
			s.Homes.Seen(r.Context(), cur)
		}
		for _, h := range s.Homes.List() {
			c := counts[h.ID]
			homes = append(homes, homeOut{Home: h, Here: h.ID == cur.ID, Devices: c[0], Lookups: c[1]})
		}
	}
	phone := map[string]any{"listen": os.Getenv("DARU_LAN_LISTEN"), "allowed_here": false}
	if cur.Subnet != "" {
		if a, err := netip.ParseAddr(cur.SelfIP); err == nil {
			for _, p := range strings.Split(os.Getenv("DARU_LAN_ALLOW"), ",") {
				if pr, err := netip.ParsePrefix(strings.TrimSpace(p)); err == nil && pr.Contains(a) {
					phone["allowed_here"] = true
				}
			}
		}
		if _, port, err := net.SplitHostPort(os.Getenv("DARU_LAN_LISTEN")); err == nil {
			phone["url"] = "https://" + cur.SelfIP + ":" + port
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"current": cur, "current_name": s.homeName(cur.ID), "homes": homes, "phone": phone})
}

func (s *Server) handleTrafficRenameHome(w http.ResponseWriter, r *http.Request) {
	if s.Homes == nil {
		writeError(w, http.StatusServiceUnavailable, "homes are off")
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := readJSON(r, &in, 4096); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.Homes.Rename(r.Context(), r.PathValue("id"), in.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "home.rename", sessionFrom(r.Context()).Username, "home", r.PathValue("id"), "name", in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

func (s *Server) handleTrafficNameDevice(w http.ResponseWriter, r *http.Request) {
	if s.Homes == nil {
		writeError(w, http.StatusServiceUnavailable, "homes are off")
		return
	}
	var in struct {
		Home string `json:"home"`
		Key  string `json:"key"`
		Name string `json:"name"`
	}
	if err := readJSON(r, &in, 4096); err != nil || !validKey(strings.ToLower(in.Key)) || in.Key == "self" {
		writeError(w, http.StatusBadRequest, "pick a device")
		return
	}
	if err := s.Homes.NameDevice(r.Context(), in.Home, strings.ToLower(in.Key), in.Name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "device.name", sessionFrom(r.Context()).Username, "home", in.Home, "device", in.Key, "name", in.Name)
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

// handleTrafficAllowPhone lets phones on the current network open Daru: it
// adds the network to DARU_LAN_ALLOW (turning phone access on if needed)
// and this computer's address here to the certificate. Daru must restart.
func (s *Server) handleTrafficAllowPhone(w http.ResponseWriter, r *http.Request) {
	cur := homenet.Current()
	pr, err := netip.ParsePrefix(cur.Subnet)
	if err != nil || !pr.Addr().IsPrivate() {
		writeError(w, http.StatusBadRequest, "this computer is not on a home network right now")
		return
	}
	vals, err := control.DaruValues()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var allow []string
	for _, p := range strings.Split(vals["DARU_LAN_ALLOW"], ",") {
		if p = strings.TrimSpace(p); p != "" && p != pr.String() {
			allow = append(allow, p)
		}
	}
	allow = append(allow, pr.String())
	set := map[string]string{"DARU_LAN_ALLOW": strings.Join(allow, ",")}
	if vals["DARU_LAN_LISTEN"] == "" {
		set["DARU_LAN_LISTEN"] = "0.0.0.0:8443"
	}
	if err := control.SaveDaru(set); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	certNote := ""
	if os.Getenv("DARU_LAN_CERT") == "" {
		home, _ := os.UserHomeDir()
		if added, err := addCertIP(home+"/.daru/tls", cur.SelfIP); err != nil {
			certNote = "The certificate was not updated (" + err.Error() + "); open Daru by name, https://" + hostName() + ".local:8443."
		} else if added {
			certNote = "Added " + cur.SelfIP + " to the certificate."
		}
	}
	s.audit(r, "phone.allow", sessionFrom(r.Context()).Username, "network", pr.String())
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "restart_needed": true, "network": pr.String(), "cert": certNote})
}

func hostName() string { h, _ := os.Hostname(); return h }

func (s *Server) handleTrafficStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"ids": os.Getenv("DARU_IDS") != "0"}
	if _, err := os.Stat(firstNonEmpty(os.Getenv("DARU_IDS_EVE"), "/var/log/suricata/eve.json")); err != nil { // #nosec G703 -- a configured log file
		out["ids"] = false
	}
	listen := os.Getenv("DARU_DNS_LISTEN")
	out["dns_configured"] = listen != ""
	if s.DNS != nil {
		out["dns"] = s.DNS.Stats()
	}
	port := "5354"
	if _, p, err := net.SplitHostPort(listen); err == nil && p != "" {
		port = p
	}
	out["dns_port"] = port
	cur := homenet.Current()
	out["current"] = cur
	zone := ""
	if cur.Iface != "" {
		if b, err := exec.CommandContext(r.Context(), "firewall-cmd", "--get-zone-of-interface="+cur.Iface).Output(); err == nil { // #nosec G204 -- fixed program; the interface name comes from the routing table
			zone = strings.TrimSpace(string(b))
		}
	}
	out["lan"] = []map[string]string{{"iface": cur.Iface, "ip": cur.SelfIP, "zone": zone}}
	if port != "53" {
		z := ""
		if zone != "" {
			z = " --zone=" + zone
		}
		if _, err := exec.LookPath("firewall-cmd"); err == nil {
			out["root_cmd"] = fmt.Sprintf("sudo firewall-cmd --permanent%[1]s --add-forward-port=port=53:proto=udp:toport=%[2]s && sudo firewall-cmd --permanent%[1]s --add-forward-port=port=53:proto=tcp:toport=%[2]s && sudo firewall-cmd --permanent%[1]s --add-port=%[2]s/udp --add-port=%[2]s/tcp && sudo firewall-cmd --reload", z, port)
		} else {
			out["root_cmd"] = fmt.Sprintf("sudo iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports %[1]s && sudo iptables -t nat -A PREROUTING -p tcp --dport 53 -j REDIRECT --to-ports %[1]s", port)
		}
	}
	writeJSON(w, http.StatusOK, out)
}
