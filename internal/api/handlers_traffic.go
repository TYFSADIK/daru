package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/netdns"
)

// Who visits what: per device, the websites and services it reaches, from
// Daru's network DNS server and the Suricata network monitor.

func (s *Server) registerTraffic(mux *http.ServeMux) {
	p := func(h http.HandlerFunc) http.HandlerFunc { return s.authed(auth.RolePower, h) }
	mux.HandleFunc("GET /api/traffic/status", p(s.handleTrafficStatus))
	mux.HandleFunc("GET /api/traffic/devices", p(s.handleTrafficDevices))
	mux.HandleFunc("GET /api/traffic/device/{ip}", p(s.handleTrafficDevice))
	mux.HandleFunc("GET /api/traffic/recent", p(s.handleTrafficRecent))
}

var trafficRanges = map[string]int{"15m": 900, "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}

func trafficRange(r *http.Request) int {
	if v, ok := trafficRanges[r.URL.Query().Get("range")]; ok {
		return v
	}
	return 86400
}

// trafficSource selects lookups, site names and web hosts with the device
// address (ip), the name asked for (dom) and the time.
func trafficSource(secs int, ips ...string) string {
	where := ""
	if len(ips) > 0 {
		q := make([]string, len(ips))
		for i, ip := range ips {
			q[i] = sqlQuote(ip)
		}
		where = " AND fields['src_ip'] IN (" + strings.Join(q, ",") + ")"
	}
	return fmt.Sprintf(`SELECT fields['src_ip'] AS ip,
		trimRight(lower(multiIf(fields['dns_query'] != '', fields['dns_query'], fields['tls_sni'] != '', fields['tls_sni'], fields['http_host'])), '.') AS dom,
		_time AS t, sourcetype AS st
		FROM events
		WHERE "index" IN ('dns', 'ids') AND sourcetype IN ('dns:query', 'suricata:dns', 'suricata:tls', 'suricata:http')
		  AND _time > now64(3) - INTERVAL %d SECOND AND fields['src_ip'] != ''%s`, secs, where)
}

func sqlQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

const isoTime = `formatDateTime(%s, '%%Y-%%m-%%dT%%H:%%i:%%SZ')`

type deviceName struct {
	Name, Vendor, MAC string
	Known             bool
}

// deviceNames maps addresses to the names people gave devices, their host
// names or makers, and marks this computer's own addresses.
func (s *Server) deviceNames(ctx context.Context) map[string]deviceName {
	out := map[string]deviceName{}
	if assets, err := s.Store.ListAssets(ctx); err == nil {
		for _, a := range assets {
			n := firstNonEmpty(a.Label, a.Hostname)
			out[a.IP] = deviceName{Name: n, Vendor: a.Vendor, MAC: a.MAC, Known: true}
		}
	}
	host, _ := os.Hostname()
	self := deviceName{Name: "This computer (" + host + ")", Known: true}
	out["127.0.0.1"], out["::1"] = self, self
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				d := out[p.Addr().String()]
				d.Name, d.Known = self.Name, true
				out[p.Addr().String()] = d
			}
		}
	}
	return out
}

// selfAddrs returns this computer's main home-network address and all its
// own addresses, so its lookups show as one device.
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
	IP         string           `json:"ip"`
	Name       string           `json:"name"`
	Vendor     string           `json:"vendor,omitempty"`
	MAC        string           `json:"mac,omitempty"`
	Known      bool             `json:"known"`
	Lookups    int64            `json:"lookups"`
	Sites      int              `json:"sites"`
	Last       string           `json:"last"`
	Threats    int              `json:"threats"`
	Services   []svcCount       `json:"services"`
	Categories map[string]int64 `json:"categories"`
}

func (s *Server) handleTrafficDevices(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	secs := trafficRange(r)
	sql := fmt.Sprintf(`SELECT ip, dom, count(), `+isoTime+` FROM (%s) WHERE dom != '' GROUP BY ip, dom ORDER BY count() DESC LIMIT 100000`, "max(t)", trafficSource(secs))
	res, err := s.Store.Query(ctx, sql)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	names := s.deviceNames(ctx)
	selfIP, self := selfAddrs()
	devs := map[string]*trafficDevice{}
	svcs := map[string]map[string]*svcCount{}
	allSvc := map[string]*svcCount{}
	var doms []string
	seen := map[string]bool{}
	type row struct {
		ip, dom string
		n       int64
	}
	var rows []row
	for _, x := range res.Rows {
		ip, dom, last := fmt.Sprint(x[0]), fmt.Sprint(x[1]), fmt.Sprint(x[3])
		if self[ip] {
			ip = selfIP
		}
		n := toInt64(x[2])
		rows = append(rows, row{ip, dom, n})
		if !seen[dom] {
			seen[dom] = true
			doms = append(doms, dom)
		}
		d := devs[ip]
		if d == nil {
			nm := names[ip]
			d = &trafficDevice{IP: ip, Name: firstNonEmpty(nm.Name, nm.Vendor, ip), Vendor: nm.Vendor, MAC: nm.MAC, Known: nm.Known, Categories: map[string]int64{}}
			devs[ip], svcs[ip] = d, map[string]*svcCount{}
		}
		d.Lookups += n
		if last > d.Last {
			d.Last = last
		}
		sv := netdns.Classify(dom)
		if sv.Category == "Local" {
			continue
		}
		d.Sites++
		d.Categories[sv.Category] += n
		c := svcs[ip][sv.Name]
		if c == nil {
			c = &svcCount{Name: sv.Name, Category: sv.Category}
			svcs[ip][sv.Name] = c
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
			devs[x.ip].Threats++
		}
	}
	out := make([]*trafficDevice, 0, len(devs))
	var total int64
	for ip, d := range devs {
		d.Services = topSvc(svcs[ip], 8)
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
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "not an address")
		return
	}
	secs := trafficRange(r)
	ips := []string{ip.String()}
	if selfIP, self := selfAddrs(); ip.String() == selfIP {
		ips = ips[:0]
		for a := range self {
			ips = append(ips, a)
		}
	}
	src := trafficSource(secs, ips...)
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
	nm := s.deviceNames(ctx)[ip.String()]
	writeJSON(w, http.StatusOK, map[string]any{"ip": ip.String(), "name": firstNonEmpty(nm.Name, nm.Vendor, ip.String()), "vendor": nm.Vendor, "mac": nm.MAC,
		"domains": doms, "services": topSvc(svc, 100), "activity": hours, "bucket_s": bucket})
}

func (s *Server) handleTrafficRecent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip := ""
	if v := r.URL.Query().Get("ip"); v != "" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "not an address")
			return
		}
		ip = a.String()
	}
	var ips []string
	selfIP, self := selfAddrs()
	if ip == selfIP {
		for a := range self {
			ips = append(ips, a)
		}
	} else if ip != "" {
		ips = []string{ip}
	}
	res, err := s.Store.Query(ctx, fmt.Sprintf(`SELECT `+isoTime+`, ip, dom, st FROM (%s) WHERE dom != '' ORDER BY t DESC LIMIT 80`, "t", trafficSource(3600, ips...)))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	names := s.deviceNames(ctx)
	out := make([]map[string]any, 0, len(res.Rows))
	for _, x := range res.Rows {
		d, a := fmt.Sprint(x[2]), fmt.Sprint(x[1])
		sv := netdns.Classify(d)
		nm := names[a]
		out = append(out, map[string]any{"time": fmt.Sprint(x[0]), "ip": a, "device": firstNonEmpty(nm.Name, nm.Vendor, a), "domain": d, "service": sv.Name, "category": sv.Category, "source": fmt.Sprint(x[3])})
	}
	writeJSON(w, http.StatusOK, map[string]any{"recent": out})
}

func (s *Server) handleTrafficStatus(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"ids": os.Getenv("DARU_IDS") != "0"}
	if _, err := os.Stat(firstNonEmpty(os.Getenv("DARU_IDS_EVE"), "/var/log/suricata/eve.json")); err != nil { // #nosec G703 -- path is Daru's own settings file or a configured file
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
	// This computer's home-network addresses and the firewall zone, for the
	// setup steps.
	var lan []map[string]string
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
				continue
			}
			zone := ""
			if b, err := exec.CommandContext(r.Context(), "firewall-cmd", "--get-zone-of-interface="+i.Name).Output(); err == nil { // #nosec G204 -- fixed program; the interface name comes from the system
				zone = strings.TrimSpace(string(b))
			}
			lan = append(lan, map[string]string{"iface": i.Name, "ip": p.Addr().String(), "zone": zone})
		}
	}
	out["lan"] = lan
	if port != "53" {
		zone := ""
		if len(lan) > 0 {
			zone = lan[0]["zone"]
		}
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
