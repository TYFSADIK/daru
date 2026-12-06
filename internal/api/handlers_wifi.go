package api

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/recon"
	"github.com/TYFSADIK/daru/internal/wifi"
)

// registerWifi wires the Wi-Fi analysis routes. Reading is power-and-up;
// everything that changes the radio, captures, attacks or cracks is admin-only.
// All of /api/wifi is person-only (see personOnly), so the agents' account can
// never drive the radio, and every action is audited.
func (s *Server) registerWifi(mux *http.ServeMux) {
	g := func(p string, h http.HandlerFunc) { mux.HandleFunc("GET /api/wifi"+p, s.authed(auth.RolePower, h)) }
	a := func(method, p string, h http.HandlerFunc) {
		mux.HandleFunc(method+" /api/wifi"+p, s.authed(auth.RoleAdmin, h))
	}
	g("", s.handleWifiStatus)
	g("/scan/{id}", s.handleWifiScanResult)
	g("/jobs", s.handleWifiJobs)
	g("/jobs/{id}", s.handleWifiJob)
	g("/captures/{name}/download", s.handleWifiDownload)
	g("/install", s.handleWifiInstall)
	g("/radio", s.handleWifiRadioState)

	a("POST", "/monitor/start", s.handleWifiMonitorStart)
	a("POST", "/monitor/stop", s.handleWifiMonitorStop)
	a("POST", "/channel", s.handleWifiChannel)
	a("POST", "/mac", s.handleWifiMAC)
	a("POST", "/scan", s.handleWifiScan)
	a("POST", "/capture", s.handleWifiCapture)
	a("POST", "/pmkid", s.handleWifiPMKID)
	a("POST", "/captures/{name}/inspect", s.handleWifiInspect)
	a("POST", "/captures/{name}/convert", s.handleWifiConvert)
	a("DELETE", "/captures/{name}", s.handleWifiDeleteCapture)
	a("POST", "/wordlists", s.handleWifiUpload)
	a("DELETE", "/wordlists/{name}", s.handleWifiDeleteWordlist)
	a("POST", "/crunch", s.handleWifiCrunch)
	a("POST", "/crack", s.handleWifiCrack)
	a("POST", "/deauth", s.handleWifiDeauth)
	a("POST", "/wps/scan", s.handleWifiWashScan)
	a("POST", "/wps", s.handleWifiWPS)
	a("POST", "/beacon", s.handleWifiBeacon)
	a("POST", "/framework", s.handleWifiFramework)
	a("POST", "/resilience", s.handleWifiResilience)
	a("POST", "/radio", s.handleWifiRadio)
	a("POST", "/detect", s.handleWifiDetect)
	a("POST", "/jobs/{id}/cancel", s.handleWifiCancel)
}

// wf checks the Wi-Fi manager is present.
func (s *Server) wf(w http.ResponseWriter) bool {
	if s.Wifi == nil {
		writeError(w, http.StatusServiceUnavailable, "Wi-Fi analysis is off on this server")
		return false
	}
	return true
}

func (s *Server) actor(r *http.Request) string {
	if sess := sessionFrom(r.Context()); sess != nil {
		return sess.Username
	}
	return ""
}

func (s *Server) handleWifiStatus(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	adapters := wifi.Adapters(r.Context())
	if adapters == nil {
		adapters = []wifi.Adapter{}
	}
	caps := wifi.Captures()
	if caps == nil {
		caps = []wifi.Capture{}
	}
	wls := wifi.Wordlists()
	if wls == nil {
		wls = []wifi.Wordlist{}
	}
	jobs := s.Wifi.List()
	if jobs == nil {
		jobs = []*wifi.Job{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"adapters":     adapters,
		"monitor":      s.Wifi.MonitorIface(),
		"tools":        wifi.Status(),
		"groups":       wifi.Groups(),
		"captures":     caps,
		"wordlists":    wls,
		"jobs":         jobs,
		"captures_dir": wifi.CapturesDir(),
	})
}

type wifiReq struct {
	Iface      string `json:"iface"`
	BSSID      string `json:"bssid"`
	Client     string `json:"client"`
	Channel    int    `json:"channel"`
	Band       string `json:"band"`
	ESSID      string `json:"essid"`
	Count      int    `json:"count"`
	Engine     string `json:"engine"`
	Tool       string `json:"tool"`
	ID         string `json:"id"`
	Capture    string `json:"capture"`
	Wordlist   string `json:"wordlist"`
	Mode       string `json:"mode"`
	MAC        string `json:"mac"`
	Min        int    `json:"min"`
	Max        int    `json:"max"`
	Charset    string `json:"charset"`
	Name       string `json:"name"`
	Pixie      bool   `json:"pixie"`
	Authorized bool   `json:"authorized"`
	Rounds     int    `json:"rounds"`
	Block      bool   `json:"block"`
}

func (s *Server) readWifi(w http.ResponseWriter, r *http.Request) (wifiReq, bool) {
	var req wifiReq
	if err := readJSON(r, &req, 1<<16); err != nil && err != io.EOF {
		writeError(w, http.StatusBadRequest, "could not read the request: "+err.Error())
		return req, false
	}
	return req, true
}

// gate enforces the authorization confirmation for active/offensive operations.
func (s *Server) gate(w http.ResponseWriter, req wifiReq) bool {
	if !req.Authorized {
		writeError(w, http.StatusForbidden, "confirm that you own this network or are authorized to test it")
		return false
	}
	return true
}

func (s *Server) handleWifiMonitorStart(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	out, err := s.Wifi.StartMonitor(r.Context(), req.Iface)
	s.audit(r, "wifi.monitor_start", s.actor(r), "iface", req.Iface, "ok", err == nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "log": out})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}

func (s *Server) handleWifiMonitorStop(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	out, err := s.Wifi.StopMonitor(r.Context(), req.Iface)
	s.audit(r, "wifi.monitor_stop", s.actor(r), "iface", req.Iface)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}

func (s *Server) handleWifiChannel(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	out, err := s.Wifi.SetChannel(r.Context(), req.Iface, req.Channel)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}

func (s *Server) handleWifiMAC(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	out, err := s.Wifi.SetMAC(r.Context(), req.Iface, req.Mode, req.MAC)
	s.audit(r, "wifi.mac_change", s.actor(r), "iface", req.Iface, "mode", req.Mode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}

// job runs a manager call that returns a *wifi.Job, audits it and replies.
func (s *Server) job(w http.ResponseWriter, r *http.Request, event string, j *wifi.Job, err error, fields ...any) {
	all := append([]any{"ok", err == nil}, fields...)
	s.audit(r, event, s.actor(r), all...)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": j.ID})
}

func (s *Server) handleWifiScan(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	j, err := s.Wifi.StartScan(r.Context(), req.Iface, req.Channel, req.Band)
	s.job(w, r, "wifi.scan", j, err, "iface", req.Iface)
}

func (s *Server) handleWifiScanResult(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	res, ok := s.Wifi.ScanResult(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such scan")
		return
	}
	j, _ := s.Wifi.Get(r.PathValue("id"))
	running := j != nil && j.Running
	resp := map[string]any{
		"result":  enrichScan(res),
		"running": running,
		"stats":   scanStats(res),
	}
	if j != nil {
		resp["elapsed_ms"] = scanElapsed(j).Milliseconds()
	}
	writeJSON(w, http.StatusOK, resp)
}

// scanElapsed is how long a scan job has been (or was) running.
func scanElapsed(j *wifi.Job) time.Duration {
	end := j.Finished
	if j.Running || end.IsZero() {
		end = time.Now()
	}
	if j.Started.IsZero() {
		return 0
	}
	return end.Sub(j.Started)
}

// wifiBand names the band a 802.11 channel sits in, for display.
func wifiBand(ch int) string {
	switch {
	case ch <= 0:
		return ""
	case ch <= 14:
		return "2.4 GHz"
	case ch <= 177:
		return "5 GHz"
	default:
		return "6 GHz"
	}
}

// security classifies an AP's encryption into a word the UI colours:
// "open" and "wep" are insecure, "wpa"/"wpa2"/"wpa3" increasingly safe.
func securityClass(privacy, auth string) string {
	p := strings.ToUpper(privacy + " " + auth)
	switch {
	case strings.Contains(p, "WPA3"):
		return "wpa3"
	case strings.Contains(p, "WPA2"):
		return "wpa2"
	case strings.Contains(p, "WPA"):
		return "wpa"
	case strings.Contains(p, "WEP"):
		return "wep"
	case strings.TrimSpace(privacy) == "" || strings.Contains(p, "OPN") || strings.Contains(p, "OPEN"):
		return "open"
	default:
		return "wpa2"
	}
}

// enrichScan adds the manufacturer (from the MAC prefix), the band and a
// security class to every access point and client, so the page can show
// them without the client guessing. The underlying scan structs are left
// untouched; this builds plain maps for the response.
func enrichScan(res wifi.ScanResult) map[string]any {
	aps := make([]map[string]any, 0, len(res.APs))
	for _, ap := range res.APs {
		aps = append(aps, map[string]any{
			"bssid": ap.BSSID, "essid": ap.ESSID, "channel": ap.Channel,
			"power": ap.Power, "privacy": ap.Privacy, "cipher": ap.Cipher,
			"auth": ap.Auth, "beacons": ap.Beacons, "data": ap.Data,
			"clients": ap.Clients, "first_seen": ap.FirstSeen, "last_seen": ap.LastSeen,
			"vendor": recon.VendorForMAC(ap.BSSID), "band": wifiBand(ap.Channel),
			"security": securityClass(ap.Privacy, ap.Auth),
		})
	}
	clients := make([]map[string]any, 0, len(res.Clients))
	for _, c := range res.Clients {
		clients = append(clients, map[string]any{
			"mac": c.MAC, "bssid": c.BSSID, "power": c.Power, "packets": c.Packets,
			"probes": c.Probes, "first_seen": c.FirstSeen, "last_seen": c.LastSeen,
			"vendor": recon.VendorForMAC(c.MAC),
		})
	}
	return map[string]any{"aps": aps, "clients": clients}
}

// scanStats summarises a scan for the headline tiles.
func scanStats(res wifi.ScanResult) map[string]any {
	var open, wep, b24, b5, b6, strongest int
	strongest = -200
	bySec := map[string]int{}
	for _, ap := range res.APs {
		sc := securityClass(ap.Privacy, ap.Auth)
		bySec[sc]++
		switch sc {
		case "open":
			open++
		case "wep":
			wep++
		}
		switch wifiBand(ap.Channel) {
		case "2.4 GHz":
			b24++
		case "5 GHz":
			b5++
		case "6 GHz":
			b6++
		}
		if ap.Power > strongest {
			strongest = ap.Power
		}
	}
	if len(res.APs) == 0 {
		strongest = 0
	}
	return map[string]any{
		"aps": len(res.APs), "clients": len(res.Clients),
		"open": open, "wep": wep, "insecure": open + wep,
		"band_24": b24, "band_5": b5, "band_6": b6,
		"strongest": strongest, "by_security": bySec,
	}
}

func (s *Server) handleWifiCapture(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	j, err := s.Wifi.StartHandshakeCapture(r.Context(), req.Iface, req.BSSID, req.Channel, req.ESSID)
	s.job(w, r, "wifi.capture", j, err, "iface", req.Iface, "bssid", req.BSSID)
}

func (s *Server) handleWifiPMKID(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	if !s.gate(w, req) {
		return
	}
	j, err := s.Wifi.StartPMKID(r.Context(), req.Iface)
	s.job(w, r, "wifi.pmkid", j, err, "iface", req.Iface)
}

func (s *Server) handleWifiInspect(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	c, err := wifi.Inspect(r.Context(), r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleWifiConvert(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	out, err := s.Wifi.Convert(r.Context(), r.PathValue("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}

func (s *Server) handleWifiDownload(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	p, ok := wifi.CapturePath(r.PathValue("name"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such capture")
		return
	}
	s.audit(r, "wifi.download", s.actor(r), "file", filepath.Base(p))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+filepath.Base(p)+"\"")
	f, err := os.Open(p) // #nosec G304 -- path came from CapturePath, which validates it is a plain file in the captures folder
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not open the file")
		return
	}
	defer f.Close()
	_, _ = io.Copy(w, f)
}

func (s *Server) handleWifiDeleteCapture(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	p, ok := wifi.CapturePath(r.PathValue("name"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such capture")
		return
	}
	if err := os.Remove(p); err != nil {
		writeError(w, http.StatusInternalServerError, "could not delete the file")
		return
	}
	s.audit(r, "wifi.delete_capture", s.actor(r), "file", filepath.Base(p))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWifiUpload(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "could not read the upload")
		return
	}
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "no file")
		return
	}
	defer file.Close()
	name := filepath.Base(hdr.Filename)
	if name == "" || name == "." || strings.ContainsAny(name, "/\\") {
		writeError(w, http.StatusBadRequest, "bad file name")
		return
	}
	dst := filepath.Join(wifi.WordlistsDir(), name)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- name is a sanitized base name in Daru's wordlist folder
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not save the file")
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, io.LimitReader(file, 1<<30)); err != nil {
		writeError(w, http.StatusInternalServerError, "could not write the file")
		return
	}
	s.audit(r, "wifi.wordlist_upload", s.actor(r), "name", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWifiDeleteWordlist(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	name := filepath.Base(r.PathValue("name"))
	if name == "" || strings.ContainsAny(name, "/\\") {
		writeError(w, http.StatusBadRequest, "bad name")
		return
	}
	p := filepath.Join(wifi.WordlistsDir(), name)
	if err := os.Remove(p); err != nil {
		writeError(w, http.StatusNotFound, "no such wordlist")
		return
	}
	s.audit(r, "wifi.wordlist_delete", s.actor(r), "name", name)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWifiCrunch(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	out, err := s.Wifi.Crunch(r.Context(), req.Min, req.Max, req.Charset, req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out})
}

func (s *Server) handleWifiCrack(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	j, err := s.Wifi.StartCrack(r.Context(), req.Engine, req.Capture, req.Wordlist, req.ESSID, req.BSSID)
	s.job(w, r, "wifi.crack", j, err, "engine", req.Engine, "capture", req.Capture)
}

func (s *Server) handleWifiDeauth(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	if !s.gate(w, req) {
		return
	}
	j, err := s.Wifi.Deauth(r.Context(), req.Iface, req.BSSID, req.Client, req.Count, req.Engine)
	s.job(w, r, "wifi.deauth", j, err, "bssid", req.BSSID, "engine", req.Engine)
}

func (s *Server) handleWifiWashScan(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	j, err := s.Wifi.StartWashScan(r.Context(), req.Iface)
	s.job(w, r, "wifi.wash", j, err, "iface", req.Iface)
}

func (s *Server) handleWifiWPS(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	if !s.gate(w, req) {
		return
	}
	j, err := s.Wifi.StartWPS(r.Context(), req.Iface, req.BSSID, req.Channel, req.Tool, req.Pixie)
	s.job(w, r, "wifi.wps", j, err, "bssid", req.BSSID, "tool", req.Tool)
}

func (s *Server) handleWifiBeacon(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	if !s.gate(w, req) {
		return
	}
	j, err := s.Wifi.StartBeaconFlood(r.Context(), req.Iface)
	s.job(w, r, "wifi.beacon", j, err, "iface", req.Iface)
}

func (s *Server) handleWifiFramework(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	if t, known := wifi.ToolByID(req.ID); known && t.Offensive && !req.Authorized {
		writeError(w, http.StatusForbidden, "confirm that you own this network or are authorized to test it")
		return
	}
	j, err := s.Wifi.StartFramework(r.Context(), req.ID, req.Iface)
	s.job(w, r, "wifi.framework", j, err, "tool", req.ID)
}

// handleWifiResilience runs a short, bounded deauth burst against a network the
// operator confirms they own, to measure how fast its clients recover.
func (s *Server) handleWifiResilience(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	if !s.gate(w, req) {
		return
	}
	j, err := s.Wifi.StartResilienceTest(r.Context(), req.Iface, req.BSSID, req.Client, req.Rounds, req.Engine)
	s.job(w, r, "wifi.resilience", j, err, "bssid", req.BSSID, "rounds", req.Rounds, "engine", req.Engine)
}

// handleWifiRadioState reports this host's Wi-Fi radios and whether each is
// blocked (read-only; power role and up).
func (s *Server) handleWifiRadioState(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	radios, err := s.Wifi.Radios(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	if radios == nil {
		radios = []wifi.Radio{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"radios": radios})
}

// handleWifiRadio is the kill switch: it turns this host's Wi-Fi radios off or
// on. It can only affect radios on this machine, so no authorization gate is
// needed, but it is admin-only and audited, and it warns the caller that
// blocking may cut their own connection if they are on Wi-Fi.
func (s *Server) handleWifiRadio(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	out, err := s.Wifi.SetRadio(r.Context(), req.Iface, req.Block)
	s.audit(r, "wifi.radio", s.actor(r), "iface", req.Iface, "block", req.Block, "ok", err == nil)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "log": out})
		return
	}
	radios, _ := s.Wifi.Radios(r.Context())
	if radios == nil {
		radios = []wifi.Radio{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "log": out, "radios": radios})
}

// handleWifiDetect starts the passive jamming / deauth-flood detector on a
// monitor interface. It listens only, so no authorization gate is needed.
func (s *Server) handleWifiDetect(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	req, ok := s.readWifi(w, r)
	if !ok {
		return
	}
	j, err := s.Wifi.StartDeauthWatch(r.Context(), req.Iface, req.Channel)
	s.job(w, r, "wifi.detect", j, err, "iface", req.Iface, "channel", req.Channel)
}

func (s *Server) handleWifiJobs(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.Wifi.List()})
}

func (s *Server) handleWifiJob(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	j, ok := s.Wifi.Get(r.PathValue("id"))
	if !ok {
		writeError(w, http.StatusNotFound, "no such job")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": j, "lines": j.Lines()})
}

func (s *Server) handleWifiCancel(w http.ResponseWriter, r *http.Request) {
	if !s.wf(w) {
		return
	}
	if !s.Wifi.Cancel(r.PathValue("id")) {
		writeError(w, http.StatusNotFound, "no such job")
		return
	}
	s.audit(r, "wifi.cancel", s.actor(r), "job", r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleWifiInstall(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"script": wifi.InstallScript()})
}
