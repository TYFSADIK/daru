package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/collect"
	"github.com/TYFSADIK/daru/internal/notify"
	"github.com/TYFSADIK/daru/internal/recon"
	"github.com/TYFSADIK/daru/internal/store"
)

// registerExtra adds notifications, device control, collection status,
// scan stop, the allowlist editor and the world view settings.
func (s *Server) registerExtra(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/admin/notify", s.authed(auth.RoleAdmin, s.handleGetNotify))
	mux.HandleFunc("PUT /api/admin/notify", s.authed(auth.RoleAdmin, s.handlePutNotify))
	mux.HandleFunc("POST /api/admin/notify/test", s.authed(auth.RoleAdmin, s.handleTestNotify))
	mux.HandleFunc("GET /api/admin/collector", s.authed(auth.RoleAdmin, s.handleCollector))
	mux.HandleFunc("GET /api/admin/allowlist", s.authed(auth.RoleAdmin, s.handleGetAllowlist))
	mux.HandleFunc("PUT /api/admin/allowlist", s.authed(auth.RoleAdmin, s.handlePutAllowlist))
	mux.HandleFunc("PUT /api/assets/{ip}", s.authed(auth.RolePower, s.handleAssetControl))
	mux.HandleFunc("GET /api/assets/changes", s.authed(auth.RoleUser, s.handleAssetChanges))
	mux.HandleFunc("POST /api/recon/scans/{id}/stop", s.authed(auth.RolePower, s.handleStopScan))
	mux.HandleFunc("GET /api/worldview", s.authed(auth.RoleUser, s.handleWorldView))
	mux.HandleFunc("POST /api/worldview/ticket", s.authed(auth.RoleUser, s.handleWorldViewTicket))
	mux.HandleFunc("GET /api/worldview/geo/search", s.authed(auth.RoleUser, s.handleWorldGeoSearch))
	mux.HandleFunc("GET /api/worldview/geo/details", s.authed(auth.RoleUser, s.handleWorldGeoDetails))
}

// --- notifications ---

func (s *Server) handleGetNotify(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		writeError(w, http.StatusServiceUnavailable, "notifications are not available")
		return
	}
	cfg := s.Notify.Config(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg.Masked(), "channels": cfg.Channels(), "history": s.Notify.History()})
}

func (s *Server) handlePutNotify(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		writeError(w, http.StatusServiceUnavailable, "notifications are not available")
		return
	}
	var c notify.Config
	if err := readJSON(r, &c, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c.MergeSecrets(s.Notify.Config(r.Context()))
	if err := c.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Notify.Save(r.Context(), c); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.audit(r, "notify.update", sessionFrom(r.Context()).Username, "enabled", c.Enabled, "channels", strings.Join(c.Channels(), ","))
	writeJSON(w, http.StatusOK, map[string]any{"config": c.Masked(), "channels": c.Channels()})
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request) {
	if s.Notify == nil {
		writeError(w, http.StatusServiceUnavailable, "notifications are not available")
		return
	}
	cfg := s.Notify.Config(r.Context())
	if len(cfg.Channels()) == 0 {
		writeError(w, http.StatusBadRequest, "no channel is set up yet")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := s.Notify.Send(ctx, cfg, "Daru test message", "If you can read this, Daru can reach you here. Sent by "+sessionFrom(r.Context()).Username+".", 3)
	s.audit(r, "notify.test", sessionFrom(r.Context()).Username)
	writeJSON(w, http.StatusOK, map[string]any{"results": res})
}

// DailySummary writes the plain-text daily summary sent by notifications.
func (s *Server) DailySummary(ctx context.Context) (string, string) {
	ov := s.Store.Overview(ctx, store.OverviewOptions{Range: "24h", Window: 24 * time.Hour, Bucket: time.Hour, AllIndexes: true, Admin: true})
	var b strings.Builder
	open, crit, high, newInc := int64(0), 0, 0, int64(0)
	if ov.Notable != nil {
		open, newInc = ov.Notable.Open, ov.Notable.NewInRange
		crit, high = ov.Notable.OpenBySeverity["critical"], ov.Notable.OpenBySeverity["high"]
	}
	fmt.Fprintf(&b, "Last 24 hours on %s\n\n", hostname())
	fmt.Fprintf(&b, "Incidents: %d new, %d still open (%d critical, %d high)\n", newInc, open, crit, high)
	if ov.Recon != nil {
		fmt.Fprintf(&b, "Devices: %d known, %d online, %d new today\n", ov.Recon.Assets, ov.Recon.AssetsUp, ov.Recon.AssetsNew)
		fmt.Fprintf(&b, "Scans run: %d\n", ov.Recon.Scans)
	}
	if ov.Events != nil {
		fmt.Fprintf(&b, "Log events: %d (%d look like errors)\n", ov.Events.Total, ov.Events.ErrorLike)
	}
	if ov.Auth != nil {
		fmt.Fprintf(&b, "Daru sign-ins: %d, failed: %d\n", ov.Auth.Logins, ov.Auth.LoginFailures)
	}
	if ov.Notable != nil && len(ov.Notable.TopRules) > 0 {
		b.WriteString("\nMost common incidents:\n")
		for i, c := range ov.Notable.TopRules {
			if i == 5 {
				break
			}
			fmt.Fprintf(&b, "- %s: %d\n", c.Key, c.Count)
		}
	}
	verdict := "Nothing urgent."
	if crit+high > 0 {
		verdict = "Action needed: open Daru and check the critical and high incidents."
	}
	b.WriteString("\n" + verdict)
	return "Daru daily summary: " + verdict, b.String()
}

func firstNonEmptyStr(v ...string) string {
	for _, x := range v {
		if x != "" {
			return x
		}
	}
	return ""
}

var osHostname = os.Hostname

func hostname() string {
	h, _ := osHostname()
	if h == "" {
		return "this computer"
	}
	return h
}

// --- this computer's logs ---

func (s *Server) handleCollector(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"enabled": s.Collector != nil, "index": collect.Index}
	if s.Collector != nil {
		out["stats"] = s.Collector.Stats()
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if ls, err := collect.Listening(ctx); err == nil {
		out["listening"] = ls
	}
	writeJSON(w, http.StatusOK, out)
}

// --- external allowlist ---

const allowlistSetting = "recon.external_allowlist"

// ApplyAllowlist combines the environment allowlist with the one saved in
// the UI and installs it.
func (s *Server) ApplyAllowlist(ctx context.Context) []string {
	saved, _ := s.Store.GetSetting(ctx, allowlistSetting)
	all := append([]string(nil), s.EnvAllowlist...)
	all = append(all, splitEntries(saved)...)
	recon.SetExternalAllowlist(all)
	return all
}

func splitEntries(s string) []string {
	var out []string
	for _, e := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == ' ' || r == ';' }) {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

func (s *Server) handleGetAllowlist(w http.ResponseWriter, r *http.Request) {
	saved, _ := s.Store.GetSetting(r.Context(), allowlistSetting)
	writeJSON(w, http.StatusOK, map[string]any{"env": s.EnvAllowlist, "saved": splitEntries(saved)})
}

func (s *Server) handlePutAllowlist(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Entries []string `json:"entries"`
	}
	if err := readJSON(r, &body, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var clean []string
	for _, e := range body.Entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if !validAllowEntry(e) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not a host name, IP address or network (CIDR)", e))
			return
		}
		if _, n, err := net.ParseCIDR(e); err == nil {
			if ones, bits := n.Mask.Size(); bits == 32 && ones < 16 || bits == 128 && ones < 48 {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is too wide; use /16 or narrower", e))
				return
			}
		}
		clean = append(clean, e)
	}
	if len(clean) > 200 {
		writeError(w, http.StatusBadRequest, "at most 200 entries")
		return
	}
	if err := s.Store.SetSetting(r.Context(), allowlistSetting, strings.Join(clean, "\n")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	all := s.ApplyAllowlist(r.Context())
	s.audit(r, "recon.allowlist_update", sessionFrom(r.Context()).Username, "entries", strings.Join(clean, ","))
	writeJSON(w, http.StatusOK, map[string]any{"saved": clean, "active": len(all)})
}

func validAllowEntry(e string) bool {
	if net.ParseIP(e) != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(e); err == nil {
		return true
	}
	if len(e) > 253 || !strings.Contains(e, ".") {
		return false
	}
	for _, r := range e {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// --- device control and change history ---

func (s *Server) handleAssetControl(w http.ResponseWriter, r *http.Request) {
	ip := r.PathValue("ip")
	if net.ParseIP(ip) == nil {
		writeError(w, http.StatusBadRequest, "not an IP address")
		return
	}
	var c store.AssetControl
	if err := readJSON(r, &c, 16<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c.Label, c.Notes = strings.TrimSpace(c.Label), strings.TrimSpace(c.Notes)
	if len(c.Label) > 80 || len(c.Notes) > 2000 {
		writeError(w, http.StatusBadRequest, "name is limited to 80 characters and notes to 2000")
		return
	}
	if err := s.Store.SetAssetControl(r.Context(), ip, c); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "asset.update", sessionFrom(r.Context()).Username, "ip", ip, "label", c.Label, "trusted", c.Trusted)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAssetChanges(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	ev, err := s.Store.DeviceChanges(r.Context(), days)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"changes": ev})
}

// --- stopping a scan ---

func (s *Server) handleStopScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sess := sessionFrom(r.Context())
	scans, err := s.Store.ListScans(r.Context(), 1000)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var rec *store.ScanRecord
	for i := range scans {
		if scans[i].ID == id {
			rec = &scans[i]
			break
		}
	}
	if rec == nil {
		writeError(w, http.StatusNotFound, "no such scan")
		return
	}
	if rec.CreatedBy != sess.Username && !roleAtLeast(sess.Role, auth.RoleAdmin) {
		writeError(w, http.StatusForbidden, "only the person who started a scan, or an admin, can stop it")
		return
	}
	v, ok := s.scanCancels.Load(id)
	if !ok {
		// Not running here. On a single server that means the process that
		// ran it is gone (a restart mid-scan), so close the stale record
		// instead of leaving a scan that shows as running and cannot stop.
		if rec.Status == "running" && s.Replicas <= 1 {
			if err := s.Store.CompleteScan(r.Context(), id, "stopped", int(rec.FindingCount), "stopped by a person (Daru had restarted, the tool was no longer running)"); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			s.audit(r, "recon.scan_stop", sess.Username, "scan", id, "connector", rec.Connector, "target", rec.Target, "stale", "true")
			writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
			return
		}
		writeError(w, http.StatusConflict, "this scan is not running on this server")
		return
	}
	s.scanStopped.Store(id, true)
	v.(context.CancelFunc)()
	s.audit(r, "recon.scan_stop", sess.Username, "scan", id, "connector", rec.Connector, "target", rec.Target)
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
}

// sweptNetworks returns the networks a discovery scan covered, so devices
// it did not see can be marked offline. Only full sweeps qualify.
func sweptNetworks(connector, target string) []*net.IPNet {
	switch connector {
	case "deep-scan", "netdiscover", "fping":
	default:
		return nil
	}
	var cidrs []string
	if strings.TrimSpace(target) == "" {
		cidrs = recon.LocalNetworks()
	} else if strings.Contains(target, "/") {
		cidrs = []string{target}
	}
	var out []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			if ones, bits := n.Mask.Size(); bits == 32 && ones >= 16 {
				out = append(out, n)
			}
		}
	}
	return out
}

// --- world view (God's Eye View) ---

func (s *Server) handleWorldView(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"configured": s.WorldViewURL != "", "url": s.WorldViewURL, "gateway": s.gev != nil}
	if s.WorldViewURL != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, s.WorldViewURL, nil)
		resp, err := http.DefaultClient.Do(req)
		out["running"] = err == nil && resp.StatusCode < 500
		if resp != nil {
			_ = resp.Body.Close()
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// worldViewOrigin is the scheme://host:port of the world view, for the CSP.
func worldViewOrigins(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil
	}
	origins := []string{u.Scheme + "://" + u.Host}
	// localhost and 127.0.0.1 are the same server for the person browsing.
	if h := u.Hostname(); h == "127.0.0.1" || h == "localhost" {
		alt := "localhost"
		if h == "localhost" {
			alt = "127.0.0.1"
		}
		origins = append(origins, u.Scheme+"://"+net.JoinHostPort(alt, u.Port()))
	}
	return origins
}

var _ = json.Marshal
