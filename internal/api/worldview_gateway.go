package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The world view gateway serves God's Eye View to browsers that reach Daru
// from another computer, for example through a tunnel. The globe uses root
// paths such as /api/ that clash with Daru's own, so it cannot live under a
// sub-path of Daru. Instead it gets its own hostname (DARU_WORLDVIEW_HOST)
// that points at Daru. Requests for that hostname are proxied to the globe
// only when they carry a gateway cookie, which the World view page obtains
// with a one time ticket tied to the person's Daru session. Logging out of
// Daru ends access to the globe too.

const (
	gevCookie            = "daru_gev"
	gevTicketTTL         = time.Minute
	gevSessionTTL        = 12 * time.Hour
	gevRevalidateDefault = 30 * time.Second
	gevEnterPath         = "/__daru/enter"
	gevMaxOutstanding    = 1000
)

// gevRevalidate is how often a gateway request rechecks the Daru session.
var gevRevalidate = gevRevalidateDefault

type gevTicket struct {
	daruToken string
	parent    string // origin of the Daru page that may frame the globe
	expires   time.Time
}

type gevSession struct {
	daruToken string
	parent    string
	expires   time.Time
	checked   time.Time // last time the Daru session was confirmed valid
}

type worldViewGateway struct {
	mu       sync.Mutex
	tickets  map[string]gevTicket
	sessions map[string]*gevSession
	proxy    *httputil.ReverseProxy
}

// worldViewHost reports whether the request is for the gateway hostname.
func (s *Server) worldViewHost(r *http.Request) bool {
	if s.WorldViewHost == "" || s.gev == nil {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(host, s.WorldViewHost)
}

// initWorldViewGateway prepares the proxy when a gateway hostname is set.
func (s *Server) initWorldViewGateway() {
	if s.WorldViewHost == "" || s.WorldViewURL == "" {
		return
	}
	target, err := url.Parse(s.WorldViewURL)
	if err != nil || target.Host == "" {
		s.Log.Warn("world view gateway off: DARU_WORLDVIEW_URL is not a URL", "url", s.WorldViewURL)
		return
	}
	target.Path, target.RawQuery = "", ""
	g := &worldViewGateway{tickets: map[string]gevTicket{}, sessions: map[string]*gevSession{}}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target) // also sends the globe its own Host, which it expects
			stripDaruCookies(pr.Out)
			vouchForRequest(pr.Out, s.WorldViewHost, target)
		},
		ModifyResponse: func(resp *http.Response) error {
			revalidateGlobeFiles(resp.Header)
			if !isEmbedDocument(resp.Request.URL) {
				return nil
			}
			parent, _ := resp.Request.Context().Value(gevParentKey).(string)
			resp.Header.Del("X-Frame-Options")
			resp.Header.Set("Content-Security-Policy", withFrameAncestors(resp.Header.Get("Content-Security-Policy"), parent))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			s.Log.Warn("world view gateway: globe unreachable", "err", err)
			gevPage(w, http.StatusBadGateway, "The globe is not running on the Daru computer. Start it from Daru's Control center.")
		},
		FlushInterval: -1, // server-sent events from the globe arrive at once
	}
	s.gev = g
}

// revalidateGlobeFiles makes the browser check globe files with the globe
// before reusing them. The globe's development server marks its prebuilt
// libraries (vue, pinia...) immutable for a year, but after a globe update
// a library can keep its address while the code it shares changes, and a
// browser holding the old copy loads two copies of Vue or Pinia and the app
// fails to start. Every file carries an ETag, so a check costs one 304.
// "private" also keeps a CDN such as Cloudflare from replacing the policy
// with its own browser cache time, and from storing the files.
func revalidateGlobeFiles(h http.Header) {
	cc := strings.ToLower(h.Get("Cache-Control"))
	switch {
	case strings.Contains(cc, "no-store"):
	case cc == "" || strings.Contains(cc, "immutable") || (strings.Contains(cc, "max-age=") && !strings.Contains(cc, "max-age=0")):
		h.Set("Cache-Control", "private, no-cache")
	case !strings.Contains(cc, "private"):
		h.Set("Cache-Control", "private, "+h.Get("Cache-Control"))
	}
}

// gevCacheCleared marks a browser whose cached globe files were cleared once,
// for copies stored before revalidateGlobeFiles existed.
const gevCacheCleared = "daru_gev_cc"

type gevCtxKey struct{}

var gevParentKey = gevCtxKey{}

// stripDaruCookies keeps Daru's cookies away from the globe.
func stripDaruCookies(r *http.Request) {
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		switch c.Name {
		case gevCookie, gevCacheCleared, sessionCookie, csrfCookie:
			continue
		}
		r.AddCookie(c)
	}
}

// vouchForRequest makes an authenticated request look like the globe's own
// page talking to it. The globe refuses requests that carry proxy or CDN
// headers, and requests whose Origin is not its own address. Daru has
// already checked the person's session, so those headers are dropped and a
// same-origin Origin (the gateway hostname) becomes the globe's address. A
// foreign Origin is left as it is, so the globe still refuses it.
func vouchForRequest(r *http.Request, gatewayHost string, target *url.URL) {
	for name := range r.Header {
		l := strings.ToLower(name)
		if strings.HasPrefix(l, "cf-") || strings.HasPrefix(l, "x-forwarded-") || l == "forwarded" || l == "via" || l == "x-real-ip" || l == "cdn-loop" {
			r.Header.Del(name)
		}
	}
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err == nil && strings.EqualFold(u.Hostname(), gatewayHost) && (u.Scheme == "https" || u.Scheme == "http") && (u.Path == "" || u.Path == "/") {
			r.Header.Set("Origin", target.Scheme+"://"+target.Host)
		}
	}
	r.Header.Del("Referer")
}

// isEmbedDocument matches the globe's embed-mode document (?embed=1).
func isEmbedDocument(u *url.URL) bool {
	return u.Query().Get("embed") == "1" && (u.Path == "/" || strings.HasSuffix(u.Path, ".html"))
}

// withFrameAncestors replaces the policy's frame-ancestors with the Daru page.
func withFrameAncestors(csp, parent string) string {
	var kept []string
	for _, d := range strings.Split(csp, ";") {
		d = strings.TrimSpace(d)
		if d == "" || strings.HasPrefix(strings.ToLower(d), "frame-ancestors") {
			continue
		}
		kept = append(kept, d)
	}
	if parent == "" {
		parent = "'none'"
	}
	return strings.Join(append(kept, "frame-ancestors "+parent), "; ")
}

func gevPage(w http.ResponseWriter, code int, msg string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(msg + "\n"))
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// requestOrigin is the origin the browser used to reach Daru.
func requestOrigin(r *http.Request) string {
	if o := r.Header.Get("Origin"); o != "" {
		if u, err := url.Parse(o); err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host) && (u.Scheme == "https" || u.Scheme == "http") {
			return u.Scheme + "://" + u.Host
		}
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// handleWorldViewTicket issues a one time ticket that opens the globe on
// the gateway hostname for the current Daru session.
func (s *Server) handleWorldViewTicket(w http.ResponseWriter, r *http.Request) {
	g := s.gev
	if g == nil {
		writeError(w, http.StatusNotFound, "the world view gateway is off (DARU_WORLDVIEW_HOST is empty)")
		return
	}
	sess := sessionFrom(r.Context())
	if sess == nil || sess.Token == "" {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	ticket, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not issue a ticket")
		return
	}
	parent := requestOrigin(r)
	now := time.Now()
	g.mu.Lock()
	for k, v := range g.tickets {
		if now.After(v.expires) {
			delete(g.tickets, k)
		}
	}
	if len(g.tickets) >= gevMaxOutstanding {
		g.mu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too many open globe tickets, try again in a minute")
		return
	}
	g.tickets[ticket] = gevTicket{daruToken: sess.Token, parent: parent, expires: now.Add(gevTicketTTL)}
	g.mu.Unlock()
	scheme := "https"
	if strings.HasPrefix(parent, "http://") {
		scheme = "http"
	}
	origin := scheme + "://" + s.WorldViewHost
	// Both hostnames reach the same listener, so keep a non-default port.
	if _, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
		origin += ":" + port
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"origin": origin,
		"url":    origin + gevEnterPath + "?t=" + ticket,
	})
}

// serveWorldViewGateway handles every request for the gateway hostname.
func (s *Server) serveWorldViewGateway(w http.ResponseWriter, r *http.Request) {
	g := s.gev
	if r.URL.Path == gevEnterPath {
		s.gevEnter(w, r)
		return
	}
	c, err := r.Cookie(gevCookie)
	if err != nil || c.Value == "" {
		gevPage(w, http.StatusUnauthorized, "Open the globe from the World view page in Daru.")
		return
	}
	now := time.Now()
	g.mu.Lock()
	gs := g.sessions[c.Value]
	var token, parent string
	recheck := false
	if gs != nil {
		if now.After(gs.expires) {
			delete(g.sessions, c.Value)
			gs = nil
		} else {
			token, parent = gs.daruToken, gs.parent
			recheck = now.Sub(gs.checked) > gevRevalidate
		}
	}
	g.mu.Unlock()
	if gs == nil {
		gevPage(w, http.StatusUnauthorized, "Your globe session has ended. Open the globe again from the World view page in Daru.")
		return
	}
	if recheck {
		if _, err := s.Auth.Validate(r.Context(), token); err != nil {
			g.mu.Lock()
			delete(g.sessions, c.Value)
			g.mu.Unlock()
			gevPage(w, http.StatusUnauthorized, "You are signed out of Daru. Sign in and open the globe again from the World view page.")
			return
		}
		g.mu.Lock()
		gs.checked = now
		g.mu.Unlock()
	}
	ctx := r.Context()
	if parent != "" {
		ctx = context.WithValue(ctx, gevParentKey, parent)
	}
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// gevEnter trades a ticket for a gateway cookie and opens the globe.
func (s *Server) gevEnter(w http.ResponseWriter, r *http.Request) {
	g := s.gev
	if r.Method != http.MethodGet {
		gevPage(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ticket := r.URL.Query().Get("t")
	now := time.Now()
	g.mu.Lock()
	t, ok := g.tickets[ticket]
	delete(g.tickets, ticket)
	g.mu.Unlock()
	if !ok || now.After(t.expires) {
		gevPage(w, http.StatusForbidden, "This globe link has expired. Open the globe again from the World view page in Daru.")
		return
	}
	if _, err := s.Auth.Validate(r.Context(), t.daruToken); err != nil {
		gevPage(w, http.StatusUnauthorized, "You are signed out of Daru. Sign in and open the globe again.")
		return
	}
	id, err := randomToken()
	if err != nil {
		gevPage(w, http.StatusInternalServerError, "could not start a globe session")
		return
	}
	g.mu.Lock()
	for k, v := range g.sessions {
		if now.After(v.expires) {
			delete(g.sessions, k)
		}
	}
	g.sessions[id] = &gevSession{daruToken: t.daruToken, parent: t.parent, expires: now.Add(gevSessionTTL), checked: now}
	g.mu.Unlock()
	http.SetCookie(w, &http.Cookie{ // #nosec G124 -- Secure follows the scheme of the Daru page
		Name:     gevCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   strings.HasPrefix(t.parent, "https://") || s.secureFor(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(gevSessionTTL.Seconds()),
	})
	if c, err := r.Cookie(gevCacheCleared); err != nil || c.Value != "1" {
		w.Header().Set("Clear-Site-Data", `"cache"`)
		http.SetCookie(w, &http.Cookie{ // #nosec G124 -- a marker, not a credential
			Name:     gevCacheCleared,
			Value:    "1",
			Path:     "/",
			HttpOnly: true,
			Secure:   strings.HasPrefix(t.parent, "https://") || s.secureFor(r),
			SameSite: http.SameSiteLaxMode,
			MaxAge:   365 * 24 * 3600,
		})
	}
	next := "/?embed=1"
	if r.URL.Query().Get("full") == "1" {
		next = "/"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, next, http.StatusSeeOther)
}
