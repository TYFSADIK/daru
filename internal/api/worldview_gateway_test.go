package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// fakeGlobe stands in for God's Eye View: it records the request headers
// and answers with the framing headers the real dev server sends.
type fakeGlobe struct {
	last http.Header
	host string
}

func (g *fakeGlobe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.last = r.Header.Clone()
	g.host = r.Host
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	if strings.HasPrefix(r.URL.Path, "/node_modules/.vite/deps/") {
		w.Header().Set("Cache-Control", "max-age=31536000,immutable")
	}
	_, _ = w.Write([]byte("globe " + r.URL.RequestURI()))
}

func gatewayServer(t *testing.T) (http.Handler, *fakeCH, *fakeGlobe, string) {
	t.Helper()
	g := &fakeGlobe{}
	up := httptest.NewServer(g)
	t.Cleanup(up.Close)
	f := newFakeCH()
	f.addUser("alice", "user", "", "tok-alice")
	h := newTestServer(t, f, func(s *Server) {
		s.WorldViewURL = up.URL + "/"
		s.WorldViewHost = "globe.example.org"
	})
	return h, f, g, strings.TrimPrefix(up.URL, "http://")
}

func gatewayGet(h http.Handler, path, cookie string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://globe.example.org"+path, nil)
	req.RemoteAddr = "127.0.0.1:5555"
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: gevCookie, Value: cookie})
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func issueTicket(t *testing.T, h http.Handler) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://daru.example.org/api/worldview/ticket", strings.NewReader("{}"))
	req.RemoteAddr = "127.0.0.1:5555"
	req.Header.Set("Authorization", "Bearer tok-alice")
	req.Header.Set("Origin", "https://daru.example.org")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ticket: %d %s", rec.Code, rec.Body.String())
	}
	var out struct{ URL, Origin string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Origin != "https://globe.example.org" {
		t.Fatalf("origin %q", out.Origin)
	}
	u, err := url.Parse(out.URL)
	if err != nil || u.Path != gevEnterPath {
		t.Fatalf("ticket url %q", out.URL)
	}
	return u.RequestURI()
}

func enter(t *testing.T, h http.Handler, path string) string {
	t.Helper()
	rec := gatewayGet(h, path, "", nil)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/?embed=1" {
		t.Fatalf("enter: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == gevCookie && c.Value != "" {
			if !c.HttpOnly || !c.Secure {
				t.Fatalf("cookie flags: %+v", c)
			}
			return c.Value
		}
	}
	t.Fatal("no gateway cookie")
	return ""
}

func TestWorldViewGatewayFlow(t *testing.T) {
	h, f, g, upHost := gatewayServer(t)

	// No cookie: the globe is not reachable.
	if rec := gatewayGet(h, "/", "", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous: %d", rec.Code)
	}
	if rec := gatewayGet(h, "/", "forged", nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged cookie: %d", rec.Code)
	}
	// The ticket endpoint needs a Daru session.
	if rec := doJSON(h, http.MethodPost, "/api/worldview/ticket", "", map[string]any{}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("ticket without session: %d", rec.Code)
	}

	path := issueTicket(t, h)
	cookie := enter(t, h, path)
	// A ticket works once.
	if rec := gatewayGet(h, path, "", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("ticket reuse: %d", rec.Code)
	}

	// The embed document is proxied and may be framed by the Daru page only.
	rec := gatewayGet(h, "/?embed=1", cookie, map[string]string{
		"Cookie":           gevCookie + "=" + cookie + "; daru_session=secret; other=1",
		"Cf-Connecting-Ip": "203.0.113.9",
		"X-Forwarded-For":  "203.0.113.9",
		"Origin":           "https://globe.example.org",
		"Referer":          "https://globe.example.org/",
	})
	if rec.Code != http.StatusOK || rec.Body.String() != "globe /?embed=1" {
		t.Fatalf("proxy: %d %q", rec.Code, rec.Body.String())
	}
	if xfo := rec.Header().Get("X-Frame-Options"); xfo != "" {
		t.Fatalf("X-Frame-Options kept on embed document: %q", xfo)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); csp != "default-src 'self'; frame-ancestors https://daru.example.org" {
		t.Fatalf("csp: %q", csp)
	}
	if g.host != upHost {
		t.Fatalf("globe saw Host %q, want %q", g.host, upHost)
	}
	if c := g.last.Get("Cookie"); c != "other=1" {
		t.Fatalf("Daru cookies reached the globe: %q", c)
	}
	for _, k := range []string{"Cf-Connecting-Ip", "X-Forwarded-For", "Referer"} {
		if g.last.Get(k) != "" {
			t.Fatalf("%s reached the globe", k)
		}
	}
	if o := g.last.Get("Origin"); o != "http://"+upHost {
		t.Fatalf("same-origin Origin not rewritten: %q", o)
	}

	// A same-origin Origin with a port (Daru on a non-default port) is
	// rewritten too.
	gatewayGet(h, "/x", cookie, map[string]string{"Origin": "http://globe.example.org:8088"})
	if o := g.last.Get("Origin"); o != "http://"+upHost {
		t.Fatalf("same-origin Origin with port not rewritten: %q", o)
	}

	// Other documents keep the globe's own framing protection.
	rec = gatewayGet(h, "/", cookie, map[string]string{"Origin": "https://evil.example"})
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("full app became framable")
	}
	if o := g.last.Get("Origin"); o != "https://evil.example" {
		t.Fatalf("foreign Origin rewritten: %q", o)
	}

	// Signing out of Daru ends the globe session at the next recheck.
	old := gevRevalidate
	gevRevalidate = 0
	t.Cleanup(func() { gevRevalidate = old })
	sum := sha256.Sum256([]byte("tok-alice"))
	f.mu.Lock()
	delete(f.tokens, hex.EncodeToString(sum[:]))
	f.mu.Unlock()
	if rec := gatewayGet(h, "/", cookie, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", rec.Code)
	}
}

func TestWorldViewGatewayOffAndCSP(t *testing.T) {
	// Without DARU_WORLDVIEW_HOST the hostname is just Daru, and no tickets.
	f := newFakeCH()
	f.addUser("alice", "user", "", "tok-alice")
	h := newTestServer(t, f, func(s *Server) { s.WorldViewURL = "http://127.0.0.1:4173/" })
	if rec := doJSON(h, http.MethodPost, "/api/worldview/ticket", "tok-alice", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Fatalf("ticket with gateway off: %d", rec.Code)
	}
	// With it, Daru's pages may frame the gateway origin.
	h2, _, _, _ := gatewayServer(t)
	csp := doJSON(h2, http.MethodGet, "/", "", nil).Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "https://globe.example.org") {
		t.Fatalf("frame-src misses the gateway: %s", csp)
	}
}

func TestWorldViewGatewayRevalidatesGlobeFiles(t *testing.T) {
	h, _, _, _ := gatewayServer(t)
	path := issueTicket(t, h)
	rec := gatewayGet(h, path, "", nil)
	if rec.Header().Get("Clear-Site-Data") != `"cache"` {
		t.Fatalf("first entry should clear the old globe files: %q", rec.Header().Get("Clear-Site-Data"))
	}
	var cookie string
	marked := false
	for _, c := range rec.Result().Cookies() {
		switch c.Name {
		case gevCookie:
			cookie = c.Value
		case gevCacheCleared:
			marked = c.Value == "1"
		}
	}
	if cookie == "" || !marked {
		t.Fatalf("cookies: session %q, marker %v", cookie, marked)
	}
	// A browser already cleared once is not cleared again.
	rec = gatewayGet(h, issueTicket(t, h), "", map[string]string{"Cookie": gevCacheCleared + "=1"})
	if rec.Header().Get("Clear-Site-Data") != "" {
		t.Fatal("cache cleared again")
	}
	// Immutable libraries become revalidated ones.
	rec = gatewayGet(h, "/node_modules/.vite/deps/vue.js?v=1", cookie, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "private, no-cache" {
		t.Fatalf("deps: %d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	for in, want := range map[string]string{"": "private, no-cache", "no-cache": "private, no-cache", "no-store": "no-store", "max-age=0, must-revalidate": "private, max-age=0, must-revalidate"} {
		hd := http.Header{}
		if in != "" {
			hd.Set("Cache-Control", in)
		}
		revalidateGlobeFiles(hd)
		if got := hd.Get("Cache-Control"); got != want {
			t.Fatalf("%q -> %q, want %q", in, got, want)
		}
	}
}
