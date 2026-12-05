package api

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/TYFSADIK/daru/internal/notify"
	"github.com/TYFSADIK/daru/internal/recon"
)

func TestAssetControlNeedsPowerRole(t *testing.T) {
	f := newFakeCH()
	f.addUser("viewer", "user", "*", "tok-viewer")
	h := newTestServer(t, f, nil)
	rr := doJSON(h, http.MethodPut, "/api/assets/192.168.1.5", "tok-viewer", map[string]any{"label": "TV", "trusted": true})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("user role must not rename devices, got %d", rr.Code)
	}
}

func TestAssetControlRejectsBadIP(t *testing.T) {
	f := newFakeCH()
	f.addUser("pw", "power", "*", "tok-pw")
	h := newTestServer(t, f, nil)
	rr := doJSON(h, http.MethodPut, "/api/assets/not-an-ip", "tok-pw", map[string]any{"label": "x"})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("want 400 for a bad address, got %d", rr.Code)
	}
}

func TestAllowlistAdminOnlyAndValidated(t *testing.T) {
	f := newFakeCH()
	f.addUser("pw", "power", "*", "tok-pw")
	f.addUser("boss", "admin", "*", "tok-admin")
	h := newTestServer(t, f, nil)
	t.Cleanup(func() { recon.SetExternalAllowlist(nil) })
	if rr := doJSON(h, http.MethodPut, "/api/admin/allowlist", "tok-pw", map[string]any{"entries": []string{"example.com"}}); rr.Code != http.StatusForbidden {
		t.Fatalf("power user must not edit the allowlist, got %d", rr.Code)
	}
	for _, bad := range []string{"10.0.0.0/8", "0.0.0.0/0", "rm -rf", "nodots"} {
		rr := doJSON(h, http.MethodPut, "/api/admin/allowlist", "tok-admin", map[string]any{"entries": []string{bad}})
		if rr.Code != http.StatusBadRequest {
			t.Errorf("entry %q should be refused, got %d", bad, rr.Code)
		}
	}
	rr := doJSON(h, http.MethodPut, "/api/admin/allowlist", "tok-admin", map[string]any{"entries": []string{"scanme.example.com", "203.0.113.0/24"}})
	if rr.Code != http.StatusOK {
		t.Fatalf("valid entries refused: %d %s", rr.Code, rr.Body.String())
	}
}

func TestNotifyHidesSecretsAndNeedsAdmin(t *testing.T) {
	f := newFakeCH()
	f.addUser("pw", "power", "*", "tok-pw")
	f.addUser("boss", "admin", "*", "tok-admin")
	var srv *Server
	h := newTestServer(t, f, func(s *Server) {
		s.Notify = notify.New(s.Store, slog.New(slog.NewTextHandler(io.Discard, nil)))
		srv = s
	})
	if rr := doJSON(h, http.MethodGet, "/api/admin/notify", "tok-pw", nil); rr.Code != http.StatusForbidden {
		t.Fatalf("power user must not read notification settings, got %d", rr.Code)
	}
	rr := doJSON(h, http.MethodPut, "/api/admin/notify", "tok-admin", map[string]any{
		"enabled": true, "telegram_token": "123:SECRET", "telegram_chat_id": "42", "min_severity": "high"})
	if rr.Code != http.StatusOK {
		t.Fatalf("save failed: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "SECRET") {
		t.Fatalf("secret echoed back: %s", rr.Body.String())
	}
	if got := srv.Notify.Config(t.Context()).TelegramToken; got != "123:SECRET" {
		t.Fatalf("secret not kept: %q", got)
	}
	// Saving the mask back keeps the stored secret.
	rr = doJSON(h, http.MethodPut, "/api/admin/notify", "tok-admin", map[string]any{
		"enabled": true, "telegram_token": notify.Mask, "telegram_chat_id": "42"})
	if rr.Code != http.StatusOK || srv.Notify.Config(t.Context()).TelegramToken != "123:SECRET" {
		t.Fatalf("mask overwrote the secret: %d", rr.Code)
	}
	if rr := doJSON(h, http.MethodPut, "/api/admin/notify", "tok-admin", map[string]any{"min_severity": "loud"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("bad severity accepted: %d", rr.Code)
	}
}

func TestStopUnknownScan(t *testing.T) {
	f := newFakeCH()
	f.addUser("pw", "power", "*", "tok-pw")
	h := newTestServer(t, f, nil)
	if rr := doJSON(h, http.MethodPost, "/api/recon/scans/nope/stop", "tok-pw", map[string]any{}); rr.Code != http.StatusNotFound {
		t.Fatalf("want 404, got %d", rr.Code)
	}
}

func TestWorldViewFramingHeaders(t *testing.T) {
	f := newFakeCH()
	h := newTestServer(t, f, func(s *Server) { s.WorldViewURL = "http://127.0.0.1:4173/" })
	rr := doJSON(h, http.MethodGet, "/", "", nil)
	csp := rr.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src http://127.0.0.1:4173 http://localhost:4173") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("unexpected CSP: %s", csp)
	}
	h2 := newTestServer(t, newFakeCH(), nil)
	if csp := doJSON(h2, http.MethodGet, "/", "", nil).Header().Get("Content-Security-Policy"); strings.Contains(csp, "frame-src") {
		t.Fatalf("frame-src must be absent without a world view: %s", csp)
	}
}

func TestAllowListenerRefusesOtherNetworks(t *testing.T) {
	_, home, _ := net.ParseCIDR("192.168.2.0/24")
	if !allowedIP(net.ParseIP("192.168.2.40"), []*net.IPNet{home}) {
		t.Fatal("home address refused")
	}
	if allowedIP(net.ParseIP("10.20.96.5"), []*net.IPNet{home}) {
		t.Fatal("other network allowed")
	}
}
