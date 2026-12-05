package api

import (
	"strings"
	"testing"
)

func TestAgentGuard(t *testing.T) {
	f := newFakeCH()
	f.addUser("agents", "admin", "", "agent-token")
	f.addUser("boss", "admin", "", "boss-token")
	h := newTestServer(t, f, nil)
	for _, c := range []struct{ method, path string }{
		{"PUT", "/api/ai"}, {"POST", "/api/ai/switch"}, {"PUT", "/api/agents/settings"}, {"POST", "/api/agents/conversations"},
		{"POST", "/api/agents/stop-all"}, {"PUT", "/api/admin/allowlist"}, {"POST", "/api/admin/users"},
		{"POST", "/api/admin/users/boss/password"}, {"PUT", "/api/control/daru-settings"}, {"POST", "/api/ai/chat"}, {"POST", "/api/traffic/allow-phone"},
		{"POST", "/api/wifi/scan"}, {"POST", "/api/wifi/monitor/start"}, {"POST", "/api/wifi/deauth"},
	} {
		if rec := doJSON(h, c.method, c.path, "agent-token", map[string]any{}); rec.Code != 403 {
			t.Fatalf("agents %s %s got %d", c.method, c.path, rec.Code)
		}
		if rec := doJSON(h, c.method, c.path, "boss-token", map[string]any{}); rec.Code == 403 {
			t.Fatalf("person %s %s was refused", c.method, c.path)
		}
	}
	// The agents may still ask for root, read, and use the rest of Daru.
	if rec := doJSON(h, "POST", "/api/agents/conversations/20261205-120000-abcdef123456/root", "agent-token", map[string]any{"agent": "hermes", "command": "id", "reason": "x"}); rec.Code == 403 {
		t.Fatal("root request refused")
	}
	for _, p := range []string{"/api/admin/tokens", "/api/admin/notify/test", "/api/admin/indexes"} {
		if rec := doJSON(h, "POST", p, "agent-token", map[string]any{}); rec.Code == 403 {
			t.Fatalf("agents refused %s", p)
		}
	}
	if rec := doJSON(h, "GET", "/api/ai", "agent-token", nil); rec.Code != 200 {
		t.Fatalf("read got %d", rec.Code)
	}
	if personOnly("/api/aix") || !personOnly("/api/ai/models") || personOnly("/api/search") {
		t.Fatal("prefix match")
	}
}

func TestTrafficSource(t *testing.T) {
	if q := trafficSource(60, filter{home: "all"}); strings.Contains(q, "src_ip'] IN") || strings.Contains(q, "net_id'] =") {
		t.Fatal("all devices must not filter")
	}
	q := trafficSource(60, filter{home: "gw-aa:bb:cc:dd:ee:ff", keys: []string{"36:47:9d:46:d3:f1", "self"}})
	for _, want := range []string{"fields['net_id'] = 'gw-aa:bb:cc:dd:ee:ff'", "fields['src_mac'] IN ('36:47:9d:46:d3:f1')", "fields['src_mac'] = 'self'"} {
		if !strings.Contains(q, want) {
			t.Fatalf("missing %s in %s", want, q)
		}
	}
	for k, want := range map[string]bool{"self": true, "36:47:9d:46:d3:f1": true, "192.168.2.5": true, "x' OR 1": false, "": false} {
		if validKey(k) != want {
			t.Errorf("validKey(%q)", k)
		}
	}
	if !reHome.MatchString("gw-a0:39:f9:2c:51:b5") || !reHome.MatchString("net-192.168.1.0/24") || reHome.MatchString("gw-x' OR 1") {
		t.Error("home ids")
	}
}
