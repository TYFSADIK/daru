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
		{"POST", "/api/admin/users/boss/password"}, {"PUT", "/api/control/daru-settings"}, {"POST", "/api/ai/chat"},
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
	if q := trafficSource(60); strings.Contains(q, "src_ip'] IN") {
		t.Fatal("all devices must not filter by address")
	}
	if q := trafficSource(60, "192.168.2.5", "x'y"); !strings.Contains(q, "IN ('192.168.2.5','x\\'y')") {
		t.Fatal(q)
	}
}
