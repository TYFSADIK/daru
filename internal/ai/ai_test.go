package ai

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/TYFSADIK/daru/internal/store"
)

// fakeCH stores settings and counts event inserts.
type fakeCH struct {
	mu       sync.Mutex
	settings map[string]string
	events   []map[string]any
}

var reQuoted = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`)

func unq(s string) string { return strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(s) }

func (f *fakeCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	sql := string(b)
	if q := r.URL.Query().Get("query"); q != "" {
		sql = q + "\n" + sql
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := func(rows [][]any) {
		if rows == nil {
			rows = [][]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"meta": []map[string]string{{"name": "v", "type": "String"}}, "data": rows, "rows": len(rows),
			"statistics": map[string]any{"elapsed": 0, "rows_read": 0, "bytes_read": 0}})
	}
	switch {
	case strings.HasPrefix(sql, "INSERT INTO settings"):
		m := reQuoted.FindAllStringSubmatch(sql, -1)
		f.settings[unq(m[0][1])] = unq(m[1][1])
	case strings.Contains(sql, "FROM settings"):
		k := unq(reQuoted.FindStringSubmatch(sql)[1])
		if v, ok := f.settings[k]; ok {
			out([][]any{{v}})
			return
		}
		out(nil)
	case strings.Contains(sql, "INSERT INTO events"):
		sc := bufio.NewScanner(strings.NewReader(sql))
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			var ev map[string]any
			if json.Unmarshal(sc.Bytes(), &ev) == nil {
				f.events = append(f.events, ev)
			}
		}
	case strings.Contains(sql, "sum(toFloat64OrZero"):
		out([][]any{{"0"}})
	default:
		out(nil)
	}
}

func newSvc(t *testing.T) (*Service, *fakeCH) {
	f := &fakeCH{settings: map[string]string{}}
	ch := httptest.NewServer(f)
	t.Cleanup(ch.Close)
	box, err := OpenBox(filepath.Join(t.TempDir(), "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(store.Config{URL: ch.URL, Database: "daru"})
	return New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), box), f
}

func TestBox(t *testing.T) {
	dir := t.TempDir()
	b, err := OpenBox(filepath.Join(dir, "k"))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := b.Seal("sk-secret")
	if strings.Contains(s, "sk-secret") {
		t.Fatal("not encrypted")
	}
	if p, err := b.Open(s); err != nil || p != "sk-secret" {
		t.Fatal(p, err)
	}
	b2, _ := OpenBox(filepath.Join(dir, "k")) // same key file
	if p, _ := b2.Open(s); p != "sk-secret" {
		t.Fatal("key file not reused")
	}
	b3, _ := OpenBox(filepath.Join(t.TempDir(), "other"))
	if _, err := b3.Open(s); err == nil {
		t.Fatal("another key must not open it")
	}
}

func TestValidate(t *testing.T) {
	c := Config{Providers: []Provider{{ID: "Local", BaseURL: "http://127.0.0.1:8080/v1/", Models: []string{" a ", ""}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if c.Providers[0].ID != "local" || c.Providers[0].BaseURL != "http://127.0.0.1:8080/v1" || len(c.Providers[0].Models) != 1 {
		t.Fatalf("%+v", c.Providers[0])
	}
	for _, bad := range []Config{
		{Providers: []Provider{{ID: "x", BaseURL: "file:///etc/passwd"}}},
		{Providers: []Provider{{ID: "x y", BaseURL: "http://a"}}},
		{Providers: []Provider{{ID: "x", BaseURL: "http://a"}, {ID: "x", BaseURL: "http://b"}}},
		{DailyCapUSD: -1},
	} {
		if bad.Validate() == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func TestGateway(t *testing.T) {
	svc, f := newSvc(t)
	ctx := context.Background()
	var gotAuth, gotModel string
	var gotStreamOpts bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel, _ = req["model"].(string)
		_, gotStreamOpts = req["stream_options"]
		if req["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n")
			fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":500000}}\n\ndata: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"message":{"content":"Hi"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.25}}`)
	}))
	defer up.Close()
	if err := svc.Save(ctx, &Config{DailyCapUSD: 5, Providers: []Provider{
		{ID: "acme", BaseURL: up.URL, APIKey: "sk-upstream", Models: []string{"m1"}, PriceIn: 2, PriceOut: 4, Enabled: true},
		{ID: "off", BaseURL: up.URL, Enabled: false},
	}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.settings[cfgKey], "sk-upstream") {
		t.Fatal("API key stored in plain text")
	}
	key, _ := svc.AgentKey(ctx, "hermes")
	call := func(remote, auth, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/ai/v1/chat/completions", strings.NewReader(body))
		req.RemoteAddr = remote
		req.Header.Set("Authorization", "Bearer "+auth)
		rec := httptest.NewRecorder()
		svc.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("192.168.2.50:1000", key, `{"model":"acme/m1"}`); rec.Code != 403 {
		t.Fatalf("LAN caller got %d", rec.Code)
	}
	if rec := call("127.0.0.1:1000", "daru_ai_hermes_wrong", `{"model":"acme/m1"}`); rec.Code != 401 {
		t.Fatalf("bad key got %d", rec.Code)
	}
	if rec := call("127.0.0.1:1000", key, `{"model":"off/m1"}`); rec.Code != 404 {
		t.Fatalf("disabled provider got %d", rec.Code)
	}
	rec := call("127.0.0.1:1000", key, `{"model":"acme/m1","messages":[{"role":"user","content":"hello"}]}`)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Hi") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if gotAuth != "Bearer sk-upstream" || gotModel != "m1" {
		t.Fatalf("upstream saw auth %q model %q", gotAuth, gotModel)
	}
	ev := f.events[len(f.events)-1]["fields"].(map[string]any)
	if ev["agent"] != "hermes" || ev["cost_usd"] != "0.250000" || ev["prompt"] != "hello" || ev["reply"] != "Hi" {
		t.Fatalf("logged %v", ev)
	}
	// Streaming: usage is asked for and the price list sets the cost.
	rec = call("127.0.0.1:1000", key, `{"model":"acme/m1","stream":true}`)
	if !strings.Contains(rec.Body.String(), "[DONE]") || !gotStreamOpts {
		t.Fatalf("stream %q opts %v", rec.Body.String(), gotStreamOpts)
	}
	ev = f.events[len(f.events)-1]["fields"].(map[string]any)
	if ev["cost_usd"] != "4.000000" || ev["reply"] != "Hello" {
		t.Fatalf("stream logged %v", ev)
	}
	// Spent today is now 4.25 of a 5 dollar cap; one more stream passes
	// and then the cap stops the next request.
	call("127.0.0.1:1000", key, `{"model":"acme/m1","stream":true}`)
	if rec := call("127.0.0.1:1000", key, `{"model":"acme/m1"}`); rec.Code != http.StatusPaymentRequired {
		t.Fatalf("over the cap got %d", rec.Code)
	}
	svc.SetPaused(true)
	svc.mu.Lock()
	svc.spent = 0
	svc.mu.Unlock()
	if rec := call("127.0.0.1:1000", key, `{"model":"acme/m1"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("switched off got %d", rec.Code)
	}
}
