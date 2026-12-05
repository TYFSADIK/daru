package agents

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

type fakeCH struct {
	mu       sync.Mutex
	settings map[string]string
}

var reQ = regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`)

func unq(s string) string { return strings.NewReplacer(`\'`, `'`, `\\`, `\`).Replace(s) }

func (f *fakeCH) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	sql := string(b)
	f.mu.Lock()
	defer f.mu.Unlock()
	rows := [][]any{}
	switch {
	case strings.HasPrefix(sql, "INSERT INTO settings"):
		m := reQ.FindAllStringSubmatch(sql, -1)
		f.settings[unq(m[0][1])] = unq(m[1][1])
		return
	case strings.Contains(sql, "FROM settings"):
		if v, ok := f.settings[unq(reQ.FindStringSubmatch(sql)[1])]; ok {
			rows = append(rows, []any{v})
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"meta": []map[string]string{{"name": "v", "type": "String"}}, "data": rows, "rows": len(rows),
		"statistics": map[string]any{"elapsed": 0, "rows_read": 0, "bytes_read": 0}})
}

type fakeAccess struct {
	mu      sync.Mutex
	revoked []string
}

func (a *fakeAccess) AgentSession(context.Context) (string, error) { return "daru_sess_test", nil }
func (a *fakeAccess) RevokeSession(_ context.Context, t string) error {
	a.mu.Lock()
	a.revoked = append(a.revoked, t)
	a.mu.Unlock()
	return nil
}

func (a *fakeAccess) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.revoked)
}

type fakeGW struct{}

func (fakeGW) AgentKey(_ context.Context, a string) (string, error) { return "key-" + a, nil }

// A stand-in Hermes: prints stream-json, shows the env it got, and
// finishes the task on its second turn.
const fakeHermes = `#!/bin/sh
f=""; while [ $# -gt 0 ]; do [ "$1" = "--query-file" ] && f="$2"; shift; done
turn=$(grep -o 'your turn ([0-9]*' "$f" | grep -o '[0-9]*$')
echo '{"type":"system","subtype":"init"}'
echo '{"type":"tool_use","name":"terminal","input":{"command":"uptime"}}'
echo '{"type":"tool_result","output":"up 3 days"}'
echo "hermes stderr line" >&2
if [ "$turn" -ge 3 ]; then
  printf '{"type":"result","text":"All checked. TASK COMPLETE: laptop is fine, token=%s"}\n' "$DARU_TOKEN"
else
  printf '{"type":"result","text":"I checked uptime. OpenClaw, check the disks. path=%s"}\n' "$(command -v daru)"
fi
`

// A stand-in OpenClaw: prints a JSON envelope over several lines.
const fakeOpenClaw = `#!/bin/sh
f=""; while [ $# -gt 0 ]; do [ "$1" = "--message-file" ] && f="$2"; shift; done
grep -q "I checked uptime" "$f" || { echo "did not see Hermes" >&2; exit 1; }
cat <<EOF
{
  "ok": true,
  "status": "ok",
  "final": "Disks are 35 percent full. Hermes, please confirm and finish."
}
EOF
`

func newRunner(t *testing.T) (*Runner, *fakeAccess, string) {
	f := &fakeCH{settings: map[string]string{}}
	ch := httptest.NewServer(f)
	t.Cleanup(ch.Close)
	st := store.New(store.Config{URL: ch.URL, Database: "daru"})
	dir := t.TempDir()
	acc := &fakeAccess{}
	r, err := New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), acc, fakeGW{}, "http://127.0.0.1:8088", filepath.Join(dir, "agents"), filepath.Join(dir, "work"))
	if err != nil {
		t.Fatal(err)
	}
	return r, acc, dir
}

func TestConversation(t *testing.T) {
	r, acc, dir := newRunner(t)
	ctx := context.Background()
	h, o := filepath.Join(dir, "hermes"), filepath.Join(dir, "openclaw")
	_ = os.WriteFile(h, []byte(fakeHermes), 0o700)
	_ = os.WriteFile(o, []byte(fakeOpenClaw), 0o700)
	if err := r.SaveSettings(ctx, &Settings{Hermes: AgentSettings{Enabled: true, Model: "local/q", Bin: h},
		OpenClaw: AgentSettings{Enabled: true, Model: "acme/m", Bin: o}, First: "hermes", MaxTurns: 6, TurnTimeout: 1}); err != nil {
		t.Fatal(err)
	}
	c, err := r.Start(ctx, "Check this laptop's health", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(ctx, "second", "admin"); err == nil {
		t.Fatal("two conversations at once")
	}
	var got *Conversation
	for i := 0; i < 100; i++ {
		got, _ = r.Get(ctx, c.ID, 0)
		if got.Status != "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got.Status != "done" || got.Turn != 3 {
		t.Fatalf("status %s turn %d note %s", got.Status, got.Turn, got.Note)
	}
	var kinds []string
	var replies []string
	for _, m := range got.Messages {
		kinds = append(kinds, m.Agent+":"+m.Kind)
		if m.Kind == "reply" {
			replies = append(replies, m.Text)
		}
	}
	all := strings.Join(kinds, " ")
	for _, want := range []string{"person:task", "hermes:tool", "hermes:log", "hermes:reply", "openclaw:reply"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %s in %s", want, all)
		}
	}
	if len(replies) != 3 || !strings.Contains(replies[1], "35 percent") || !strings.Contains(replies[2], "token=daru_sess_test") {
		t.Fatalf("replies %q", replies)
	}
	if !strings.Contains(replies[0], filepath.Join(dir, "agents", "bin", "daru")) {
		t.Fatalf("helpers not on PATH: %q", replies[0])
	}
	for i := 0; i < 50 && acc.count() == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if acc.count() != 1 {
		t.Fatal("session not revoked at the end")
	}
	// The person continues the finished conversation.
	if err := r.Say(ctx, c.ID, "Now also check memory", "admin"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		got, _ = r.Get(ctx, c.ID, 0)
		if got.Status != "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got.Turn <= 3 {
		t.Fatalf("did not continue: %+v", got.Status)
	}
}

func TestStopKillsAgent(t *testing.T) {
	r, _, dir := newRunner(t)
	ctx := context.Background()
	h := filepath.Join(dir, "hermes")
	_ = os.WriteFile(h, []byte("#!/bin/sh\nsleep 30 &\nwait\n"), 0o700)
	_ = r.SaveSettings(ctx, &Settings{Hermes: AgentSettings{Enabled: true, Model: "a/b", Bin: h}, OpenClaw: AgentSettings{Enabled: false},
		First: "hermes", MaxTurns: 3, TurnTimeout: 1})
	c, err := r.Start(ctx, "wait", "admin")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if !r.Stop(c.ID) {
		t.Fatal("stop refused")
	}
	for i := 0; i < 100; i++ {
		if got, _ := r.Get(ctx, c.ID, 0); got.Status != "running" {
			if got.Status != "stopped" {
				t.Fatalf("status %s", got.Status)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("stop was slow")
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("never stopped")
}

func TestRules(t *testing.T) {
	r, _, dir := newRunner(t)
	if r.SaveSettings(context.Background(), &Settings{MaxTurns: 0, TurnTimeout: 5}) == nil {
		t.Fatal("zero turns accepted")
	}
	if r.SaveSettings(context.Background(), &Settings{MaxTurns: 5, TurnTimeout: 5, Hermes: AgentSettings{Command: []string{"rm", "-rf"}}}) == nil {
		t.Fatal("command without prompt file accepted")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "agents", "bin", "nmap"))
	if !strings.Contains(string(b), "daru-scan") {
		t.Fatal("scan shim missing")
	}
	env := filterEnv([]string{"DARU_CLICKHOUSE_PASSWORD=x", "OPENAI_API_KEY=y", "HOME=/h", "PATH=/bin"})
	if len(env) != 1 || env[0] != "HOME=/h" {
		t.Fatalf("env leaked: %v", env)
	}
	c := &Conversation{Task: "t", Turn: 2, MaxTurns: 9, Messages: []Message{{Agent: "hermes", Kind: "reply", Turn: 1, Text: "did x"}, {Agent: "person", Kind: "note", Text: "also y"}}}
	p := r.prompt(c, &Settings{Instructions: "be brief"}, "openclaw", []string{"hermes", "openclaw"})
	for _, want := range []string{"You are OpenClaw", "with Hermes", "be brief", "did x", "Your person says:\nalso y", "turn (2 of at most 9)", "TASK COMPLETE"} {
		if !strings.Contains(p, want) {
			t.Fatalf("prompt lacks %q", want)
		}
	}
	if strings.ContainsRune(p, '—') {
		t.Fatal("em dash in prompt")
	}
}

func TestCompleted(t *testing.T) {
	task := "Run date and tell your partner. Partner: confirm it and say TASK COMPLETE."
	for reply, want := range map[string]bool{
		"The date is X.\n\nPartner: Confirm it and say TASK COMPLETE.": false,
		"Checked.\nTASK COMPLETE: the date is X":                       true,
		"**TASK COMPLETE:** all good":                                  true,
		"I will say task complete when done":                           false,
		"say TASK COMPLETE.":                                           false,
	} {
		if Completed(reply, task) != want {
			t.Errorf("%q: want %v", reply, want)
		}
	}
	if !Thinks("ollama/qwen3:1.7b") || !Thinks("openai/o3-mini") || Thinks("ollama/llama3.2:3b") || Thinks("ollama/gemma3:4b") {
		t.Error("Thinks")
	}
}
