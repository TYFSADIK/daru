// Package agents runs AI agents (Hermes Agent and OpenClaw) as a pair that
// talk to each other about a task a person gives them. Every turn, every
// command they run and every reply is recorded and shown live in Daru.
//
// The agents get a shell on this computer as the account Daru runs as, full
// admin access to Daru's API, and models through Daru's AI gateway. Two
// things stay with the person: root (an agent asks, the person runs it) and
// scans outside the home networks (Daru's scan permissions still apply).
package agents

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

// Index holds conversations and their messages.
const Index = "agents"

// AgentSettings configures one agent.
type AgentSettings struct {
	Enabled bool     `json:"enabled"`
	Model   string   `json:"model"`   // provider/model, from the AI gateway
	Bin     string   `json:"bin"`     // program path; empty means find it
	Command []string `json:"command"` // advanced: the command line, with {placeholders}
}

// Settings configures the pair.
type Settings struct {
	Hermes       AgentSettings `json:"hermes"`
	OpenClaw     AgentSettings `json:"openclaw"`
	First        string        `json:"first"` // which agent speaks first
	MaxTurns     int           `json:"max_turns"`
	TurnTimeout  int           `json:"turn_timeout_min"`
	Instructions string        `json:"instructions"` // extra standing instructions from the person
}

// Names of the two agents.
var Names = map[string]string{"hermes": "Hermes", "openclaw": "OpenClaw"}

// DefaultCommands are the command lines used when Settings leave them empty.
var DefaultCommands = map[string][]string{
	"hermes": {"{bin}", "chat", "-Q", "--query-file", "{prompt_file}", "--yolo", "--max-turns", "60",
		"--format", "stream-json", "--provider", "custom", "--base-url", "{gateway}", "--api-key", "{key}", "-m", "{model}"},
	"openclaw": {"{bin}", "agent", "exec", "--message-file", "{prompt_file}", "--json", "--cwd", "{workspace}",
		"--model", "daru/{model}", "--timeout", "{timeout_s}", "--config-override", "{openclaw_override}"},
}

// Message is one line of a conversation.
type Message struct {
	Seq   int    `json:"seq"`
	Time  string `json:"time"`
	Turn  int    `json:"turn"`
	Agent string `json:"agent"` // hermes, openclaw, person, daru
	Kind  string `json:"kind"`  // reply, tool, log, error, note, root_request, task
	Text  string `json:"text"`
}

// Conversation is one task the agents work on together.
type Conversation struct {
	ID        string    `json:"id"`
	Task      string    `json:"task"`
	Status    string    `json:"status"` // running, done, stopped, failed, waiting
	CreatedBy string    `json:"created_by"`
	Started   string    `json:"started"`
	Ended     string    `json:"ended,omitempty"`
	Turn      int       `json:"turn"`
	MaxTurns  int       `json:"max_turns"`
	Speaking  string    `json:"speaking,omitempty"`
	Note      string    `json:"note,omitempty"`
	Messages  []Message `json:"messages,omitempty"`

	cancel context.CancelFunc
	inbox  []string
}

// Access gives the agents a Daru session for one conversation.
type Access interface {
	AgentSession(ctx context.Context) (string, error)
	RevokeSession(ctx context.Context, token string) error
}

// Gateway hands out model keys.
type Gateway interface {
	AgentKey(ctx context.Context, agent string) (string, error)
}

// Runner runs conversations.
type Runner struct {
	st      *store.Store
	log     *slog.Logger
	access  Access
	gw      Gateway
	daruURL string // how the agents reach Daru, e.g. http://127.0.0.1:8088
	home    string // ~/.daru/agents
	work    string // the agents' working folder

	mu    sync.Mutex
	convs map[string]*Conversation
}

const settingsKey = "agents.settings"

// New creates a runner and writes the helper commands the agents use.
func New(st *store.Store, log *slog.Logger, access Access, gw Gateway, daruURL, home, work string) (*Runner, error) {
	r := &Runner{st: st, log: log, access: access, gw: gw, daruURL: strings.TrimRight(daruURL, "/"), home: home, work: work, convs: map[string]*Conversation{}}
	for _, d := range []string{filepath.Join(home, "bin"), filepath.Join(home, "tmp"), work} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	if err := writeHelpers(filepath.Join(home, "bin")); err != nil {
		return nil, err
	}
	return r, nil
}

// Settings returns the stored settings with defaults filled in.
func (r *Runner) Settings(ctx context.Context) (*Settings, error) {
	raw, err := r.st.GetSetting(ctx, settingsKey)
	if err != nil {
		return nil, err
	}
	s := &Settings{Hermes: AgentSettings{Enabled: true}, OpenClaw: AgentSettings{Enabled: true}, First: "hermes", MaxTurns: 12, TurnTimeout: 20}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), s); err != nil {
			return nil, err
		}
	}
	if s.MaxTurns <= 0 {
		s.MaxTurns = 12
	}
	if s.TurnTimeout <= 0 {
		s.TurnTimeout = 20
	}
	if s.First != "openclaw" {
		s.First = "hermes"
	}
	return s, nil
}

// SaveSettings validates and stores settings.
func (r *Runner) SaveSettings(ctx context.Context, s *Settings) error {
	if s.MaxTurns < 1 || s.MaxTurns > 200 {
		return fmt.Errorf("turns must be between 1 and 200")
	}
	if s.TurnTimeout < 1 || s.TurnTimeout > 240 {
		return fmt.Errorf("the time per turn must be between 1 and 240 minutes")
	}
	if len(s.Instructions) > 8000 {
		return fmt.Errorf("standing instructions are limited to 8000 characters")
	}
	for _, a := range []*AgentSettings{&s.Hermes, &s.OpenClaw} {
		a.Model = strings.TrimSpace(a.Model)
		if a.Model != "" && !strings.Contains(a.Model, "/") {
			return fmt.Errorf("model %q: pick one from the AI models list (provider/model)", a.Model)
		}
		if len(a.Command) > 0 && !strings.Contains(strings.Join(a.Command, " "), "{prompt_file}") {
			return fmt.Errorf("a custom command must contain {prompt_file}")
		}
	}
	b, _ := json.Marshal(s)
	return r.st.SetSetting(ctx, settingsKey, string(b))
}

// Installed reports where each agent program is, if anywhere.
func (r *Runner) Installed(s *Settings) map[string]string {
	return map[string]string{"hermes": findBin(s.Hermes.Bin, "hermes"), "openclaw": findBin(s.OpenClaw.Bin, "openclaw")}
}

func findBin(set, name string) string {
	if set != "" {
		if st, err := os.Stat(set); err == nil && !st.IsDir() {
			return set
		}
		return ""
	}
	home, _ := os.UserHomeDir()
	for _, p := range []string{filepath.Join(home, ".local", "bin", name), filepath.Join(home, ".local", "opt", "node", "bin", name),
		filepath.Join(home, ".hermes", "hermes-agent", "venv", "bin", name), filepath.Join(home, ".npm-global", "bin", name)} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

// Start begins a conversation.
func (r *Runner) Start(ctx context.Context, task, by string) (*Conversation, error) {
	task = strings.TrimSpace(task)
	if task == "" || len(task) > 20000 {
		return nil, fmt.Errorf("describe the task (up to 20000 characters)")
	}
	s, err := r.Settings(ctx)
	if err != nil {
		return nil, err
	}
	if len(r.order(s)) == 0 {
		return nil, fmt.Errorf("no agent is ready: install Hermes or OpenClaw, turn it on and pick a model for it")
	}
	r.mu.Lock()
	for _, c := range r.convs {
		if c.Status == "running" {
			r.mu.Unlock()
			return nil, fmt.Errorf("a conversation is already running; stop it first")
		}
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	c := &Conversation{ID: time.Now().Format("20060102-150405") + "-" + hex.EncodeToString(b), Task: task, Status: "running", CreatedBy: by,
		Started: now(), MaxTurns: s.MaxTurns}
	r.convs[c.ID] = c
	r.mu.Unlock()
	r.event(c, "running")
	r.add(c, Message{Agent: "person", Kind: "task", Text: task})
	r.launch(c, s.MaxTurns)
	return r.snapshot(c, 0), nil
}

// Say adds a message from the person. A finished conversation starts again.
func (r *Runner) Say(ctx context.Context, id, text, by string) error {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 20000 {
		return fmt.Errorf("the message is empty or too long")
	}
	c, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	r.add(c, Message{Agent: "person", Kind: "note", Text: text})
	r.mu.Lock()
	running := c.Status == "running"
	if running {
		c.inbox = append(c.inbox, text)
	} else {
		for _, o := range r.convs {
			if o.Status == "running" {
				r.mu.Unlock()
				return fmt.Errorf("another conversation is running; stop it first")
			}
		}
		c.Status, c.Ended, c.Note = "running", "", ""
	}
	r.mu.Unlock()
	if !running {
		s, err := r.Settings(ctx)
		if err != nil {
			return err
		}
		r.event(c, "running")
		r.launch(c, c.Turn+s.MaxTurns)
	}
	return nil
}

// Stop ends a conversation at once, killing whatever the agents run.
func (r *Runner) Stop(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.convs[id]; ok && c.cancel != nil && c.Status == "running" {
		c.Note = "stopped by a person"
		c.cancel()
		return true
	}
	return false
}

// StopAll is the emergency stop.
func (r *Runner) StopAll() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.convs {
		if c.cancel != nil && c.Status == "running" {
			c.Note = "stopped by the emergency stop"
			c.cancel()
			n++
		}
	}
	return n
}

// RootRequest records an agent asking the person to run a command as root.
func (r *Runner) RootRequest(ctx context.Context, id, agent, command, reason string) error {
	if _, ok := Names[agent]; !ok {
		return fmt.Errorf("unknown agent")
	}
	if strings.TrimSpace(command) == "" || len(command) > 4000 || len(reason) > 4000 {
		return fmt.Errorf("give the command and the reason")
	}
	c, err := r.load(ctx, id)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]string{"command": command, "reason": reason})
	r.add(c, Message{Agent: agent, Kind: "root_request", Text: string(b)})
	return nil
}

func (r *Runner) order(s *Settings) []string {
	inst := r.Installed(s)
	var out []string
	for _, a := range []string{s.First, other(s.First)} {
		as := s.Hermes
		if a == "openclaw" {
			as = s.OpenClaw
		}
		if as.Enabled && as.Model != "" && inst[a] != "" {
			out = append(out, a)
		}
	}
	return out
}

func other(a string) string {
	if a == "hermes" {
		return "openclaw"
	}
	return "hermes"
}

func (r *Runner) launch(c *Conversation, maxTurn int) {
	ctx, cancel := context.WithCancel(context.Background())
	r.mu.Lock()
	c.cancel, c.MaxTurns = cancel, maxTurn
	r.mu.Unlock()
	go r.loop(ctx, c, maxTurn)
}

func (r *Runner) loop(ctx context.Context, c *Conversation, maxTurn int) {
	status, note := "done", ""
	token, err := r.access.AgentSession(ctx)
	if err != nil {
		r.finish(c, "failed", "could not give the agents a Daru session: "+err.Error())
		return
	}
	defer func() {
		rc, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = r.access.RevokeSession(rc, token)
		cancel()
	}()
	for {
		s, err := r.Settings(ctx)
		if err != nil {
			status, note = "failed", err.Error()
			break
		}
		order := r.order(s)
		if len(order) == 0 {
			status, note = "failed", "no agent is ready"
			break
		}
		r.mu.Lock()
		turn := c.Turn
		r.mu.Unlock()
		if turn >= maxTurn {
			status, note = "waiting", fmt.Sprintf("reached %d turns; send a message to let them continue", maxTurn)
			break
		}
		agent := order[turn%len(order)]
		r.mu.Lock()
		c.Turn++
		c.Speaking = agent
		c.inbox = nil
		r.mu.Unlock()
		reply, err := r.runTurn(ctx, c, s, agent, order, token)
		r.mu.Lock()
		c.Speaking = ""
		r.mu.Unlock()
		if ctx.Err() != nil {
			status = "stopped"
			break
		}
		if err != nil {
			r.add(c, Message{Agent: agent, Kind: "error", Text: err.Error()})
			if strings.Contains(err.Error(), "spending cap") || strings.Contains(err.Error(), "AI switch") {
				status, note = "stopped", err.Error()
				break
			}
			r.mu.Lock()
			twice := c.failedTwice(agent)
			r.mu.Unlock()
			if twice {
				status, note = "failed", Names[agent]+" failed twice in a row; see the error above"
				break
			}
			continue
		}
		r.add(c, Message{Agent: agent, Kind: "reply", Text: reply})
		if Completed(reply, c.Task) {
			status, note = "done", Names[agent]+" marked the task complete"
			break
		}
	}
	r.mu.Lock()
	if c.Note != "" && status == "stopped" {
		note = c.Note
	}
	r.mu.Unlock()
	r.finish(c, status, note)
}

func (c *Conversation) failedTwice(agent string) bool {
	n := 0
	for i := len(c.Messages) - 1; i >= 0 && n < 2; i-- {
		m := c.Messages[i]
		if m.Agent != agent || (m.Kind != "error" && m.Kind != "reply") {
			continue
		}
		if m.Kind == "reply" {
			return false
		}
		n++
	}
	return n >= 2
}

func (r *Runner) finish(c *Conversation, status, note string) {
	r.mu.Lock()
	c.Status, c.Ended, c.Speaking = status, now(), ""
	if note != "" {
		c.Note = note
	}
	r.mu.Unlock()
	if note != "" {
		r.add(c, Message{Agent: "daru", Kind: "log", Text: "Conversation " + status + ": " + note})
	}
	r.event(c, status)
}

// runTurn runs one agent once and returns its reply.
func (r *Runner) runTurn(ctx context.Context, c *Conversation, s *Settings, agent string, order []string, token string) (string, error) {
	as := s.Hermes
	if agent == "openclaw" {
		as = s.OpenClaw
	}
	key, err := r.gw.AgentKey(ctx, agent)
	if err != nil {
		return "", err
	}
	prompt := r.prompt(c, s, agent, order)
	pf := filepath.Join(r.home, "tmp", c.ID+"-"+agent+".txt")
	if err := os.WriteFile(pf, []byte(prompt), 0o600); err != nil {
		return "", err
	}
	defer os.Remove(pf)
	gateway := r.daruURL + "/ai/v1"
	timeout := time.Duration(s.TurnTimeout) * time.Minute
	override, _ := json.Marshal(map[string]any{"models": map[string]any{"mode": "merge", "providers": map[string]any{"daru": map[string]any{
		"baseUrl": gateway, "apiKey": key, "api": "openai-completions",
		"models": []map[string]any{{"id": as.Model, "name": as.Model, "input": []string{"text"}, "contextWindow": 131072, "maxTokens": 16384, "reasoning": Thinks(as.Model)}}}}}})
	vars := map[string]string{"{bin}": r.Installed(s)[agent], "{prompt_file}": pf, "{model}": as.Model, "{gateway}": gateway, "{key}": key,
		"{workspace}": r.work, "{timeout_s}": fmt.Sprint(int(timeout.Seconds())), "{openclaw_override}": string(override)}
	tmpl := as.Command
	if len(tmpl) == 0 {
		tmpl = DefaultCommands[agent]
	}
	args := make([]string, len(tmpl))
	for i, a := range tmpl {
		for k, v := range vars {
			a = strings.ReplaceAll(a, k, v)
		}
		args[i] = a
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = r.work
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	path := filepath.Join(r.home, "bin") + ":" + os.Getenv("PATH")
	home, _ := os.UserHomeDir()
	path += ":" + filepath.Join(home, ".local", "bin") + ":" + filepath.Join(home, ".local", "opt", "node", "bin")
	cmd.Env = append(filterEnv(os.Environ()), "PATH="+path, "DARU_URL="+r.daruURL, "DARU_TOKEN="+token,
		"DARU_CONVERSATION="+c.ID, "DARU_AGENT="+agent, "DARU_AI_GATEWAY="+gateway, "DARU_AI_KEY="+key, "OPENAI_BASE_URL="+gateway, "OPENAI_API_KEY="+key)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	r.add(c, Message{Agent: agent, Kind: "log", Text: fmt.Sprintf("%s is working (model %s)", Names[agent], as.Model)})
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("could not start %s: %v", Names[agent], err)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-tctx.Done():
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			time.Sleep(3 * time.Second)
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		case <-done:
		}
	}()
	var errTail tail
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		sc := bufio.NewScanner(stderr)
		sc.Buffer(make([]byte, 64*1024), 4<<20)
		for sc.Scan() {
			l := sc.Text()
			errTail.add(l)
			if strings.TrimSpace(l) != "" {
				r.add(c, Message{Agent: agent, Kind: "log", Text: clip(l, 4000)})
			}
		}
	}()
	reply := r.readOut(c, agent, stdout)
	wg.Wait()
	werr := cmd.Wait()
	close(done)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if tctx.Err() != nil {
		return "", fmt.Errorf("%s took longer than %d minutes and was stopped", Names[agent], s.TurnTimeout)
	}
	if strings.TrimSpace(reply) == "" {
		msg := strings.TrimSpace(errTail.String())
		if werr != nil {
			return "", fmt.Errorf("%s ended with %v. %s", Names[agent], werr, clip(msg, 3000))
		}
		return "", fmt.Errorf("%s gave no reply. %s", Names[agent], clip(msg, 3000))
	}
	return reply, nil
}

// readOut turns an agent's output into messages and returns its reply.
// Hermes prints one JSON object per line; OpenClaw prints one JSON
// envelope at the end; anything else is shown as it comes.
func (r *Runner) readOut(c *Conversation, agent string, out io.Reader) string {
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), 16<<20)
	var text, plain strings.Builder
	final := ""
	var block strings.Builder // a multi-line JSON envelope
	for sc.Scan() {
		line := sc.Text()
		t := strings.TrimSpace(line)
		if block.Len() > 0 || t == "{" {
			block.WriteString(line + "\n")
			var env map[string]any
			if json.Unmarshal([]byte(block.String()), &env) == nil {
				if f := envelopeText(env); f != "" {
					final = f
				}
				block.Reset()
			}
			continue
		}
		var obj map[string]any
		if strings.HasPrefix(t, "{") && json.Unmarshal([]byte(t), &obj) == nil {
			typ, _ := obj["type"].(string)
			switch typ {
			case "text", "assistant", "message":
				if s := str(obj["text"]); s != "" {
					text.WriteString(s)
				}
			case "tool_use", "tool_call":
				r.add(c, Message{Agent: agent, Kind: "tool", Text: "runs " + compact(obj)})
			case "tool_result":
				r.add(c, Message{Agent: agent, Kind: "tool", Text: "result " + compact(obj)})
			case "result":
				if s := str(obj["text"]); s != "" {
					final = s
				}
				if s := str(obj["error"]); s != "" && final == "" {
					r.add(c, Message{Agent: agent, Kind: "error", Text: s})
				}
			case "system":
			default:
				if f := envelopeText(obj); f != "" {
					final = f
				} else {
					r.add(c, Message{Agent: agent, Kind: "log", Text: compact(obj)})
				}
			}
			continue
		}
		if t != "" {
			plain.WriteString(line + "\n")
		}
	}
	if block.Len() > 0 {
		plain.WriteString(block.String())
	}
	switch {
	case final != "":
		return final
	case text.Len() > 0:
		return text.String()
	}
	return strings.TrimSpace(plain.String())
}

func envelopeText(env map[string]any) string {
	if s := str(env["final"]); s != "" {
		return s
	}
	if p, ok := env["payloads"].([]any); ok {
		var b strings.Builder
		for _, x := range p {
			if m, ok := x.(map[string]any); ok {
				b.WriteString(str(m["text"]))
			}
		}
		if b.Len() > 0 {
			return b.String()
		}
	}
	if e, ok := env["error"].(map[string]any); ok {
		if m := str(e["message"]); m != "" {
			return ""
		}
	}
	return ""
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func compact(v any) string {
	b, _ := json.Marshal(v)
	return clip(string(b), 8000)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

type tail struct {
	mu    sync.Mutex
	lines []string
}

func (t *tail) add(l string) {
	t.mu.Lock()
	t.lines = append(t.lines, l)
	if len(t.lines) > 40 {
		t.lines = t.lines[len(t.lines)-40:]
	}
	t.mu.Unlock()
}

func (t *tail) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return strings.Join(t.lines, "\n")
}

// filterEnv drops Daru's own secrets from what the agents inherit.
func filterEnv(env []string) []string {
	var out []string
	for _, e := range env {
		k := strings.SplitN(e, "=", 2)[0]
		if strings.HasPrefix(k, "DARU_") || k == "PATH" || strings.HasPrefix(k, "OPENAI_") || strings.HasPrefix(k, "ANTHROPIC_") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// --- storage ---

func now() string { return time.Now().UTC().Format(time.RFC3339) }

func (r *Runner) add(c *Conversation, m Message) {
	r.mu.Lock()
	m.Seq = len(c.Messages) + 1
	if n := len(c.Messages); n > 0 && c.Messages[n-1].Seq >= m.Seq {
		m.Seq = c.Messages[n-1].Seq + 1
	}
	m.Time = now()
	m.Turn = c.Turn
	c.Messages = append(c.Messages, m)
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw := m.Text
	if len(raw) > 256*1024 {
		raw = raw[:256*1024] + "..."
	}
	if _, err := r.st.InsertEvents(ctx, []store.Event{{Time: time.Now(), Index: Index, Host: "daru", Source: "agents", Sourcetype: "agent:message", Raw: raw,
		Fields: map[string]string{"conv": c.ID, "seq": fmt.Sprint(m.Seq), "turn": fmt.Sprint(m.Turn), "agent": m.Agent, "kind": m.Kind}}}); err != nil {
		r.log.Warn("agents: could not store a message", "err", err)
	}
}

func (r *Runner) event(c *Conversation, status string) {
	r.mu.Lock()
	f := map[string]string{"conv": c.ID, "status": status, "by": c.CreatedBy, "turns": fmt.Sprint(c.Turn), "note": c.Note, "started": c.Started}
	task := c.Task
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := r.st.InsertEvents(ctx, []store.Event{{Time: time.Now(), Index: Index, Host: "daru", Source: "agents", Sourcetype: "agent:conversation", Raw: task, Fields: f}}); err != nil {
		r.log.Warn("agents: could not store a conversation", "err", err)
	}
}

func (r *Runner) snapshot(c *Conversation, after int) *Conversation {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *c
	cp.cancel, cp.inbox = nil, nil
	cp.Messages = nil
	for _, m := range c.Messages {
		if m.Seq > after {
			cp.Messages = append(cp.Messages, m)
		}
	}
	return &cp
}

// Get returns a conversation with messages after seq.
func (r *Runner) Get(ctx context.Context, id string, after int) (*Conversation, error) {
	c, err := r.load(ctx, id)
	if err != nil {
		return nil, err
	}
	return r.snapshot(c, after), nil
}

var errNotFound = errors.New("no such conversation")

// ErrNotFound is returned for unknown conversations.
var ErrNotFound = errNotFound

func validID(id string) bool {
	if len(id) < 10 || len(id) > 40 {
		return false
	}
	for _, ch := range id {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch == '-') {
			return false
		}
	}
	return true
}

func (r *Runner) load(ctx context.Context, id string) (*Conversation, error) {
	if !validID(id) {
		return nil, errNotFound
	}
	r.mu.Lock()
	if c, ok := r.convs[id]; ok {
		r.mu.Unlock()
		return c, nil
	}
	r.mu.Unlock()
	res, err := r.st.Query(ctx, fmt.Sprintf(`SELECT argMax(fields['status'], _time), any(_raw), any(fields['by']), any(fields['started']), toString(max(_time)),
		argMax(toInt64OrZero(fields['turns']), _time), argMax(fields['note'], _time), count()
		FROM events WHERE index = '%s' AND sourcetype = 'agent:conversation' AND fields['conv'] = '%s'`, Index, id))
	if err != nil {
		return nil, err
	}
	if len(res.Rows) == 0 || toInt(res.Rows[0][7]) == 0 {
		return nil, errNotFound
	}
	row := res.Rows[0]
	c := &Conversation{ID: id, Status: str(row[0]), Task: str(row[1]), CreatedBy: str(row[2]), Started: str(row[3]), Ended: str(row[4]), Turn: toInt(row[5]), Note: str(row[6])}
	if c.Status == "running" {
		c.Status, c.Note = "stopped", "Daru restarted while the agents were working"
	}
	msgs, err := r.st.Query(ctx, fmt.Sprintf(`SELECT toInt64OrZero(fields['seq']) AS seq, toString(_time), toInt64OrZero(fields['turn']), fields['agent'], fields['kind'], _raw
		FROM events WHERE index = '%s' AND sourcetype = 'agent:message' AND fields['conv'] = '%s' ORDER BY seq LIMIT 20000`, Index, id))
	if err != nil {
		return nil, err
	}
	for _, m := range msgs.Rows {
		c.Messages = append(c.Messages, Message{Seq: toInt(m[0]), Time: str(m[1]), Turn: toInt(m[2]), Agent: str(m[3]), Kind: str(m[4]), Text: str(m[5])})
	}
	r.mu.Lock()
	if have, ok := r.convs[id]; ok {
		c = have
	} else {
		r.convs[id] = c
	}
	r.mu.Unlock()
	return c, nil
}

// List returns recent conversations, newest first.
func (r *Runner) List(ctx context.Context) ([]Conversation, error) {
	res, err := r.st.Query(ctx, fmt.Sprintf(`SELECT fields['conv'] AS c, argMax(fields['status'], _time), any(_raw), any(fields['by']), min(_time) AS st,
		argMax(toInt64OrZero(fields['turns']), _time), argMax(fields['note'], _time)
		FROM events WHERE index = '%s' AND sourcetype = 'agent:conversation' GROUP BY c ORDER BY st DESC LIMIT 100`, Index))
	if err != nil {
		return nil, err
	}
	out := []Conversation{}
	for _, row := range res.Rows {
		c := Conversation{ID: str(row[0]), Status: str(row[1]), Task: clip(str(row[2]), 300), CreatedBy: str(row[3]), Started: str(row[4]), Turn: toInt(row[5]), Note: str(row[6])}
		r.mu.Lock()
		if live, ok := r.convs[c.ID]; ok {
			c.Status, c.Turn, c.Speaking, c.Note = live.Status, live.Turn, live.Speaking, live.Note
		} else if c.Status == "running" {
			c.Status = "stopped"
		}
		r.mu.Unlock()
		out = append(out, c)
	}
	return out, nil
}

func toInt(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		var n int
		fmt.Sscanf(x, "%d", &n)
		return n
	case int64:
		return int(x)
	case int:
		return x
	}
	return 0
}

// Completed reports whether a reply ends the task: a line saying TASK
// COMPLETE that is not just copied from the task (small models often repeat
// the task's own words) and not talk about saying it later.
func Completed(reply, task string) bool {
	taskU := strings.ToUpper(task)
	for _, l := range strings.Split(reply, "\n") {
		l = strings.ToUpper(strings.Trim(strings.TrimSpace(l), "*#>-_`.! "))
		i := strings.Index(l, "TASK COMPLETE")
		if i < 0 || (len(l) > 13 && strings.Contains(taskU, l)) {
			continue
		}
		if reSayIt.MatchString(l[:i]) {
			continue
		}
		return true
	}
	return false
}

var reSayIt = regexp.MustCompile(`(SAY|WRITE|TYPE|OUTPUT|PRINT|REPLY|RESPOND WITH|WITH)\W*$`)

var reThinks = regexp.MustCompile(`(?i)(qwen3|qwq|deepseek-r1|deepseek-reasoner|gpt-oss|thinking|reason|magistral|(^|/)o[134](-|$)|gpt-5|claude-.*-(4|5)|gemini-(2\.5|3))`)

// Thinks guesses whether a model writes out its reasoning, so OpenClaw
// shows it instead of warning and hiding it.
func Thinks(model string) bool { return reThinks.MatchString(model) }
