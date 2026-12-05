package ai

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

func subtleEq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// Prefix is where the gateway is mounted.
const Prefix = "/ai/v1"

var upstream = &http.Client{Transport: &http.Transport{
	Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 8, IdleConnTimeout: 90 * time.Second,
	ResponseHeaderTimeout: 10 * time.Minute, TLSHandshakeTimeout: 15 * time.Second,
}}

func apiErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": "daru_gateway", "code": code}})
}

// ServeHTTP is the OpenAI-compatible gateway. Only programs on this
// computer holding an agent key may use it.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		apiErr(w, http.StatusForbidden, "the AI gateway only answers programs on this computer")
		return
	}
	key := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if key == "" {
		key = r.Header.Get("X-Api-Key")
	}
	agent := s.agentForKey(r.Context(), key)
	if agent == "" {
		apiErr(w, http.StatusUnauthorized, "unknown gateway key")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, Prefix)
	if r.Method == http.MethodGet && (path == "/models" || path == "/models/") {
		s.listModels(w, r)
		return
	}
	if r.Method != http.MethodPost {
		apiErr(w, http.StatusMethodNotAllowed, "use POST")
		return
	}
	if s.Paused() {
		apiErr(w, http.StatusServiceUnavailable, "the AI switch in Daru is off; turn it on in Daru, Agents")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		apiErr(w, http.StatusBadRequest, "could not read the request")
		return
	}
	var req map[string]json.RawMessage
	if err := json.Unmarshal(body, &req); err != nil {
		apiErr(w, http.StatusBadRequest, "the request is not JSON")
		return
	}
	var full string
	_ = json.Unmarshal(req["model"], &full)
	cfg, err := s.Config(r.Context())
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "could not read the AI settings")
		return
	}
	prov, model := pick(cfg, full)
	if prov == nil {
		apiErr(w, http.StatusNotFound, fmt.Sprintf("no enabled provider for model %q; name models as provider/model, for example openai/gpt-5.4-mini", full))
		return
	}
	if !prov.Local && cfg.DailyCapUSD > 0 {
		if spent := s.SpentToday(r.Context()); spent >= cfg.DailyCapUSD {
			apiErr(w, http.StatusPaymentRequired, fmt.Sprintf("today's AI spending cap of $%.2f is reached ($%.2f spent); raise it in Daru, Agents, or use a local model", cfg.DailyCapUSD, spent))
			return
		}
	}
	mb, _ := json.Marshal(model)
	req["model"] = mb
	var stream bool
	_ = json.Unmarshal(req["stream"], &stream)
	if stream && !prov.Local && strings.HasSuffix(path, "/chat/completions") {
		if _, ok := req["stream_options"]; !ok {
			req["stream_options"] = json.RawMessage(`{"include_usage":true}`)
		}
	}
	out, _ := json.Marshal(req)

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, prov.BaseURL+path, bytes.NewReader(out)) // #nosec G704 -- the gateway forwards to the provider URL a person configured
	if err != nil {
		apiErr(w, http.StatusBadGateway, err.Error())
		return
	}
	up.Header.Set("Content-Type", "application/json")
	if a := r.Header.Get("Accept"); a != "" {
		up.Header.Set("Accept", a)
	}
	if prov.APIKey != "" {
		k, err := s.box.Open(prov.APIKey)
		if err != nil {
			apiErr(w, http.StatusInternalServerError, prov.ID+": "+err.Error())
			return
		}
		up.Header.Set("Authorization", "Bearer "+k)
	}
	if prov.Preset == "openrouter" {
		up.Header.Set("X-Title", "Daru")
	}
	start := time.Now()
	rec := &record{agent: agent, provider: prov.ID, model: model, stream: stream, prompt: lastUserText(req["messages"], req["input"])}
	resp, err := upstream.Do(up) // #nosec G704 -- the gateway forwards to the provider URL a person configured
	if err != nil {
		rec.status = 502
		rec.err = err.Error()
		s.save(rec, prov, time.Since(start))
		apiErr(w, http.StatusBadGateway, prov.ID+" did not answer: "+err.Error())
		return
	}
	defer resp.Body.Close()
	rec.status = resp.StatusCode
	for _, h := range []string{"Content-Type", "Cache-Control"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	fl, _ := w.(http.Flusher)
	sse := strings.Contains(resp.Header.Get("Content-Type"), "event-stream")
	var whole bytes.Buffer
	var line []byte
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, werr := w.Write(chunk); werr != nil {
				break
			}
			if fl != nil {
				fl.Flush()
			}
			if sse {
				for _, c := range chunk {
					if c == '\n' {
						rec.sseLine(line)
						line = line[:0]
					} else if len(line) < 4<<20 {
						line = append(line, c)
					}
				}
			} else if whole.Len() < 32<<20 {
				whole.Write(chunk)
			}
		}
		if rerr != nil {
			break
		}
	}
	if sse {
		rec.sseLine(line)
	} else {
		rec.whole(whole.Bytes())
	}
	s.save(rec, prov, time.Since(start))
}

func pick(cfg *Config, full string) (*Provider, string) {
	i := strings.Index(full, "/")
	if i <= 0 {
		return nil, ""
	}
	id, model := full[:i], full[i+1:]
	for k := range cfg.Providers {
		if p := &cfg.Providers[k]; p.ID == id && p.Enabled && model != "" {
			return p, model
		}
	}
	return nil, ""
}

func (s *Service) listModels(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.Config(r.Context())
	if err != nil {
		apiErr(w, http.StatusInternalServerError, "could not read the AI settings")
		return
	}
	data := []map[string]any{}
	for _, p := range cfg.Providers {
		if !p.Enabled {
			continue
		}
		for _, m := range p.Models {
			data = append(data, map[string]any{"id": p.ID + "/" + m, "object": "model", "owned_by": p.ID})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

// record collects what one request did.
type record struct {
	agent, provider, model string
	stream                 bool
	status                 int
	err                    string
	tin, tout              int64
	cost                   float64
	hasCost                bool
	prompt                 string
	reply                  strings.Builder
}

type usage struct {
	PromptTokens     int64    `json:"prompt_tokens"`
	CompletionTokens int64    `json:"completion_tokens"`
	InputTokens      int64    `json:"input_tokens"`
	OutputTokens     int64    `json:"output_tokens"`
	Cost             *float64 `json:"cost"`
}

func (u *usage) apply(rec *record) {
	if u == nil {
		return
	}
	if v := u.PromptTokens + u.InputTokens; v > 0 {
		rec.tin = v
	}
	if v := u.CompletionTokens + u.OutputTokens; v > 0 {
		rec.tout = v
	}
	if u.Cost != nil {
		rec.cost, rec.hasCost = *u.Cost, true
	}
}

type chunkMsg struct {
	Usage   *usage `json:"usage"`
	Choices []struct {
		Delta struct {
			Content string `json:"content"`
		} `json:"delta"`
		Message struct {
			Content any `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Response *struct {
		Usage *usage `json:"usage"`
	} `json:"response"`
	Delta any `json:"delta"`
}

func (rec *record) sseLine(line []byte) {
	l := bytes.TrimSpace(line)
	if !bytes.HasPrefix(l, []byte("data:")) {
		return
	}
	l = bytes.TrimSpace(l[5:])
	if len(l) == 0 || l[0] != '{' {
		return
	}
	var c chunkMsg
	if json.Unmarshal(l, &c) != nil {
		return
	}
	c.Usage.apply(rec)
	if c.Response != nil {
		c.Response.Usage.apply(rec)
	}
	for _, ch := range c.Choices {
		rec.addReply(ch.Delta.Content)
	}
	if d, ok := c.Delta.(string); ok {
		rec.addReply(d)
	}
}

func (rec *record) whole(b []byte) {
	var c chunkMsg
	if json.Unmarshal(b, &c) != nil {
		return
	}
	c.Usage.apply(rec)
	for _, ch := range c.Choices {
		if s, ok := ch.Message.Content.(string); ok {
			rec.addReply(s)
		}
	}
	if rec.status >= 400 && rec.reply.Len() == 0 {
		rec.addReply(string(b))
	}
}

func (rec *record) addReply(s string) {
	if rest := 4000 - rec.reply.Len(); rest > 0 && s != "" {
		if len(s) > rest {
			s = s[:rest]
		}
		rec.reply.WriteString(s)
	}
}

// lastUserText pulls the newest user message, for the log.
func lastUserText(messages, input json.RawMessage) string {
	var msgs []struct {
		Role    string `json:"role"`
		Content any    `json:"content"`
	}
	if json.Unmarshal(messages, &msgs) != nil || len(msgs) == 0 {
		var s string
		if json.Unmarshal(input, &s) == nil {
			return clip(s, 4000)
		}
		return ""
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role != "user" && msgs[i].Role != "tool" {
			continue
		}
		switch c := msgs[i].Content.(type) {
		case string:
			return clip(c, 4000)
		case []any:
			var b strings.Builder
			for _, part := range c {
				if m, ok := part.(map[string]any); ok {
					if t, ok := m["text"].(string); ok {
						b.WriteString(t)
					}
				}
			}
			return clip(b.String(), 4000)
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func (s *Service) save(rec *record, p *Provider, took time.Duration) {
	cost := rec.cost
	if !rec.hasCost && !p.Local {
		cost = float64(rec.tin)*p.PriceIn/1e6 + float64(rec.tout)*p.PriceOut/1e6
	}
	if p.Local {
		cost = 0
	}
	s.addSpend(cost)
	raw := fmt.Sprintf("%s used %s/%s: %d tokens in, %d out, $%.4f, status %d", rec.agent, rec.provider, rec.model, rec.tin, rec.tout, cost, rec.status)
	if rec.err != "" {
		raw += ", error: " + rec.err
	}
	fields := map[string]string{
		"agent": rec.agent, "provider": rec.provider, "model": rec.provider + "/" + rec.model, "status": fmt.Sprint(rec.status),
		"prompt_tokens": fmt.Sprint(rec.tin), "completion_tokens": fmt.Sprint(rec.tout), "cost_usd": fmt.Sprintf("%.6f", cost),
		"ms": fmt.Sprint(took.Milliseconds()), "stream": fmt.Sprint(rec.stream), "local": fmt.Sprint(p.Local),
		"prompt": rec.prompt, "reply": rec.reply.String(),
	}
	if rec.err != "" {
		fields["error"] = rec.err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := s.st.InsertEvents(ctx, []store.Event{{Time: time.Now(), Index: Index, Host: "daru", Source: "ai-gateway", Sourcetype: "ai:request", Raw: raw, Fields: fields}}); err != nil {
		s.log.Warn("ai: could not log a request", "err", err)
	}
}

// ListRemote asks a provider which models it offers (GET /models).
func (s *Service) ListRemote(ctx context.Context, p Provider, plainKey string) ([]string, error) {
	if plainKey == "" && p.APIKey != "" {
		k, err := s.box.Open(p.APIKey)
		if err != nil {
			return nil, err
		}
		plainKey = k
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(p.BaseURL, "/")+"/models", nil)
	if err != nil {
		return nil, err
	}
	if plainKey != "" {
		req.Header.Set("Authorization", "Bearer "+plainKey)
		req.Header.Set("x-api-key", plainKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	}
	resp, err := upstream.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach %s: %v", p.BaseURL, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s answered %s: %s", p.BaseURL, resp.Status, clip(string(b), 300))
	}
	var lst struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name string `json:"name"`
			ID   string `json:"id"`
		} `json:"models"`
	}
	if err := json.Unmarshal(b, &lst); err != nil {
		return nil, fmt.Errorf("unexpected answer from %s", p.BaseURL)
	}
	var out []string
	for _, d := range lst.Data {
		out = append(out, strings.TrimPrefix(d.ID, "models/"))
	}
	for _, d := range lst.Models {
		if d.ID != "" {
			out = append(out, d.ID)
		} else {
			out = append(out, strings.TrimPrefix(d.Name, "models/"))
		}
	}
	return out, nil
}
