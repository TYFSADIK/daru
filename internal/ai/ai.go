// Package ai is Daru's model gateway. Every AI model, from any company or
// running locally (vLLM, llama.cpp, Ollama, LM Studio and others), is added
// once as a provider. Agents talk only to the gateway, in the OpenAI format,
// so one daily spending cap, one log and one off switch cover every model.
package ai

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

// Provider is one place models come from.
type Provider struct {
	ID       string   `json:"id"` // short name, the first part of a model name: id/model
	Name     string   `json:"name"`
	Preset   string   `json:"preset"`
	BaseURL  string   `json:"base_url"`
	APIKey   string   `json:"api_key,omitempty"` // sealed at rest, never sent to the browser
	HasKey   bool     `json:"has_key"`
	Models   []string `json:"models"`
	PriceIn  float64  `json:"price_in"`  // US dollars per million input tokens
	PriceOut float64  `json:"price_out"` // US dollars per million output tokens
	Local    bool     `json:"local"`     // runs on your own hardware: free
	Enabled  bool     `json:"enabled"`
}

// Config is everything the gateway needs.
type Config struct {
	Providers   []Provider `json:"providers"`
	DailyCapUSD float64    `json:"daily_cap_usd"`
}

// Preset is a ready-made provider the page offers.
type Preset struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	BaseURL string `json:"base_url"`
	Local   bool   `json:"local"`
	NeedKey bool   `json:"need_key"`
	Note    string `json:"note"`
	Example string `json:"example"`
}

// Presets lists companies and local servers that speak the OpenAI format.
var Presets = []Preset{
	{ID: "openai", Name: "OpenAI", BaseURL: "https://api.openai.com/v1", NeedKey: true, Example: "gpt-5.4-mini"},
	{ID: "anthropic", Name: "Anthropic (Claude)", BaseURL: "https://api.anthropic.com/v1", NeedKey: true, Example: "claude-sonnet-5-5",
		Note: "Uses Anthropic's OpenAI-compatible endpoint."},
	{ID: "google", Name: "Google Gemini", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai", NeedKey: true, Example: "gemini-3-flash"},
	{ID: "openrouter", Name: "OpenRouter (hundreds of models, one key)", BaseURL: "https://openrouter.ai/api/v1", NeedKey: true, Example: "anthropic/claude-sonnet-5-5",
		Note: "Reports the exact cost of every request."},
	{ID: "mistral", Name: "Mistral", BaseURL: "https://api.mistral.ai/v1", NeedKey: true, Example: "mistral-large-latest"},
	{ID: "groq", Name: "Groq", BaseURL: "https://api.groq.com/openai/v1", NeedKey: true, Example: "llama-3.3-70b-versatile"},
	{ID: "deepseek", Name: "DeepSeek", BaseURL: "https://api.deepseek.com/v1", NeedKey: true, Example: "deepseek-chat"},
	{ID: "xai", Name: "xAI (Grok)", BaseURL: "https://api.x.ai/v1", NeedKey: true, Example: "grok-4"},
	{ID: "together", Name: "Together AI", BaseURL: "https://api.together.xyz/v1", NeedKey: true},
	{ID: "fireworks", Name: "Fireworks AI", BaseURL: "https://api.fireworks.ai/inference/v1", NeedKey: true},
	{ID: "cerebras", Name: "Cerebras", BaseURL: "https://api.cerebras.ai/v1", NeedKey: true},
	{ID: "moonshot", Name: "Moonshot (Kimi)", BaseURL: "https://api.moonshot.ai/v1", NeedKey: true},
	{ID: "qwen", Name: "Alibaba Qwen (DashScope)", BaseURL: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", NeedKey: true},
	{ID: "perplexity", Name: "Perplexity", BaseURL: "https://api.perplexity.ai", NeedKey: true},
	{ID: "vllm", Name: "vLLM (local)", BaseURL: "http://127.0.0.1:8000/v1", Local: true, Note: "Start with: vllm serve <model>"},
	{ID: "llamacpp", Name: "llama.cpp server (local)", BaseURL: "http://127.0.0.1:8080/v1", Local: true, Note: "Start with: llama-server -m model.gguf --port 8080 --jinja"},
	{ID: "ollama", Name: "Ollama (local)", BaseURL: "http://127.0.0.1:11434/v1", Local: true},
	{ID: "lmstudio", Name: "LM Studio (local)", BaseURL: "http://127.0.0.1:1234/v1", Local: true},
	{ID: "localai", Name: "LocalAI (local)", BaseURL: "http://127.0.0.1:8080/v1", Local: true},
	{ID: "sglang", Name: "SGLang (local)", BaseURL: "http://127.0.0.1:30000/v1", Local: true},
	{ID: "tgi", Name: "Text Generation Inference (local)", BaseURL: "http://127.0.0.1:8080/v1", Local: true},
	{ID: "koboldcpp", Name: "KoboldCpp (local)", BaseURL: "http://127.0.0.1:5001/v1", Local: true},
	{ID: "tabby", Name: "TabbyAPI / ExLlama (local)", BaseURL: "http://127.0.0.1:5000/v1", Local: true},
	{ID: "jan", Name: "Jan (local)", BaseURL: "http://127.0.0.1:1337/v1", Local: true},
	{ID: "custom", Name: "Any other OpenAI-compatible server", BaseURL: "", NeedKey: false,
		Note: "Works with any company or server that accepts OpenAI-style requests, including a GPU computer elsewhere at home."},
}

var reID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// Validate checks a config the page sends.
func (c *Config) Validate() error {
	if c.DailyCapUSD < 0 || c.DailyCapUSD > 10000 {
		return fmt.Errorf("the daily cap must be between 0 and 10000 dollars")
	}
	seen := map[string]bool{}
	for i := range c.Providers {
		p := &c.Providers[i]
		p.ID = strings.ToLower(strings.TrimSpace(p.ID))
		if !reID.MatchString(p.ID) {
			return fmt.Errorf("provider short name %q: use lowercase letters, digits, - or _", p.ID)
		}
		if seen[p.ID] {
			return fmt.Errorf("two providers are called %q", p.ID)
		}
		seen[p.ID] = true
		u, err := url.Parse(strings.TrimSpace(p.BaseURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("%s: the address must start with http:// or https://", p.ID)
		}
		p.BaseURL = strings.TrimRight(u.String(), "/")
		if p.PriceIn < 0 || p.PriceOut < 0 || p.PriceIn > 1000 || p.PriceOut > 1000 {
			return fmt.Errorf("%s: prices must be between 0 and 1000 dollars per million tokens", p.ID)
		}
		var models []string
		for _, m := range p.Models {
			if m = strings.TrimSpace(m); m != "" && len(m) <= 200 && len(models) < 500 {
				models = append(models, m)
			}
		}
		p.Models = models
		if len(p.Name) > 100 {
			p.Name = p.Name[:100]
		}
	}
	return nil
}

// Service owns the config and the gateway.
type Service struct {
	st  *store.Store
	log *slog.Logger
	box *Box

	mu       sync.Mutex
	cfg      *Config
	cfgAt    time.Time
	spent    float64 // today's spend, refreshed from the log
	spentDay string
	spentAt  time.Time
	paused   bool // the off switch: refuse every model request
}

const (
	cfgKey  = "ai.config"
	keyPref = "ai.agent_key."
	// Index holds one record per model request.
	Index = "ai"
)

// New creates the service.
func New(st *store.Store, log *slog.Logger, box *Box) *Service {
	return &Service{st: st, log: log, box: box}
}

// Config returns the stored config with keys still sealed.
func (s *Service) Config(ctx context.Context) (*Config, error) {
	s.mu.Lock()
	if s.cfg != nil && time.Since(s.cfgAt) < 15*time.Second {
		c := *s.cfg
		s.mu.Unlock()
		return &c, nil
	}
	s.mu.Unlock()
	raw, err := s.st.GetSetting(ctx, cfgKey)
	if err != nil {
		return nil, err
	}
	c := &Config{DailyCapUSD: 5}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), c); err != nil {
			return nil, err
		}
	}
	for i := range c.Providers {
		c.Providers[i].HasKey = c.Providers[i].APIKey != ""
	}
	s.mu.Lock()
	s.cfg, s.cfgAt = c, time.Now()
	s.mu.Unlock()
	cc := *c
	return &cc, nil
}

// Masked is the config for the browser: no keys.
func (s *Service) Masked(ctx context.Context) (*Config, error) {
	c, err := s.Config(ctx)
	if err != nil {
		return nil, err
	}
	out := *c
	out.Providers = make([]Provider, len(c.Providers))
	for i, p := range c.Providers {
		p.APIKey = ""
		out.Providers[i] = p
	}
	return &out, nil
}

// Save stores a config from the page. A provider sent without a key keeps
// its stored key; a key of "-" removes it.
func (s *Service) Save(ctx context.Context, in *Config) error {
	if err := in.Validate(); err != nil {
		return err
	}
	old, err := s.Config(ctx)
	if err != nil {
		return err
	}
	prev := map[string]string{}
	for _, p := range old.Providers {
		prev[p.ID] = p.APIKey
	}
	for i := range in.Providers {
		p := &in.Providers[i]
		switch k := strings.TrimSpace(p.APIKey); k {
		case "-":
			p.APIKey = ""
		case "":
			p.APIKey = prev[p.ID]
		default:
			sealed, err := s.box.Seal(k)
			if err != nil {
				return err
			}
			p.APIKey = sealed
		}
		p.HasKey = p.APIKey != ""
	}
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	if err := s.st.SetSetting(ctx, cfgKey, string(b)); err != nil {
		return err
	}
	s.mu.Lock()
	s.cfg, s.cfgAt = in, time.Now()
	s.mu.Unlock()
	return nil
}

// AgentKey returns the gateway key for one agent, creating it once. Keys
// only work from this computer, and tell the log which agent asked.
func (s *Service) AgentKey(ctx context.Context, agent string) (string, error) {
	k, err := s.st.GetSetting(ctx, keyPref+agent)
	if err != nil {
		return "", err
	}
	if k != "" {
		if plain, err := s.box.Open(k); err == nil {
			return plain, nil
		}
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	plain := "daru_ai_" + agent + "_" + hex.EncodeToString(b)
	sealed, err := s.box.Seal(plain)
	if err != nil {
		return "", err
	}
	return plain, s.st.SetSetting(ctx, keyPref+agent, sealed)
}

// agentForKey finds which agent a gateway key belongs to.
func (s *Service) agentForKey(ctx context.Context, key string) string {
	if !strings.HasPrefix(key, "daru_ai_") {
		return ""
	}
	rest := strings.TrimPrefix(key, "daru_ai_")
	i := strings.LastIndex(rest, "_")
	if i <= 0 {
		return ""
	}
	agent := rest[:i]
	if !reID.MatchString(agent) {
		return ""
	}
	want, err := s.AgentKey(ctx, agent)
	if err != nil || len(want) != len(key) || !subtleEq(want, key) {
		return ""
	}
	return agent
}

// SetPaused turns every model request off or back on.
func (s *Service) SetPaused(p bool) {
	s.mu.Lock()
	s.paused = p
	s.mu.Unlock()
}

// Paused reports the off switch.
func (s *Service) Paused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.paused
}

// SpentToday is the money spent since local midnight.
func (s *Service) SpentToday(ctx context.Context) float64 {
	day := time.Now().Format("2006-01-02")
	s.mu.Lock()
	if s.spentDay == day && time.Since(s.spentAt) < 30*time.Second {
		v := s.spent
		s.mu.Unlock()
		return v
	}
	s.mu.Unlock()
	y, m, d := time.Now().Date()
	start := time.Date(y, m, d, 0, 0, 0, 0, time.Local)
	res, err := s.st.Query(ctx, fmt.Sprintf(
		"SELECT sum(toFloat64OrZero(fields['cost_usd'])) FROM events WHERE index = '%s' AND _time >= fromUnixTimestamp64Milli(%d)", Index, start.UnixMilli()))
	v := 0.0
	if err == nil && len(res.Rows) > 0 && len(res.Rows[0]) > 0 {
		v = toF(res.Rows[0][0])
	}
	s.mu.Lock()
	if s.spentDay == day && s.spent > v {
		v = s.spent // records not yet visible in the database
	}
	s.spent, s.spentDay, s.spentAt = v, day, time.Now()
	s.mu.Unlock()
	return v
}

func (s *Service) addSpend(v float64) {
	day := time.Now().Format("2006-01-02")
	s.mu.Lock()
	if s.spentDay != day {
		s.spent, s.spentDay = 0, day
	}
	s.spent += v
	s.mu.Unlock()
}

// Usage sums today's requests per agent and model for the page.
func (s *Service) Usage(ctx context.Context, days int) ([]map[string]any, error) {
	if days < 1 || days > 90 {
		days = 1
	}
	res, err := s.st.Query(ctx, fmt.Sprintf(`SELECT fields['agent'] AS agent, fields['model'] AS model, count() AS requests,
		sum(toInt64OrZero(fields['prompt_tokens'])) AS tin, sum(toInt64OrZero(fields['completion_tokens'])) AS tout,
		sum(toFloat64OrZero(fields['cost_usd'])) AS cost, countIf(fields['status'] != '200') AS failed
		FROM events WHERE index = '%s' AND _time >= now() - INTERVAL %d DAY GROUP BY agent, model ORDER BY cost DESC, requests DESC LIMIT 200`, Index, days))
	if err != nil {
		return nil, err
	}
	out := []map[string]any{}
	for _, r := range res.Rows {
		out = append(out, map[string]any{"agent": r[0], "model": r[1], "requests": toF(r[2]), "tokens_in": toF(r[3]), "tokens_out": toF(r[4]), "cost_usd": toF(r[5]), "failed": toF(r[6])})
	}
	return out, nil
}

func toF(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	case int64:
		return float64(x)
	case int:
		return float64(x)
	}
	return 0
}

// UpsertLocal adds or refreshes a provider for a model server running on
// this computer, keeping whatever the person changed (on or off, name). It
// reports whether anything changed.
func (s *Service) UpsertLocal(ctx context.Context, id, name, preset, baseURL string, models []string) (bool, error) {
	cfg, err := s.Config(ctx)
	if err != nil {
		return false, err
	}
	out := *cfg
	out.Providers = append([]Provider(nil), cfg.Providers...)
	found := false
	for i := range out.Providers {
		p := &out.Providers[i]
		if p.ID != id {
			continue
		}
		found = true
		if p.BaseURL == strings.TrimRight(baseURL, "/") && strings.Join(p.Models, "\n") == strings.Join(models, "\n") {
			return false, nil
		}
		p.BaseURL, p.Models, p.Local = baseURL, models, true
	}
	if !found {
		out.Providers = append(out.Providers, Provider{ID: id, Name: name, Preset: preset, BaseURL: baseURL, Models: models, Local: true, Enabled: true})
	}
	// Keys are already sealed here; Save would treat them as new plain keys.
	if err := out.Validate(); err != nil {
		return false, err
	}
	b, err := json.Marshal(&out)
	if err != nil {
		return false, err
	}
	if err := s.st.SetSetting(ctx, cfgKey, string(b)); err != nil {
		return false, err
	}
	s.mu.Lock()
	s.cfg, s.cfgAt = &out, time.Now()
	s.mu.Unlock()
	return true, nil
}
