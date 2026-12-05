package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/TYFSADIK/daru/internal/agents"
	"github.com/TYFSADIK/daru/internal/ai"
	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/store"
)

// AgentUser is the Daru account the AI agents act as.
const AgentUser = "agents"

func (s *Server) registerAgents(mux *http.ServeMux) {
	if s.AI != nil {
		mux.Handle(ai.Prefix+"/", s.AI)
	}
	mux.HandleFunc("GET /api/ai", s.authed(auth.RoleAdmin, s.handleAIGet))
	mux.HandleFunc("PUT /api/ai", s.authed(auth.RoleAdmin, s.handleAIPut))
	mux.HandleFunc("POST /api/ai/models", s.authed(auth.RoleAdmin, s.handleAIModels))
	mux.HandleFunc("POST /api/ai/switch", s.authed(auth.RoleAdmin, s.handleAISwitch))
	mux.HandleFunc("POST /api/ai/chat", s.authed(auth.RoleAdmin, s.handleAIChat))
	mux.HandleFunc("GET /api/agents", s.authed(auth.RoleAdmin, s.handleAgentsGet))
	mux.HandleFunc("PUT /api/agents/settings", s.authed(auth.RoleAdmin, s.handleAgentsSettings))
	mux.HandleFunc("POST /api/agents/conversations", s.authed(auth.RoleAdmin, s.handleAgentsStart))
	mux.HandleFunc("GET /api/agents/conversations/{id}", s.authed(auth.RoleAdmin, s.handleAgentsConv))
	mux.HandleFunc("POST /api/agents/conversations/{id}/message", s.authed(auth.RoleAdmin, s.handleAgentsSay))
	mux.HandleFunc("POST /api/agents/conversations/{id}/stop", s.authed(auth.RoleAdmin, s.handleAgentsStop))
	mux.HandleFunc("POST /api/agents/conversations/{id}/root", s.authed(auth.RoleAdmin, s.handleAgentsRoot))
	mux.HandleFunc("POST /api/agents/stop-all", s.authed(auth.RoleAdmin, s.handleAgentsStopAll))
}

// agentGuard keeps the agents' own account away from the few controls that
// keep the person in charge: spending, the off switch, the agents' own
// settings, scan permissions and user accounts. Everything else in Daru is
// open to them.
func (s *Server) agentGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && personOnly(r.URL.Path) {
			if sess, _ := s.session(r); sess != nil && sess.Username == AgentUser {
				writeError(w, http.StatusForbidden, "only a person can change this; ask them in the conversation")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func personOnly(p string) bool {
	if strings.HasPrefix(p, "/api/agents/conversations/") && strings.HasSuffix(p, "/root") {
		return false
	}
	for _, pre := range []string{"/api/ai", "/api/agents", "/api/admin/allowlist", "/api/admin/users", "/api/control/daru-settings", "/api/control/restart-daru", "/api/traffic/allow-phone", "/api/wifi"} {
		if p == pre || strings.HasPrefix(p, pre+"/") {
			return true
		}
	}
	return false
}

func (s *Server) handleAIGet(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	cfg, err := s.AI.Masked(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	usage, _ := s.AI.Usage(r.Context(), days)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "config": cfg, "presets": ai.Presets, "spent_today": s.AI.SpentToday(r.Context()),
		"paused": s.AI.Paused(), "usage": usage})
}

func (s *Server) handleAIPut(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		writeError(w, http.StatusServiceUnavailable, "the AI gateway is off")
		return
	}
	var cfg ai.Config
	if err := readJSON(r, &cfg, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.AI.Save(r.Context(), &cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ids := make([]string, 0, len(cfg.Providers))
	for _, p := range cfg.Providers {
		ids = append(ids, p.ID)
	}
	s.audit(r, "ai.config", sessionFrom(r.Context()).Username, "providers", strings.Join(ids, ","), "cap", strconv.FormatFloat(cfg.DailyCapUSD, 'f', 2, 64))
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

// handleAIModels asks a provider which models it has. The key may be typed
// in (not saved yet) or taken from the stored provider.
func (s *Server) handleAIModels(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		writeError(w, http.StatusServiceUnavailable, "the AI gateway is off")
		return
	}
	var p ai.Provider
	if err := readJSON(r, &p, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	key := strings.TrimSpace(p.APIKey)
	p.APIKey = ""
	if key == "" {
		if cfg, err := s.AI.Config(r.Context()); err == nil {
			for _, sp := range cfg.Providers {
				if sp.ID == p.ID {
					p.APIKey = sp.APIKey
				}
			}
		}
	}
	tmp := ai.Config{Providers: []ai.Provider{p}}
	if err := tmp.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	models, err := s.AI.ListRemote(r.Context(), tmp.Providers[0], key)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models})
}

// handleAISwitch is the off switch: off refuses every model request and
// stops every running conversation.
func (s *Server) handleAISwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		On bool `json:"on"`
	}
	if err := readJSON(r, &req, 1024); err != nil || s.AI == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	s.AI.SetPaused(!req.On)
	stopped := 0
	if !req.On && s.Agents != nil {
		stopped = s.Agents.StopAll()
	}
	s.audit(r, "ai.switch", sessionFrom(r.Context()).Username, "on", strconv.FormatBool(req.On))
	writeJSON(w, http.StatusOK, map[string]any{"on": req.On, "stopped": stopped})
}

func (s *Server) handleAgentsGet(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	st, err := s.Agents.Settings(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	list, err := s.Agents.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": true, "settings": st, "installed": s.Agents.Installed(st),
		"default_commands": agents.DefaultCommands, "conversations": list})
}

func (s *Server) handleAgentsSettings(w http.ResponseWriter, r *http.Request) {
	var st agents.Settings
	if err := readJSON(r, &st, 64*1024); err != nil || s.Agents == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.Agents.SaveSettings(r.Context(), &st); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "agents.settings", sessionFrom(r.Context()).Username, "hermes", st.Hermes.Model, "openclaw", st.OpenClaw.Model)
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

func (s *Server) handleAgentsStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Task string `json:"task"`
	}
	if err := readJSON(r, &req, 64*1024); err != nil || s.Agents == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if s.AI != nil && s.AI.Paused() {
		writeError(w, http.StatusConflict, "the AI switch is off; turn it on first")
		return
	}
	user := sessionFrom(r.Context()).Username
	c, err := s.Agents.Start(r.Context(), req.Task, user)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "agents.start", user, "conversation", c.ID)
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleAgentsConv(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil {
		writeError(w, http.StatusNotFound, "agents are off")
		return
	}
	after, _ := strconv.Atoi(r.URL.Query().Get("after"))
	c, err := s.Agents.Get(r.Context(), r.PathValue("id"), after)
	if errors.Is(err, agents.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such conversation")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Server) handleAgentsSay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text string `json:"text"`
	}
	if err := readJSON(r, &req, 64*1024); err != nil || s.Agents == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if s.AI != nil && s.AI.Paused() {
		writeError(w, http.StatusConflict, "the AI switch is off; turn it on first")
		return
	}
	user := sessionFrom(r.Context()).Username
	if err := s.Agents.Say(r.Context(), r.PathValue("id"), req.Text, user); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, agents.ErrNotFound) {
			code = http.StatusNotFound
		}
		writeError(w, code, err.Error())
		return
	}
	s.audit(r, "agents.message", user, "conversation", r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]any{"sent": true})
}

func (s *Server) handleAgentsStop(w http.ResponseWriter, r *http.Request) {
	if s.Agents == nil || !s.Agents.Stop(r.PathValue("id")) {
		writeError(w, http.StatusNotFound, "that conversation is not running")
		return
	}
	s.audit(r, "agents.stop", sessionFrom(r.Context()).Username, "conversation", r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]any{"stopped": true})
}

func (s *Server) handleAgentsStopAll(w http.ResponseWriter, r *http.Request) {
	n := 0
	if s.Agents != nil {
		n = s.Agents.StopAll()
	}
	s.audit(r, "agents.stop_all", sessionFrom(r.Context()).Username, "stopped", strconv.Itoa(n))
	writeJSON(w, http.StatusOK, map[string]any{"stopped": n})
}

// handleAgentsRoot records an agent asking the person to run something as
// root, and tells the person.
func (s *Server) handleAgentsRoot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent   string `json:"agent"`
		Command string `json:"command"`
		Reason  string `json:"reason"`
	}
	if err := readJSON(r, &req, 64*1024); err != nil || s.Agents == nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	id := r.PathValue("id")
	if err := s.Agents.RootRequest(r.Context(), id, req.Agent, req.Command, req.Reason); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "agents.root_request", sessionFrom(r.Context()).Username, "conversation", id, "agent", req.Agent)
	if s.Notify != nil {
		s.Notify.Enqueue(store.NotableEvent{RuleName: "An AI agent asks you to run a command as root", Severity: "medium", Entity: req.Agent,
			Detail: "Command: " + req.Command + "\nWhy: " + req.Reason + "\nOpen Daru, Agents, to decide. Run it yourself only if you understand it."})
	}
	writeJSON(w, http.StatusOK, map[string]any{"asked": true})
}

// handleAIChat lets a person try any model from the browser. It goes through
// the gateway like the agents do (same cap, switch and log), as "playground".
func (s *Server) handleAIChat(w http.ResponseWriter, r *http.Request) {
	if s.AI == nil {
		writeError(w, http.StatusServiceUnavailable, "the AI gateway is off")
		return
	}
	var in struct {
		Model       string            `json:"model"`
		Messages    []json.RawMessage `json:"messages"`
		Temperature *float64          `json:"temperature,omitempty"`
		MaxTokens   int               `json:"max_tokens,omitempty"`
	}
	if err := readJSON(r, &in, 4<<20); err != nil || in.Model == "" || len(in.Messages) == 0 || len(in.Messages) > 200 {
		writeError(w, http.StatusBadRequest, "pick a model and write a message")
		return
	}
	body := map[string]any{"model": in.Model, "messages": in.Messages, "stream": true, "stream_options": map[string]any{"include_usage": true}}
	if in.Temperature != nil {
		body["temperature"] = *in.Temperature
	}
	if in.MaxTokens > 0 {
		body["max_tokens"] = in.MaxTokens
	}
	key, err := s.AI.AgentKey(r.Context(), "playground")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not prepare the gateway key")
		return
	}
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, ai.Prefix+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.RemoteAddr = "127.0.0.1:0"
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	s.AI.ServeHTTP(w, req)
}
