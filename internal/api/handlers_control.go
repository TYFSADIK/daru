package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/control"
)

func (s *Server) registerControl(mux *http.ServeMux) {
	a := func(h http.HandlerFunc) http.HandlerFunc { return s.authed(auth.RoleAdmin, h) }
	mux.HandleFunc("GET /api/control", a(s.handleControlList))
	mux.HandleFunc("POST /api/control/connect", a(s.handleControlConnect))
	mux.HandleFunc("GET /api/control/hf-files", a(s.handleControlHFFiles))
	mux.HandleFunc("GET /api/control/hardware", a(s.handleControlHardware))
	mux.HandleFunc("POST /api/control/jobs/{job}/cancel", a(s.handleControlCancel))
	mux.HandleFunc("GET /api/control/daru-settings", a(s.handleDaruSettingsGet))
	mux.HandleFunc("PUT /api/control/daru-settings", a(s.handleDaruSettingsPut))
	mux.HandleFunc("POST /api/control/restart-daru", a(s.handleRestartDaru))
	mux.HandleFunc("POST /api/control/c/{id}/{action}", a(s.handleControlAct))
	mux.HandleFunc("GET /api/control/updates", a(s.handleControlUpdates))
	mux.HandleFunc("POST /api/control/update-all", a(s.handleControlUpdateAll))
	mux.HandleFunc("GET /api/control/tools", a(s.handleToolInventory))
	mux.HandleFunc("POST /api/control/tools/update", a(s.handleToolUpdate))
	mux.HandleFunc("GET /api/control/c/{id}/logs", a(s.handleControlLogs))
	mux.HandleFunc("GET /api/control/c/{id}/settings", a(s.handleControlSettings))
	mux.HandleFunc("PUT /api/control/c/{id}/settings", a(s.handleControlSettingsPut))
	mux.HandleFunc("GET /api/control/c/{id}/models", a(s.handleControlModels))
	mux.HandleFunc("POST /api/control/c/{id}/models", a(s.handleControlPull))
	mux.HandleFunc("DELETE /api/control/c/{id}/models", a(s.handleControlDeleteModel))
}

func (s *Server) ctl(w http.ResponseWriter) bool {
	if s.Control == nil {
		writeError(w, http.StatusServiceUnavailable, "the control center is off")
		return false
	}
	return true
}

func (s *Server) handleControlList(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"components": s.Control.List(r.Context()), "jobs": s.Control.Jobs()})
}

func (s *Server) handleControlUpdates(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1"
	ups := s.Control.Updates(r.Context(), refresh)
	daru := map[string]any{"version": s.Version, "latest": s.Control.DaruLatest(r.Context())}
	if v, l := s.Version, daru["latest"].(string); l != "" && v != "" {
		daru["available"] = map[bool]string{true: "no", false: "yes"}[strings.HasPrefix(v, l) || strings.Contains(v, "-g"+l) || strings.HasPrefix(l, v)]
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": ups, "daru": daru, "all": s.Control.LastJob("all")})
}

func (s *Server) handleControlUpdateAll(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	var in struct {
		OnlyNewer bool `json:"only_newer"`
	}
	_ = readJSON(r, &in, 1<<12)
	j, err := s.Control.UpdateAll(in.OnlyNewer)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "control.update-all", sessionFrom(r.Context()).Username, "only_newer", strconv.FormatBool(in.OnlyNewer))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": j})
}

func (s *Server) handleControlAct(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	id, action := r.PathValue("id"), r.PathValue("action")
	if err := s.Control.Act(r.Context(), id, action); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "control."+action, sessionFrom(r.Context()).Username, "component", id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleControlLogs(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	l, err := s.Control.Logs(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, l)
}

func (s *Server) handleControlSettings(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	c := control.Find(r.PathValue("id"))
	if c == nil {
		writeError(w, http.StatusNotFound, "unknown component")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": c.Settings, "values": s.Control.MaskedSettings(c)})
}

func (s *Server) handleControlSettingsPut(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	var in map[string]string
	if err := readJSON(r, &in, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	restarted, err := s.Control.SaveSettings(r.Context(), r.PathValue("id"), in)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	s.audit(r, "control.settings", sessionFrom(r.Context()).Username, "component", r.PathValue("id"), "keys", strings.Join(keys, ","))
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "restarted": restarted})
}

func (s *Server) handleControlModels(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	m, err := s.Control.Models(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": m})
}

func (s *Server) handleControlPull(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	var req struct {
		Name string `json:"name"`
		File string `json:"file"`
	}
	if err := readJSON(r, &req, 8*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	j, err := s.Control.Pull(r.Context(), r.PathValue("id"), req.Name, req.File)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "control.pull", sessionFrom(r.Context()).Username, "component", r.PathValue("id"), "model", req.Name+" "+req.File)
	writeJSON(w, http.StatusOK, j)
}

func (s *Server) handleControlDeleteModel(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	name := r.URL.Query().Get("name")
	if err := s.Control.DeleteModel(r.Context(), r.PathValue("id"), name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "control.delete_model", sessionFrom(r.Context()).Username, "component", r.PathValue("id"), "model", name)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleControlHFFiles(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	f, err := s.Control.RepoFiles(r.Context(), strings.TrimSpace(r.URL.Query().Get("repo")))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": f})
}

func (s *Server) handleControlCancel(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	if !s.Control.CancelJob(r.PathValue("job")) {
		writeError(w, http.StatusNotFound, "that job is not running")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
}

func (s *Server) handleControlConnect(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) || s.AI == nil {
		writeError(w, http.StatusServiceUnavailable, "the AI gateway is off")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"connected": s.Control.Connect(r.Context(), s.AI)})
}

func (s *Server) handleDaruSettingsGet(w http.ResponseWriter, r *http.Request) {
	vals, err := control.DaruValues()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": control.DaruSettings, "values": vals})
}

func (s *Server) handleDaruSettingsPut(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if err := readJSON(r, &in, 64*1024); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := control.SaveDaru(in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	s.audit(r, "daru.settings", sessionFrom(r.Context()).Username, "keys", strings.Join(keys, ","))
	writeJSON(w, http.StatusOK, map[string]any{"saved": true, "restart_needed": true})
}

func (s *Server) handleRestartDaru(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	s.audit(r, "daru.restart", sessionFrom(r.Context()).Username)
	if err := s.Control.RestartDaru(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"restarting": true})
}

func (s *Server) handleControlHardware(w http.ResponseWriter, r *http.Request) {
	if !s.ctl(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.Control.Hardware(r.Context()))
}
