package api

import (
	"context"
	"net/http"
	"os"
	"runtime"
	"sort"
	"time"

	"github.com/TYFSADIK/daru/internal/auth"
	"github.com/TYFSADIK/daru/internal/store"
)

// overviewRanges are the windows the overview page offers, with the
// timeline bucket width that keeps each chart around 24 to 48 bars.
var overviewRanges = map[string]struct{ window, bucket time.Duration }{
	"1h":  {time.Hour, 2 * time.Minute},
	"24h": {24 * time.Hour, time.Hour},
	"7d":  {7 * 24 * time.Hour, 6 * time.Hour},
	"30d": {30 * 24 * time.Hour, 24 * time.Hour},
}

// overviewTimeout bounds the whole rollup, so a slow ClickHouse cannot pin
// the home page open.
const overviewTimeout = 20 * time.Second

// handleOverview serves GET /api/overview?range=24h: the home page rollup.
// Event figures cover only the indexes the caller may search. Admins also
// get ClickHouse storage, account and sign in activity, and process facts.
func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r.Context())
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "24h"
	}
	win, ok := overviewRanges[rng]
	if !ok {
		writeError(w, http.StatusBadRequest, "range must be one of 1h, 24h, 7d, 30d")
		return
	}
	sc, err := s.scopeFor(r.Context(), sess.Username)
	if err != nil {
		s.Log.Warn("could not resolve index access", "err", err)
		writeError(w, http.StatusInternalServerError, "could not resolve index access")
		return
	}
	opts := store.OverviewOptions{
		Range:      rng,
		Window:     win.window,
		Bucket:     win.bucket,
		AllIndexes: sc.all,
		Admin:      roleAtLeast(sess.Role, auth.RoleAdmin),
	}
	if !sc.all {
		for name, allowed := range sc.allowed {
			if allowed {
				opts.Indexes = append(opts.Indexes, name)
			}
		}
		sort.Strings(opts.Indexes)
	}

	ctx, cancel := context.WithTimeout(r.Context(), overviewTimeout)
	defer cancel()
	ov := s.Store.Overview(ctx, opts)

	resp := map[string]any{"overview": ov}
	if opts.Admin {
		resp["process"] = s.processInfo()
	}
	writeJSON(w, http.StatusOK, resp)
}

// processInfo reports facts about this Daru process for the admin view.
func (s *Server) processInfo() map[string]any {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	host, _ := os.Hostname()
	info := map[string]any{
		"version":         s.Version,
		"go_version":      runtime.Version(),
		"os_arch":         runtime.GOOS + "/" + runtime.GOARCH,
		"hostname":        host,
		"pid":             os.Getpid(),
		"running_as_root": os.Geteuid() == 0,
		"goroutines":      runtime.NumGoroutine(),
		"heap_bytes":      mem.HeapAlloc,
		"sys_bytes":       mem.Sys,
		"cpus":            runtime.NumCPU(),
		"ingest_max_eps":  limitOr(s.IngestMaxEPS, DefaultIngestMaxEPS),
	}
	if s.metrics != nil {
		info["uptime_seconds"] = int64(time.Since(s.metrics.start).Seconds())
		info["started_at"] = s.metrics.start.UTC().Format(time.RFC3339)
	}
	return info
}
