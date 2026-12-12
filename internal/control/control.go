// Package control is Daru's control center: it installs, starts, stops,
// configures and connects the programs Daru works with (local model
// servers, AI agents, the globe), using the same component scripts the
// installer runs. Everything runs as the account Daru runs as.
package control

import (
	"bufio"
	"bytes"
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed components/*.sh components/*.js
var scripts embed.FS

// Setting is one option of a component, stored in its env file.
type Setting struct {
	Key     string   `json:"key"`
	Label   string   `json:"label"`
	Help    string   `json:"help,omitempty"`
	Type    string   `json:"type"` // text, number, bool, select, secret
	Default string   `json:"default,omitempty"`
	Options []string `json:"options,omitempty"`
}

// Link connects a running model server to the AI gateway.
type Link struct {
	ProviderID string `json:"provider_id"`
	Name       string `json:"name"`
	Preset     string `json:"preset"`
	HostKey    string `json:"-"` // setting holding host or host:port
	PortKey    string `json:"-"`
	Host       string `json:"-"`
	Port       string `json:"-"`
}

// Component is something the control center manages.
type Component struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Group    string    `json:"group"`
	About    string    `json:"about"`
	Script   string    `json:"-"`
	Unit     string    `json:"unit,omitempty"`
	Settings []Setting `json:"settings,omitempty"`
	Link     *Link     `json:"link,omitempty"`
	Models   string    `json:"models,omitempty"` // ollama, gguf, hf
	RootCmd  string    `json:"root_cmd,omitempty"`
	Needs    []string  `json:"needs,omitempty"`
}

// Components is the registry, in display order.
var Components = []Component{
	{ID: "ollama", Name: "Ollama", Group: "Local AI models", Script: "ollama.sh", Unit: "daru-ollama.service", Models: "ollama",
		About: "Runs open models on this computer. Pull a model by name (for example qwen3:4b) and it is ready for the agents.",
		Link:  &Link{ProviderID: "ollama", Name: "Ollama (this computer)", Preset: "ollama", HostKey: "OLLAMA_HOST", Host: "127.0.0.1:11434"},
		Settings: []Setting{
			{Key: "OLLAMA_HOST", Label: "Address", Type: "text", Default: "127.0.0.1:11434", Help: "Keep 127.0.0.1 so only this computer can use it."},
			{Key: "OLLAMA_CONTEXT_LENGTH", Label: "Context length (tokens)", Type: "number", Default: "16384", Help: "Agents need at least 16384; more uses more memory."},
			{Key: "OLLAMA_KEEP_ALIVE", Label: "Keep a model loaded for", Type: "text", Default: "10m", Help: "For example 5m, 1h, or -1 for always."},
			{Key: "OLLAMA_MAX_LOADED_MODELS", Label: "Models loaded at once", Type: "number", Default: "1"},
			{Key: "OLLAMA_NUM_PARALLEL", Label: "Requests at once per model", Type: "number", Default: "1"},
			{Key: "OLLAMA_VULKAN", Label: "Use the GPU through Vulkan", Type: "bool", Default: "0", Help: "Experimental; for GPUs without CUDA or ROCm."},
			{Key: "OLLAMA_FLASH_ATTENTION", Label: "Flash attention", Type: "bool", Default: "0"},
		}},
	{ID: "llamacpp", Name: "llama.cpp server", Group: "Local AI models", Script: "llamacpp.sh", Unit: "daru-llamacpp.service", Models: "gguf",
		About: "Serves GGUF model files. Download any GGUF from Hugging Face here; every file in the models folder is offered, loaded when first used.",
		Link:  &Link{ProviderID: "llamacpp", Name: "llama.cpp (this computer)", Preset: "llamacpp", HostKey: "LLAMA_ARG_HOST", PortKey: "LLAMA_ARG_PORT", Host: "127.0.0.1", Port: "8080"},
		Settings: []Setting{
			{Key: "LLAMA_ARG_PORT", Label: "Port", Type: "number", Default: "8080"},
			{Key: "LLAMA_ARG_CTX_SIZE", Label: "Context length (tokens)", Type: "number", Default: "16384"},
			{Key: "LLAMA_ARG_N_GPU_LAYERS", Label: "Layers on the GPU", Type: "number", Default: "99", Help: "0 keeps everything on the CPU."},
			{Key: "LLAMA_ARG_MODELS_MAX", Label: "Models loaded at once", Type: "number", Default: "1"},
			{Key: "LLAMA_ARG_THREADS", Label: "CPU threads", Type: "number", Help: "Empty lets llama.cpp choose."},
			{Key: "LLAMA_ARG_JINJA", Label: "Chat templates with tool calling", Type: "bool", Default: "1", Help: "Needed for agents."},
			{Key: "LLAMA_ARG_FLASH_ATTN", Label: "Flash attention", Type: "select", Options: []string{"auto", "on", "off"}, Default: "auto"},
		}},
	{ID: "vllm", Name: "vLLM", Group: "Local AI models", Script: "vllm.sh", Unit: "daru-vllm.service", Models: "hf",
		About: "A fast server for Hugging Face models. Best on an NVIDIA GPU; on the CPU it suits small models.",
		Link:  &Link{ProviderID: "vllm", Name: "vLLM (this computer)", Preset: "vllm", HostKey: "VLLM_HOST", PortKey: "VLLM_PORT", Host: "127.0.0.1", Port: "8000"},
		Settings: []Setting{
			{Key: "VLLM_MODEL", Label: "Model (Hugging Face name)", Type: "text", Default: "Qwen/Qwen3-0.6B", Help: "Downloaded on first start, for example Qwen/Qwen3-1.7B."},
			{Key: "VLLM_PORT", Label: "Port", Type: "number", Default: "8000"},
			{Key: "VLLM_MAX_MODEL_LEN", Label: "Context length (tokens)", Type: "number", Default: "8192"},
			{Key: "VLLM_CPU_KVCACHE_SPACE", Label: "Memory for the cache on CPU (GB)", Type: "number", Default: "4"},
			{Key: "VLLM_EXTRA_ARGS", Label: "Extra options", Type: "text", Default: "--enable-auto-tool-choice --tool-call-parser hermes", Help: "Passed to vllm serve."},
			{Key: "HF_TOKEN", Label: "Hugging Face token", Type: "secret", Help: "Only for gated models."},
		}},
	{ID: "hermes", Name: "Hermes Agent", Group: "AI agents", Script: "hermes.sh",
		About: "Nous Research's agent, with browser and computer use. Daru runs it on the Agents page."},
	{ID: "openclaw", Name: "OpenClaw", Group: "AI agents", Script: "openclaw.sh", Needs: []string{"node"},
		About: "An agent that works through tools and apps. Daru runs it on the Agents page."},
	{ID: "worldview", Name: "God's Eye View", Group: "Apps", Script: "worldview.sh", Unit: "daru-worldview.service", Needs: []string{"node"},
		About: "The live 3D globe on the World view page.",
		Settings: []Setting{
			{Key: "PORT", Label: "Port", Type: "number", Default: "4173", Help: "If you change it, also set DARU_WORLDVIEW_URL in Daru settings."},
		}},
	{ID: "node", Name: "Node.js", Group: "Apps", Script: "node.sh", About: "Needed by OpenClaw and God's Eye View."},
	{ID: "suricata", Name: "Network monitor (Suricata)", Group: "Needs administrator", About: "Watches network traffic for attacks. Installing it needs your password once.",
		RootCmd: "sudo bash ~/.daru/components/setup-suricata.sh"},
	{ID: "recon", Name: "Security scanners", Group: "Needs administrator", About: "nmap and the other scan tools on the Scans page. Installing them needs your password once.",
		RootCmd: "bash ~/.daru/components/install-recon-tools.sh"},
}

// Find returns a component by id.
func Find(id string) *Component {
	for i := range Components {
		if Components[i].ID == id {
			return &Components[i]
		}
	}
	return nil
}

// Status is a component's current state.
type Status struct {
	Component
	Installed bool   `json:"installed"`
	Active    string `json:"active,omitempty"`  // active, inactive, failed, activating
	Enabled   string `json:"enabled,omitempty"` // enabled, disabled
	Version   string `json:"version,omitempty"`
	Job       *Job   `json:"job,omitempty"`
	Endpoint  string `json:"endpoint,omitempty"`
}

// Job is a long action running in the background (install, pull...).
type Job struct {
	ID       string  `json:"id"`
	Comp     string  `json:"component"`
	Action   string  `json:"action"`
	Started  string  `json:"started"`
	Ended    string  `json:"ended,omitempty"`
	Running  bool    `json:"running"`
	OK       bool    `json:"ok"`
	Progress float64 `json:"progress"` // 0..1 when known
	Message  string  `json:"message,omitempty"`
	logPath  string
	cancel   context.CancelFunc
}

// Center runs the control center.
type Center struct {
	log  *slog.Logger
	home string // ~/.daru
	dir  string // where component scripts are written

	mu       sync.Mutex
	jobs     map[string]*Job
	versions map[string]string
	verAt    time.Time
}

// New writes the embedded component scripts to ~/.daru/components.
func New(log *slog.Logger, daruHome string) (*Center, error) {
	c := &Center{log: log, home: daruHome, dir: filepath.Join(daruHome, "components"), jobs: map[string]*Job{}, versions: map[string]string{}}
	for _, d := range []string{c.dir, filepath.Join(daruHome, "services"), filepath.Join(daruHome, "models"), filepath.Join(daruHome, "jobs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
	}
	err := fs.WalkDir(scripts, "components", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := scripts.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(c.dir, filepath.Base(p)), b, 0o700) // #nosec G306 -- scripts must be executable; owner only
	})
	return c, err
}

var reUnit = regexp.MustCompile(`^daru-[a-z0-9-]+\.service$`)

func (c *Center) run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed programs (systemctl, journalctl, bash with Daru's own scripts)
	cmd.Env = c.env()
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (c *Center) env() []string {
	home, _ := os.UserHomeDir()
	env := []string{}
	for _, e := range os.Environ() {
		k := strings.SplitN(e, "=", 2)[0]
		if k == "PATH" || strings.HasPrefix(k, "DARU_") {
			continue
		}
		env = append(env, e)
	}
	return append(env, "PATH="+filepath.Join(home, ".local", "bin")+":"+filepath.Join(home, ".local", "opt", "node", "bin")+":/usr/local/bin:/usr/bin:/bin:/usr/sbin")
}

func (c *Center) script(comp *Component) string { return filepath.Join(c.dir, comp.Script) }

// List returns every component's state.
func (c *Center) List(ctx context.Context) []Status {
	refresh := false
	c.mu.Lock()
	if time.Since(c.verAt) > 2*time.Minute {
		refresh = true
		c.verAt = time.Now()
	}
	c.mu.Unlock()
	out := make([]Status, len(Components))
	var wg sync.WaitGroup
	for i := range Components {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			out[i] = c.status(ctx, &Components[i], refresh)
		}(i)
	}
	wg.Wait()
	return out
}

func (c *Center) status(ctx context.Context, comp *Component, refreshVersion bool) Status {
	st := Status{Component: *comp}
	st.Job = c.lastJob(comp.ID)
	switch comp.ID {
	case "suricata":
		_, err := exec.LookPath("suricata")
		st.Installed = err == nil
		if st.Installed {
			st.Active, _ = c.run(ctx, 5*time.Second, "systemctl", "is-active", "suricata.service")
		}
		return st
	case "recon":
		_, err := exec.LookPath("nmap")
		st.Installed = err == nil
		return st
	}
	if comp.Script == "" {
		return st
	}
	out, _ := c.run(ctx, 20*time.Second, "bash", c.script(comp), "status")
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(l, "=")
		switch k {
		case "installed":
			st.Installed = v == "yes"
		case "active":
			st.Active = v
		case "enabled":
			st.Enabled = v
		}
	}
	c.mu.Lock()
	v, ok := c.versions[comp.ID]
	c.mu.Unlock()
	if st.Installed && (refreshVersion || !ok) {
		v, _ = c.run(ctx, 30*time.Second, "bash", c.script(comp), "version")
		c.mu.Lock()
		c.versions[comp.ID] = v
		c.mu.Unlock()
	}
	if st.Installed {
		st.Version = firstLine(v)
	}
	if comp.Link != nil {
		st.Endpoint = c.Endpoint(comp)
	}
	return st
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return strings.TrimSpace(s)
}

// Endpoint is the OpenAI-compatible address of a model server.
func (c *Center) Endpoint(comp *Component) string {
	if comp.Link == nil {
		return ""
	}
	vals, _ := c.Settings(comp)
	host, port := comp.Link.Host, comp.Link.Port
	if v := vals[comp.Link.HostKey]; v != "" {
		host = v
	}
	if comp.Link.PortKey != "" {
		if v := vals[comp.Link.PortKey]; v != "" {
			port = v
		}
	}
	if port != "" && !strings.Contains(host, ":") {
		host += ":" + port
	}
	if host == "0.0.0.0" || strings.HasPrefix(host, "0.0.0.0:") {
		host = "127.0.0.1" + strings.TrimPrefix(host, "0.0.0.0")
	}
	return "http://" + host + "/v1"
}

// Act runs a quick service action.
func (c *Center) Act(ctx context.Context, id, action string) error {
	comp := Find(id)
	if comp == nil {
		return fmt.Errorf("unknown component")
	}
	switch action {
	case "install", "uninstall", "update":
		if comp.Script == "" {
			if action == "update" && isRoot() {
				_, err := c.startJob(comp.ID, action, func(ctx context.Context, j *Job, logf func(string)) error {
					return c.rootUpdate(ctx, logf, comp)
				})
				return err
			}
			return fmt.Errorf("%s needs administrator rights; run: %s", comp.Name, comp.RootCmd)
		}
		if j := c.lastJob("all"); j != nil && j.Running {
			return fmt.Errorf("wait for Update all to finish first")
		}
		a := action
		if a == "update" {
			a = "install"
		}
		_, err := c.startJob(comp.ID, action, func(ctx context.Context, j *Job, logf func(string)) error {
			for _, dep := range comp.Needs {
				if d := Find(dep); d != nil && a == "install" {
					if out, _ := c.run(ctx, 20*time.Second, "bash", c.script(d), "status"); !strings.Contains(out, "installed=yes") {
						logf("Installing " + d.Name + " first")
						if err := c.stream(ctx, logf, "bash", c.script(d), "install"); err != nil {
							return err
						}
					}
				}
			}
			return c.stream(ctx, logf, "bash", c.script(comp), a)
		})
		c.mu.Lock()
		c.verAt = time.Time{}
		c.mu.Unlock()
		return err
	case "start", "stop", "restart", "enable", "disable":
		if comp.Unit == "" || !reUnit.MatchString(comp.Unit) {
			return fmt.Errorf("%s is not a service", comp.Name)
		}
		args := []string{"--user", action, comp.Unit}
		if action == "enable" || action == "disable" {
			args = []string{"--user", action, comp.Unit}
		}
		out, err := c.run(ctx, 60*time.Second, "systemctl", args...)
		if err != nil {
			return fmt.Errorf("%s: %s", action, firstNonEmpty(out, err.Error()))
		}
		return nil
	}
	return fmt.Errorf("unknown action %q", action)
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

// Logs returns the service log and the latest job's output.
func (c *Center) Logs(ctx context.Context, id string) (map[string]string, error) {
	comp := Find(id)
	if comp == nil && id != "all" && id != "tools" {
		return nil, fmt.Errorf("unknown component")
	}
	out := map[string]string{}
	if comp != nil && comp.Unit != "" {
		s, _ := c.run(ctx, 15*time.Second, "journalctl", "--user", "-u", comp.Unit, "-n", "300", "--no-pager", "-o", "short-iso")
		out["service"] = s
	}
	if j := c.lastJob(id); j != nil {
		b, _ := os.ReadFile(j.logPath)
		if len(b) > 200000 {
			b = b[len(b)-200000:]
		}
		out["job"] = cleanProgress(string(b))
	}
	return out, nil
}

// cleanProgress keeps only the last state of lines redrawn with \r.
func cleanProgress(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if i := strings.LastIndex(l, "\r"); i >= 0 {
			l = l[i+1:]
		}
		b.WriteString(l + "\n")
	}
	return b.String()
}

// --- settings ---

func (c *Center) envPath(comp *Component) string {
	return filepath.Join(c.home, "services", comp.ID+".env")
}

// Settings reads a component's env file.
func (c *Center) Settings(comp *Component) (map[string]string, error) {
	vals := map[string]string{}
	b, err := os.ReadFile(c.envPath(comp))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(k), "#") {
			vals[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return vals, nil
}

var reValue = regexp.MustCompile(`^[^\n\r"\\` + "`" + `$]*$`)

// SaveSettings validates and writes settings, then restarts a running
// service so they take effect. Lines the schema does not know are kept.
func (c *Center) SaveSettings(ctx context.Context, id string, in map[string]string) (bool, error) {
	comp := Find(id)
	if comp == nil {
		return false, fmt.Errorf("unknown component")
	}
	known := map[string]Setting{}
	for _, s := range comp.Settings {
		known[s.Key] = s
	}
	cur, err := c.Settings(comp)
	if err != nil {
		return false, err
	}
	for k, v := range in {
		s, ok := known[k]
		if !ok {
			return false, fmt.Errorf("%s is not a setting of %s", k, comp.Name)
		}
		v = strings.TrimSpace(v)
		if len(v) > 2000 || !reValue.MatchString(v) {
			return false, fmt.Errorf("%s: quotes, $, backslashes and line breaks are not allowed", s.Label)
		}
		switch s.Type {
		case "number":
			if v != "" && !regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?$`).MatchString(v) {
				return false, fmt.Errorf("%s must be a number", s.Label)
			}
		case "bool":
			if v != "0" && v != "1" {
				return false, fmt.Errorf("%s must be on or off", s.Label)
			}
		case "select":
			okv := v == ""
			for _, o := range s.Options {
				okv = okv || o == v
			}
			if !okv {
				return false, fmt.Errorf("%s: pick one of %s", s.Label, strings.Join(s.Options, ", "))
			}
		case "secret":
			if v == "" {
				continue // empty keeps the stored secret
			}
			if v == "-" {
				v = ""
			}
		}
		cur[k] = v
	}
	// Rewrite: keep comments and unknown keys in place, update known ones.
	b, _ := os.ReadFile(c.envPath(comp))
	seen := map[string]bool{}
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		k, _, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(k)
		if ok && !strings.HasPrefix(k, "#") {
			if v, has := cur[k]; has {
				if v == "" {
					seen[k] = true
					continue
				}
				l = k + "=" + v
				seen[k] = true
			}
		}
		if l != "" {
			lines = append(lines, l)
		}
	}
	keys := make([]string, 0, len(cur))
	for k := range cur {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !seen[k] && cur[k] != "" {
			lines = append(lines, k+"="+cur[k])
		}
	}
	if err := os.WriteFile(c.envPath(comp), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil { // #nosec G703 -- path is Daru's own settings file or a configured file
		return false, err
	}
	if comp.Unit != "" {
		if a, _ := c.run(ctx, 5*time.Second, "systemctl", "--user", "is-active", comp.Unit); a == "active" || a == "activating" {
			return true, c.Act(ctx, id, "restart")
		}
	}
	return false, nil
}

// MaskedSettings returns settings for the browser, secrets hidden.
func (c *Center) MaskedSettings(comp *Component) map[string]string {
	vals, _ := c.Settings(comp)
	out := map[string]string{}
	for _, s := range comp.Settings {
		v := vals[s.Key]
		if s.Type == "secret" {
			if v != "" {
				v = "(stored)"
			}
		}
		out[s.Key] = v
	}
	return out
}

// --- jobs ---

func (c *Center) lastJob(comp string) *Job {
	c.mu.Lock()
	defer c.mu.Unlock()
	var last *Job
	for _, j := range c.jobs {
		if j.Comp == comp && (last == nil || j.Started > last.Started) {
			last = j
		}
	}
	if last == nil {
		return nil
	}
	cp := *last
	return &cp
}

// Jobs returns recent jobs, newest first.
func (c *Center) Jobs() []Job {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Job, 0, len(c.jobs))
	for _, j := range c.jobs {
		out = append(out, *j)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Started > out[b].Started })
	return out
}

// CancelJob stops a running job.
func (c *Center) CancelJob(id string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if j, ok := c.jobs[id]; ok && j.Running && j.cancel != nil {
		j.cancel()
		return true
	}
	return false
}

func (c *Center) startJob(comp, action string, fn func(ctx context.Context, j *Job, logf func(string)) error) (*Job, error) {
	c.mu.Lock()
	for _, j := range c.jobs {
		if j.Comp == comp && j.Running {
			c.mu.Unlock()
			return nil, fmt.Errorf("%s is already busy (%s)", comp, j.Action)
		}
	}
	id := fmt.Sprintf("%s-%s-%d", comp, action, time.Now().UnixMilli())
	ctx, cancel := context.WithCancel(context.Background())
	j := &Job{ID: id, Comp: comp, Action: action, Started: time.Now().UTC().Format(time.RFC3339), Running: true,
		logPath: filepath.Join(c.home, "jobs", id+".log"), cancel: cancel}
	c.jobs[id] = j
	// Keep the 40 newest jobs.
	if len(c.jobs) > 40 {
		var old []*Job
		for _, x := range c.jobs {
			if !x.Running {
				old = append(old, x)
			}
		}
		sort.Slice(old, func(a, b int) bool { return old[a].Started < old[b].Started })
		for i := 0; i < len(old) && len(c.jobs) > 40; i++ {
			delete(c.jobs, old[i].ID)
			_ = os.Remove(old[i].logPath)
		}
	}
	c.mu.Unlock()
	f, err := os.OpenFile(j.logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		cancel()
		return nil, err
	}
	logf := func(s string) {
		fmt.Fprintln(f, s)
		c.mu.Lock()
		j.Message = lastLine(s)
		if p, ok := progressFrom(s); ok {
			j.Progress = p
		}
		c.mu.Unlock()
	}
	go func() {
		defer cancel()
		defer f.Close()
		err := fn(ctx, j, func(s string) { logf(s) })
		c.mu.Lock()
		j.Running, j.Ended, j.OK = false, time.Now().UTC().Format(time.RFC3339), err == nil
		if err != nil {
			j.Message = err.Error()
		} else {
			j.Progress = 1
			if j.Message == "" {
				j.Message = "done"
			}
		}
		c.mu.Unlock()
		if err != nil {
			fmt.Fprintln(f, "[x] "+err.Error())
			c.log.Warn("control: job failed", "job", id, "err", err)
		} else {
			c.log.Info("control: job done", "job", id)
		}
	}()
	return j, nil
}

func lastLine(s string) string {
	s = strings.TrimRight(s, "\r\n")
	if i := strings.LastIndexAny(s, "\r\n"); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

var rePct = regexp.MustCompile(`([0-9]{1,3}(?:\.[0-9])?)%`)

// stream runs a command for a job, writing its output to the job log and
// reading percentages for the progress bar.
func (c *Center) stream(ctx context.Context, logf func(string), name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed programs (systemctl, journalctl, bash with Daru's own scripts)
	cmd.Env = c.env()
	pr, pw, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		return err
	}
	_ = pw.Close()
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	sc.Split(scanLinesOrCR)
	for sc.Scan() {
		if t := strings.TrimSpace(sc.Text()); t != "" {
			logf(t)
		}
	}
	_ = pr.Close()
	if err := cmd.Wait(); err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("cancelled")
		}
		return fmt.Errorf("%s %s failed: %v", filepath.Base(args[0]), strings.Join(args[1:], " "), err)
	}
	return nil
}

func scanLinesOrCR(data []byte, atEOF bool) (int, []byte, error) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		return i + 1, data[:i], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// progressFrom reads the last percentage from a line, if any.
func progressFrom(s string) (float64, bool) {
	m := rePct.FindAllStringSubmatch(s, -1)
	if len(m) == 0 {
		return 0, false
	}
	var f float64
	if _, err := fmt.Sscanf(m[len(m)-1][1], "%g", &f); err != nil || f < 0 || f > 100 {
		return 0, false
	}
	return f / 100, true
}
