package control

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Model is one model a local server has.
type Model struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified string `json:"modified,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

var httpc = &http.Client{Timeout: 30 * time.Second}

func (c *Center) ollamaBase() string {
	ep := c.Endpoint(Find("ollama"))
	return strings.TrimSuffix(ep, "/v1")
}

// Models lists what a model server has.
func (c *Center) Models(ctx context.Context, id string) ([]Model, error) {
	switch id {
	case "ollama":
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.ollamaBase()+"/api/tags", nil)
		resp, err := httpc.Do(req)
		if err != nil {
			return nil, fmt.Errorf("start Ollama first; it is not running")
		}
		defer resp.Body.Close()
		var r struct {
			Models []struct {
				Name       string `json:"name"`
				Size       int64  `json:"size"`
				ModifiedAt string `json:"modified_at"`
				Details    struct {
					ParameterSize     string `json:"parameter_size"`
					QuantizationLevel string `json:"quantization_level"`
					Family            string `json:"family"`
				} `json:"details"`
			} `json:"models"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
			return nil, err
		}
		out := []Model{}
		for _, m := range r.Models {
			out = append(out, Model{Name: m.Name, Size: m.Size, Modified: m.ModifiedAt,
				Detail: strings.Trim(strings.Join([]string{m.Details.Family, m.Details.ParameterSize, m.Details.QuantizationLevel}, " "), " ")})
		}
		return out, nil
	case "llamacpp":
		dir := c.modelsDir()
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		out := []Model{}
		for _, e := range ents {
			if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".gguf") {
				continue
			}
			info, _ := e.Info()
			out = append(out, Model{Name: strings.TrimSuffix(e.Name(), ".gguf"), Size: info.Size(), Modified: info.ModTime().UTC().Format(time.RFC3339), Detail: e.Name()})
		}
		return out, nil
	case "vllm":
		home, _ := os.UserHomeDir()
		hub := filepath.Join(home, ".cache", "huggingface", "hub")
		ents, _ := os.ReadDir(hub)
		out := []Model{}
		for _, e := range ents {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), "models--") {
				continue
			}
			name := strings.Replace(strings.TrimPrefix(e.Name(), "models--"), "--", "/", 1)
			out = append(out, Model{Name: name, Size: dirSize(filepath.Join(hub, e.Name())), Detail: "downloaded"})
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s has no model list", id)
}

func dirSize(p string) int64 {
	var n int64
	_ = filepath.Walk(p, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && info.Mode().IsRegular() {
			n += info.Size()
		}
		return nil
	})
	return n
}

func (c *Center) modelsDir() string {
	vals, _ := c.Settings(Find("llamacpp"))
	if d := vals["LLAMA_ARG_MODELS_DIR"]; d != "" {
		return d
	}
	return filepath.Join(c.home, "models")
}

var reOllamaName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,150}(:[a-zA-Z0-9._-]{1,80})?$`)
var reRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
var reFile = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._ /-]{0,250}\.gguf$`)

// Pull downloads a model: an Ollama name, or a GGUF file from a Hugging
// Face repository. It runs as a job with progress.
func (c *Center) Pull(ctx context.Context, id, name, file string) (*Job, error) {
	switch id {
	case "ollama":
		name = strings.TrimSpace(name)
		if !reOllamaName.MatchString(name) {
			return nil, fmt.Errorf("model names look like qwen3:4b or llama3.2")
		}
		return c.startJob("ollama", "pull "+name, func(ctx context.Context, j *Job, logf func(string)) error {
			body, _ := json.Marshal(map[string]any{"model": name, "stream": true})
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, c.ollamaBase()+"/api/pull", strings.NewReader(string(body)))
			resp, err := (&http.Client{}).Do(req)
			if err != nil {
				return fmt.Errorf("start Ollama first; it is not running")
			}
			defer resp.Body.Close()
			sc := bufio.NewScanner(resp.Body)
			last := ""
			for sc.Scan() {
				var ev struct {
					Status    string `json:"status"`
					Completed int64  `json:"completed"`
					Total     int64  `json:"total"`
					Error     string `json:"error"`
				}
				if json.Unmarshal(sc.Bytes(), &ev) != nil {
					continue
				}
				if ev.Error != "" {
					return fmt.Errorf("%s", ev.Error)
				}
				msg := ev.Status
				if ev.Total > 0 {
					msg = fmt.Sprintf("%s %.1f%% of %s", ev.Status, 100*float64(ev.Completed)/float64(ev.Total), human(ev.Total))
				}
				if msg != last {
					logf(msg)
					last = msg
				}
			}
			if !strings.Contains(last, "success") {
				return fmt.Errorf("the download stopped: %s", last)
			}
			return nil
		})
	case "llamacpp":
		repo, file := strings.TrimSpace(name), strings.TrimSpace(file)
		if !reRepo.MatchString(repo) || !reFile.MatchString(file) || strings.Contains(file, "..") {
			return nil, fmt.Errorf("give a Hugging Face repository (owner/name) and a .gguf file in it")
		}
		dest := filepath.Join(c.modelsDir(), filepath.Base(file))
		src := "https://huggingface.co/" + repo + "/resolve/main/" + (&url.URL{Path: file}).EscapedPath()
		return c.startJob("llamacpp", "download "+filepath.Base(file), func(ctx context.Context, j *Job, logf func(string)) error {
			return download(ctx, src, dest, c.hfToken(), logf)
		})
	}
	return nil, fmt.Errorf("%s cannot download models here", id)
}

func (c *Center) hfToken() string {
	vals, _ := c.Settings(Find("vllm"))
	return vals["HF_TOKEN"]
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KB", n/1024)
}

func download(ctx context.Context, src, dest, token string, logf func(string)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	tmp := dest + ".part"
	var have int64
	if st, err := os.Stat(tmp); err == nil {
		have = st.Size()
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		have = 0
	case http.StatusPartialContent:
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("this model needs a Hugging Face token (set it under vLLM settings) or accepting its license on huggingface.co")
	default:
		return fmt.Errorf("download failed: %s", resp.Status)
	}
	total := have + resp.ContentLength
	flag := os.O_CREATE | os.O_WRONLY
	if have > 0 {
		flag |= os.O_APPEND
	} else {
		flag |= os.O_TRUNC
	}
	f, err := os.OpenFile(tmp, flag, 0o600) // #nosec G304 -- path is Daru's own data folder or a configured file
	if err != nil {
		return err
	}
	buf := make([]byte, 1<<20)
	done := have
	lastLog := time.Time{}
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				_ = f.Close()
				return werr
			}
			done += int64(n)
			if time.Since(lastLog) > time.Second && total > 0 {
				logf(fmt.Sprintf("downloaded %s of %s, %.1f%%", human(done), human(total), 100*float64(done)/float64(total)))
				lastLog = time.Now()
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			_ = f.Close()
			return fmt.Errorf("download interrupted (it resumes if you start it again): %v", rerr)
		}
	}
	if err := f.Close(); err != nil {
		return err
	}
	if total > 0 && done != total {
		return fmt.Errorf("download incomplete (%s of %s); start it again to resume", human(done), human(total))
	}
	logf("saved " + filepath.Base(dest))
	return os.Rename(tmp, dest)
}

// DeleteModel removes a model from a local server.
func (c *Center) DeleteModel(ctx context.Context, id, name string) error {
	switch id {
	case "ollama":
		if !reOllamaName.MatchString(name) {
			return fmt.Errorf("bad model name")
		}
		body, _ := json.Marshal(map[string]string{"model": name})
		req, _ := http.NewRequestWithContext(ctx, http.MethodDelete, c.ollamaBase()+"/api/delete", strings.NewReader(string(body)))
		resp, err := httpc.Do(req)
		if err != nil {
			return fmt.Errorf("the Ollama server is not running")
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			return fmt.Errorf("the Ollama server answered %s", resp.Status)
		}
		return nil
	case "llamacpp":
		f := filepath.Base(name)
		if !strings.HasSuffix(f, ".gguf") {
			f += ".gguf"
		}
		if !reFile.MatchString(f) {
			return fmt.Errorf("bad file name")
		}
		return os.Remove(filepath.Join(c.modelsDir(), f))
	case "vllm":
		if !reRepo.MatchString(name) {
			return fmt.Errorf("bad model name")
		}
		home, _ := os.UserHomeDir()
		return os.RemoveAll(filepath.Join(home, ".cache", "huggingface", "hub", "models--"+strings.Replace(name, "/", "--", 1)))
	}
	return fmt.Errorf("%s has no models to delete", id)
}

// RepoFiles lists the GGUF files in a Hugging Face repository.
func (c *Center) RepoFiles(ctx context.Context, repo string) ([]Model, error) {
	if !reRepo.MatchString(repo) {
		return nil, fmt.Errorf("repositories look like owner/name, for example Qwen/Qwen3-4B-GGUF")
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://huggingface.co/api/models/"+repo+"/tree/main?recursive=true", nil)
	if t := c.hfToken(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("the Hugging Face site answered %s for %s", resp.Status, repo)
	}
	var files []struct {
		Type string `json:"type"`
		Path string `json:"path"`
		Size int64  `json:"size"`
		LFS  *struct {
			Size int64 `json:"size"`
		} `json:"lfs"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&files); err != nil {
		return nil, err
	}
	out := []Model{}
	for _, f := range files {
		if f.Type != "file" || !strings.HasSuffix(strings.ToLower(f.Path), ".gguf") {
			continue
		}
		size := f.Size
		if f.LFS != nil {
			size = f.LFS.Size
		}
		out = append(out, Model{Name: f.Path, Size: size})
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Size < out[b].Size })
	return out, nil
}

// --- connecting model servers to the AI gateway ---

// Gateway is the part of the AI gateway the control center needs.
type Gateway interface {
	UpsertLocal(ctx context.Context, id, name, preset, baseURL string, models []string) (bool, error)
}

// remoteModels asks an OpenAI-compatible server which models it offers.
func remoteModels(ctx context.Context, base string) ([]string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/models", nil)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return nil, err
	}
	out := []string{}
	for _, d := range r.Data {
		out = append(out, d.ID)
	}
	sort.Strings(out)
	return out, nil
}

// Connect registers every running local model server with the gateway.
func (c *Center) Connect(ctx context.Context, gw Gateway) []string {
	var changed []string
	for i := range Components {
		comp := &Components[i]
		if comp.Link == nil {
			continue
		}
		ep := c.Endpoint(comp)
		models, err := remoteModels(ctx, ep)
		if err != nil {
			continue // not running
		}
		if comp.ID == "llamacpp" {
			// The router lists files even before they load; also offer any
			// file the router has not picked up yet.
			if ms, err := c.Models(ctx, "llamacpp"); err == nil {
				seen := map[string]bool{}
				for _, m := range models {
					seen[m] = true
				}
				for _, m := range ms {
					if !seen[m.Name] {
						models = append(models, m.Name)
					}
				}
				sort.Strings(models)
			}
		}
		if ok, err := gw.UpsertLocal(ctx, comp.Link.ProviderID, comp.Link.Name, comp.Link.Preset, ep, models); err == nil && ok {
			changed = append(changed, comp.Link.ProviderID)
		} else if err != nil {
			c.log.Warn("control: could not connect a model server", "server", comp.ID, "err", err)
		}
	}
	return changed
}

// RunConnect keeps the gateway in step with the running model servers.
func (c *Center) RunConnect(ctx context.Context, gw Gateway) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		if ch := c.Connect(ctx, gw); len(ch) > 0 {
			c.log.Info("control: connected local model servers", "providers", strings.Join(ch, ","))
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
