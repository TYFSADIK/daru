package wifi

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"
)

// Job is a running or finished Wi-Fi operation (scan, capture, attack, crack).
type Job struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind"` // scan, capture, pmkid, deauth, wps, crack, framework, ...
	Title    string    `json:"title"`
	Target   string    `json:"target,omitempty"`
	Iface    string    `json:"iface,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	Running  bool      `json:"running"`
	ExitErr  string    `json:"error,omitempty"`
	// Result holds a short summary a handler can fill in (captured file, key).
	Result string `json:"result,omitempty"`

	mu     sync.Mutex
	lines  []string // ring buffer of output lines
	cancel context.CancelFunc
	onLine func(string) // optional per-line hook (e.g. CSV refresh)
	outDir string       // temp dir to clean on finish
}

const jobLineCap = 1200

// Manager owns all Wi-Fi jobs and the current monitor-mode state.
type Manager struct {
	mu   sync.Mutex
	jobs map[string]*Job
	seq  int

	monIface string // the monitor interface Daru created, if any
	monBase  string // the original interface name before monitor mode
}

// NewManager returns an empty manager.
func NewManager() *Manager { return &Manager{jobs: map[string]*Job{}} }

// newID returns a short unique id.
func (m *Manager) newID(kind string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	return fmt.Sprintf("%s-%d-%d", kind, time.Now().Unix(), m.seq)
}

// start launches a command as a job and streams its output into the ring
// buffer. onLine, when set, is called for each line (used to refresh parsed
// scan state). The job runs until the command exits or Cancel is called.
func (m *Manager) start(parent context.Context, kind, title string, j *Job, name string, args []string) (*Job, error) {
	// Detach from the request context: a job outlives the HTTP request that
	// starts it. Keep the parent's values, but drive cancellation only through
	// our own cancel (Cancel and StopAll), not the request ending.
	ctx, cancel := context.WithCancel(context.WithoutCancel(parent))
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- argv list built from a vetted tool binary and validated arguments; no shell
	setPgid(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	j.ID = m.newID(kind)
	j.Kind = kind
	j.Title = title
	j.Started = time.Now()
	j.Running = true
	j.cancel = cancel
	m.mu.Lock()
	m.jobs[j.ID] = j
	m.mu.Unlock()
	go j.pump(stdout)
	go func() {
		err := cmd.Wait()
		killGroup(cmd)
		j.mu.Lock()
		j.Running = false
		j.Finished = time.Now()
		if err != nil && ctx.Err() == nil {
			j.ExitErr = err.Error()
		}
		dir := j.outDir
		j.mu.Unlock()
		_ = dir // callers that set outDir clean it themselves after reading results
	}()
	return j, nil
}

// pump reads output lines into the ring buffer and the optional hook.
func (j *Job) pump(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		j.mu.Lock()
		j.lines = append(j.lines, line)
		if len(j.lines) > jobLineCap {
			j.lines = j.lines[len(j.lines)-jobLineCap:]
		}
		hook := j.onLine
		j.mu.Unlock()
		if hook != nil {
			hook(line)
		}
	}
}

// note appends an internal status line to the job log without running the
// per-line hook, so synthetic notes (e.g. channel changes) are not mistaken
// for captured frames by a parser attached via onLine.
func (j *Job) note(s string) {
	j.mu.Lock()
	j.lines = append(j.lines, s)
	if len(j.lines) > jobLineCap {
		j.lines = j.lines[len(j.lines)-jobLineCap:]
	}
	j.mu.Unlock()
}

// Lines returns a copy of the job's recent output.
func (j *Job) Lines() []string {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]string, len(j.lines))
	copy(out, j.lines)
	return out
}

// Get returns a job by id.
func (m *Manager) Get(id string) (*Job, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	j, ok := m.jobs[id]
	return j, ok
}

// List returns jobs, newest first.
func (m *Manager) List() []*Job {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, j)
	}
	// newest first
	for i := 0; i < len(out); i++ {
		for k := i + 1; k < len(out); k++ {
			if out[k].Started.After(out[i].Started) {
				out[i], out[k] = out[k], out[i]
			}
		}
	}
	return out
}

// Cancel stops a running job.
func (m *Manager) Cancel(id string) bool {
	j, ok := m.Get(id)
	if !ok {
		return false
	}
	j.mu.Lock()
	c := j.cancel
	j.mu.Unlock()
	if c != nil {
		c()
	}
	return true
}

// StopAll cancels every running job (used when Daru shuts down).
func (m *Manager) StopAll() {
	for _, j := range m.List() {
		if j.Running {
			m.Cancel(j.ID)
		}
	}
}
