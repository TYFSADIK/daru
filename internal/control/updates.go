package control

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Update is what the Updates tab shows for one component.
type Update struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Group     string `json:"group"`
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"`
	Latest    string `json:"latest,omitempty"`
	// Available: "yes" (newer one out), "no" (up to date), "" (cannot tell).
	Available string `json:"available"`
	// CanUpdate: Daru can run the update itself. When false, RootCmd says
	// what to run instead.
	CanUpdate bool   `json:"can_update"`
	RootCmd   string `json:"root_cmd,omitempty"`
	Note      string `json:"note,omitempty"`
	Job       *Job   `json:"job,omitempty"`
}

type latestEntry struct {
	at time.Time
	v  string
}

var (
	latestMu    sync.Mutex
	latestCache = map[string]latestEntry{}
)

// isRoot: Daru runs as root, so it can also update the administrator parts.
var isRoot = func() bool { return os.Geteuid() == 0 }

// normVersion keeps the comparable part of a version: no leading v or b,
// nothing after a space, dash, plus or parenthesis.
func normVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimLeft(v, "vVbB")
	if i := strings.IndexAny(v, " -+("); i >= 0 {
		v = v[:i]
	}
	return v
}

// newer reports whether version a is newer than b, comparing dotted numbers;
// ok is false when either is not dotted numbers.
func newer(a, b string) (bool, bool) {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		var err error
		if i < len(pa) {
			if x, err = strconv.Atoi(pa[i]); err != nil {
				return false, false
			}
		}
		if i < len(pb) {
			if y, err = strconv.Atoi(pb[i]); err != nil {
				return false, false
			}
		}
		if x != y {
			return x > y, true
		}
	}
	return false, true
}

// compare tells whether latest is an update over installed.
func compare(id, installed, latest string) string {
	if installed == "" || latest == "" {
		return ""
	}
	if id == "worldview" {
		// The installed version reads "0.4.0 (abc1234)"; latest is a commit.
		if strings.Contains(installed, "("+latest+")") {
			return "no"
		}
		return "yes"
	}
	a, b := normVersion(latest), normVersion(installed)
	if a == b {
		return "no"
	}
	if n, ok := newer(a, b); ok {
		if n {
			return "yes"
		}
		return "no"
	}
	return "yes"
}

func (c *Center) latest(ctx context.Context, comp *Component, refresh bool) string {
	latestMu.Lock()
	e, ok := latestCache[comp.ID]
	latestMu.Unlock()
	if ok && !refresh && time.Since(e.at) < time.Hour {
		return e.v
	}
	out, err := c.run(ctx, 30*time.Second, "bash", c.script(comp), "latest")
	v := ""
	if err == nil {
		v = firstLine(out)
		if strings.ContainsAny(v, "[]<>{}") || len(v) > 60 {
			v = ""
		}
	}
	latestMu.Lock()
	latestCache[comp.ID] = latestEntry{at: time.Now(), v: v}
	latestMu.Unlock()
	return v
}

// rootVersion reads the installed version of a package-managed component.
func (c *Center) rootVersion(ctx context.Context, id string) string {
	switch id {
	case "suricata":
		out, err := c.run(ctx, 10*time.Second, "suricata", "-V")
		if err == nil {
			for _, f := range strings.Fields(out) {
				if len(f) > 0 && f[0] >= '0' && f[0] <= '9' {
					return f
				}
			}
		}
	case "recon":
		out, err := c.run(ctx, 10*time.Second, "nmap", "--version")
		if err == nil {
			f := strings.Fields(firstLine(out))
			if len(f) >= 3 {
				return "nmap " + f[2]
			}
		}
	}
	return ""
}

func suricataRulesAge() string {
	st, err := os.Stat("/var/lib/suricata/rules/suricata.rules")
	if err != nil {
		return ""
	}
	return "Rules last updated " + st.ModTime().Local().Format("Jan 2, 15:04")
}

// Updates checks every component for a newer version. refresh asks the
// internet again instead of using the last hour's answers.
func (c *Center) Updates(ctx context.Context, refresh bool) []Update {
	list := c.List(ctx)
	out := make([]Update, len(list))
	var wg sync.WaitGroup
	for i := range list {
		st := list[i]
		u := Update{ID: st.ID, Name: st.Name, Group: st.Group, Installed: st.Installed, Version: st.Version, Job: c.lastJob(st.ID)}
		comp := Find(st.ID)
		if comp.Script == "" {
			u.RootCmd = comp.RootCmd
			u.CanUpdate = st.Installed && isRoot() && st.ID != "recon"
			if st.Installed {
				u.Version = c.rootVersion(ctx, st.ID)
				u.Note = "Updated through the system's package manager."
				if st.ID == "recon" {
					u.Note = "Each scanner is listed under Tools below, with its own version and update."
					u.RootCmd = ""
				}
				if age := suricataRulesAge(); st.ID == "suricata" && age != "" {
					u.Note += " " + age + "."
				}
			}
			out[i] = u
			continue
		}
		u.CanUpdate = st.Installed
		out[i] = u
		if !st.Installed {
			continue
		}
		wg.Add(1)
		go func(i int, comp *Component) {
			defer wg.Done()
			out[i].Latest = c.latest(ctx, comp, refresh)
			out[i].Available = compare(comp.ID, out[i].Version, out[i].Latest)
		}(i, comp)
	}
	wg.Wait()
	return out
}

// rootUpdate updates a package-managed component; only when Daru is root.
func (c *Center) rootUpdate(ctx context.Context, logf func(string), comp *Component) error {
	if !isRoot() {
		return fmt.Errorf("%s needs administrator rights; run: %s", comp.Name, comp.RootCmd)
	}
	pm := "dnf"
	if _, err := exec.LookPath("dnf"); err != nil {
		if _, err := exec.LookPath("apt-get"); err != nil {
			return fmt.Errorf("no dnf or apt-get here; update %s with your package manager", comp.Name)
		}
		pm = "apt-get"
	}
	switch comp.ID {
	case "suricata":
		if pm == "dnf" {
			if err := c.stream(ctx, logf, "dnf", "upgrade", "-y", "suricata"); err != nil {
				return err
			}
		} else {
			if err := c.stream(ctx, logf, "apt-get", "install", "-y", "--only-upgrade", "suricata"); err != nil {
				return err
			}
		}
		logf("==> Downloading the newest rules")
		if err := c.stream(ctx, logf, "suricata-update", "--no-test"); err != nil {
			return err
		}
		logf("==> Restarting the monitor")
		return c.stream(ctx, logf, "systemctl", "try-restart", "suricata.service")
	}
	return fmt.Errorf("nothing to update for %s", comp.Name)
}

// UpdateAll updates every installed component, one after another, as one
// background job. onlyNewer skips the ones known to be up to date.
func (c *Center) UpdateAll(onlyNewer bool) (*Job, error) {
	ups := c.Updates(context.Background(), false)
	todo := []Update{}
	for _, u := range ups {
		if !u.Installed || !u.CanUpdate || (onlyNewer && u.Available == "no") {
			continue
		}
		todo = append(todo, u)
	}
	if len(todo) == 0 {
		return nil, fmt.Errorf("everything is up to date")
	}
	// Node.js first: the globe and OpenClaw run on it.
	for i, u := range todo {
		if u.ID == "node" && i > 0 {
			todo = append([]Update{u}, append(todo[:i:i], todo[i+1:]...)...)
			break
		}
	}
	c.mu.Lock()
	for _, x := range c.jobs {
		if x.Running {
			c.mu.Unlock()
			return nil, fmt.Errorf("wait for %s (%s) to finish first", x.Comp, x.Action)
		}
	}
	c.mu.Unlock()
	j, err := c.startJob("all", "update", func(ctx context.Context, j *Job, logf func(string)) error {
		var failed []string
		for n, u := range todo {
			if ctx.Err() != nil {
				return fmt.Errorf("cancelled")
			}
			comp := Find(u.ID)
			logf(fmt.Sprintf("==> [%d/%d] Updating %s", n+1, len(todo), comp.Name))
			c.mu.Lock()
			j.Progress = float64(n) / float64(len(todo))
			c.mu.Unlock()
			var err error
			if comp.Script == "" {
				err = c.rootUpdate(ctx, logf, comp)
			} else {
				err = c.stream(ctx, logf, "bash", c.script(comp), "install")
			}
			if err != nil {
				logf("[x] " + comp.Name + ": " + err.Error())
				failed = append(failed, comp.Name)
			}
		}
		c.mu.Lock()
		c.verAt = time.Time{}
		c.mu.Unlock()
		latestMu.Lock()
		latestCache = map[string]latestEntry{}
		latestMu.Unlock()
		if len(failed) > 0 {
			return fmt.Errorf("these did not update: %s", strings.Join(failed, ", "))
		}
		logf(fmt.Sprintf("Updated %d components", len(todo)))
		return nil
	})
	return j, err
}

// DaruLatest is the newest commit of Daru's source, short; empty when it
// cannot be told.
func (c *Center) DaruLatest(ctx context.Context) string {
	latestMu.Lock()
	e, ok := latestCache["daru"]
	latestMu.Unlock()
	if ok && time.Since(e.at) < time.Hour {
		return e.v
	}
	out, err := c.run(ctx, 20*time.Second, "git", "ls-remote", "https://github.com/TYFSADIK/daru.git", "HEAD")
	v := ""
	if err == nil && len(out) >= 7 {
		v = out[:7]
	}
	latestMu.Lock()
	latestCache["daru"] = latestEntry{at: time.Now(), v: v}
	latestMu.Unlock()
	return v
}

// LastJob is the newest job of a component, or of "all" for Update all.
func (c *Center) LastJob(comp string) *Job { return c.lastJob(comp) }

// StartJob runs fn as a background job under comp, shown with the others.
func (c *Center) StartJob(comp, action string, fn func(ctx context.Context, logf func(string)) error) (*Job, error) {
	return c.startJob(comp, action, func(ctx context.Context, j *Job, logf func(string)) error { return fn(ctx, logf) })
}

// Stream runs a program for a job, its output going to the job's log.
func (c *Center) Stream(ctx context.Context, logf func(string), name string, args ...string) error {
	return c.stream(ctx, logf, name, args...)
}

// Run runs a program and returns its output.
func (c *Center) Run(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	return c.run(ctx, timeout, name, args...)
}

// Busy reports whether any job is running.
func (c *Center) Busy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, j := range c.jobs {
		if j.Running {
			return true
		}
	}
	return false
}

// CompareVersions tells whether latest is an update over installed: "yes",
// "no", or "" when either is unknown.
func CompareVersions(installed, latest string) string { return compare("", installed, latest) }

// ScriptDir is where the component scripts are written.
func (c *Center) ScriptDir() string { return c.dir }
