package homenet

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Settings is where homes are stored.
type Settings interface {
	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
}

// Home is one network this computer has been on.
type Home struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	SSID      string            `json:"ssid,omitempty"`
	Subnet    string            `json:"subnet,omitempty"`
	SelfIP    string            `json:"self_ip,omitempty"`
	FirstSeen string            `json:"first_seen"`
	LastSeen  string            `json:"last_seen"`
	Names     map[string]string `json:"names,omitempty"` // device key -> name a person gave it
}

const settingKey = "homes.v1"

// Registry remembers homes and the names people give their devices.
type Registry struct {
	st    Settings
	mu    sync.Mutex
	homes map[string]*Home
	saved time.Time
}

// NewRegistry loads the saved homes.
func NewRegistry(ctx context.Context, st Settings) *Registry {
	r := &Registry{st: st, homes: map[string]*Home{}}
	if v, err := st.GetSetting(ctx, settingKey); err == nil && v != "" {
		var list []*Home
		if json.Unmarshal([]byte(v), &list) == nil {
			for _, h := range list {
				r.homes[h.ID] = h
			}
		}
	}
	return r
}

// Run notes the current network every 30 seconds until ctx ends.
func (r *Registry) Run(ctx context.Context) {
	for {
		r.Seen(ctx, Current())
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// Seen records that this computer is on network n.
func (r *Registry) Seen(ctx context.Context, n Network) {
	if n.ID == "" {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	r.mu.Lock()
	h := r.homes[n.ID]
	changed := false
	if h == nil {
		name := n.SSID
		if name == "" {
			name = fmt.Sprintf("Home %d", len(r.homes)+1)
		}
		h = &Home{ID: n.ID, Name: name, FirstSeen: now}
		r.homes[n.ID] = h
		changed = true
	}
	if h.SSID != n.SSID && n.SSID != "" || h.Subnet != n.Subnet || h.SelfIP != n.SelfIP {
		h.SSID, h.Subnet, h.SelfIP = firstNon(n.SSID, h.SSID), n.Subnet, n.SelfIP
		changed = true
	}
	h.LastSeen = now
	save := changed || time.Since(r.saved) > 10*time.Minute
	r.mu.Unlock()
	if save {
		_ = r.save(ctx)
	}
}

func firstNon(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (r *Registry) save(ctx context.Context) error {
	r.mu.Lock()
	list := make([]*Home, 0, len(r.homes))
	for _, h := range r.homes {
		list = append(list, h)
	}
	b, err := json.Marshal(list)
	r.saved = time.Now()
	r.mu.Unlock()
	if err != nil {
		return err
	}
	return r.st.SetSetting(ctx, settingKey, string(b))
}

// List returns the homes, most recently visited first.
func (r *Registry) List() []Home {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Home, 0, len(r.homes))
	for _, h := range r.homes {
		c := *h
		c.Names = nil
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen > out[j].LastSeen })
	return out
}

// Get returns one home, or nil.
func (r *Registry) Get(id string) *Home {
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.homes[id]; h != nil {
		c := *h
		c.Names = map[string]string{}
		for k, v := range h.Names {
			c.Names[k] = v
		}
		return &c
	}
	return nil
}

func cleanName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 60 || strings.ContainsAny(s, "<>\n\r\t") {
		return "", fmt.Errorf("names are at most 60 characters, without < > or line breaks")
	}
	return s, nil
}

// Rename gives a home a name.
func (r *Registry) Rename(ctx context.Context, id, name string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	if name == "" {
		return fmt.Errorf("give the home a name")
	}
	r.mu.Lock()
	h := r.homes[id]
	if h != nil {
		h.Name = name
	}
	r.mu.Unlock()
	if h == nil {
		return fmt.Errorf("unknown home")
	}
	return r.save(ctx)
}

// NameDevice names a device in one home; an empty name removes it.
func (r *Registry) NameDevice(ctx context.Context, home, key, name string) error {
	name, err := cleanName(name)
	if err != nil {
		return err
	}
	if key == "" || len(key) > 64 {
		return fmt.Errorf("unknown device")
	}
	r.mu.Lock()
	h := r.homes[home]
	if h != nil {
		if h.Names == nil {
			h.Names = map[string]string{}
		}
		if name == "" {
			delete(h.Names, key)
		} else {
			h.Names[key] = name
		}
	}
	r.mu.Unlock()
	if h == nil {
		return fmt.Errorf("unknown home")
	}
	return r.save(ctx)
}
