// Package notify sends Daru's incidents and daily summaries to people:
// phone push (ntfy), Telegram, email, or any webhook. Settings live in the
// settings table under the key "notify" and are edited by admins in the UI.
package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TYFSADIK/daru/internal/store"
)

// SettingKey is where the configuration is stored.
const SettingKey = "notify"

// Config is the notification configuration.
type Config struct {
	Enabled     bool   `json:"enabled"`
	MinSeverity string `json:"min_severity"` // info, low, medium, high, critical
	// QuietRules lists rule names that never notify (for example noisy
	// informational ones).
	QuietRules []string `json:"quiet_rules"`

	NtfyServer string `json:"ntfy_server"`
	NtfyTopic  string `json:"ntfy_topic"`
	NtfyToken  string `json:"ntfy_token"`

	TelegramToken  string `json:"telegram_token"`
	TelegramChatID string `json:"telegram_chat_id"`

	SMTPHost string `json:"smtp_host"`
	SMTPPort int    `json:"smtp_port"`
	SMTPUser string `json:"smtp_user"`
	SMTPPass string `json:"smtp_pass"`
	MailFrom string `json:"mail_from"`
	MailTo   string `json:"mail_to"`

	WebhookURL string `json:"webhook_url"`

	DailySummary bool `json:"daily_summary"`
	SummaryHour  int  `json:"summary_hour"` // local hour, 0-23

	LastSummary string `json:"last_summary,omitempty"` // date of the last summary sent
}

// Secret fields are never sent back to the browser in clear.
var secretFields = []string{"ntfy_token", "telegram_token", "smtp_pass"}

// Mask is the placeholder shown for a stored secret.
const Mask = "********"

// Masked returns a copy safe to show in the UI.
func (c Config) Masked() Config {
	if c.NtfyToken != "" {
		c.NtfyToken = Mask
	}
	if c.TelegramToken != "" {
		c.TelegramToken = Mask
	}
	if c.SMTPPass != "" {
		c.SMTPPass = Mask
	}
	return c
}

// MergeSecrets keeps stored secrets when the UI sent back the mask.
func (c *Config) MergeSecrets(old Config) {
	if c.NtfyToken == Mask {
		c.NtfyToken = old.NtfyToken
	}
	if c.TelegramToken == Mask {
		c.TelegramToken = old.TelegramToken
	}
	if c.SMTPPass == Mask {
		c.SMTPPass = old.SMTPPass
	}
	c.LastSummary = old.LastSummary
}

// Validate checks the configuration is usable and safe.
func (c *Config) Validate() error {
	if c.MinSeverity == "" {
		c.MinSeverity = "medium"
	}
	if _, ok := sevRank[c.MinSeverity]; !ok {
		return fmt.Errorf("min_severity must be info, low, medium, high or critical")
	}
	if c.SummaryHour < 0 || c.SummaryHour > 23 {
		return fmt.Errorf("summary_hour must be 0-23")
	}
	for _, u := range []string{c.NtfyServer, c.WebhookURL} {
		if u == "" {
			continue
		}
		pu, err := url.Parse(u)
		if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") || pu.Host == "" {
			return fmt.Errorf("%q is not a valid http(s) address", u)
		}
	}
	if c.NtfyTopic != "" && strings.ContainsAny(c.NtfyTopic, "/?# ") {
		return fmt.Errorf("ntfy topic must be a single word")
	}
	if c.SMTPHost != "" && (c.MailTo == "" || c.MailFrom == "") {
		return fmt.Errorf("email needs both a from and a to address")
	}
	if c.SMTPPort == 0 {
		c.SMTPPort = 587
	}
	return nil
}

// Channels lists the configured delivery channels by name.
func (c Config) Channels() []string {
	var out []string
	if c.NtfyTopic != "" {
		out = append(out, "ntfy")
	}
	if c.TelegramToken != "" && c.TelegramChatID != "" {
		out = append(out, "telegram")
	}
	if c.SMTPHost != "" {
		out = append(out, "email")
	}
	if c.WebhookURL != "" {
		out = append(out, "webhook")
	}
	return out
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Dispatcher queues notable events and sends them in batches, so a scan
// that finds twenty new devices sends one message, not twenty.
type Dispatcher struct {
	st     *store.Store
	log    *slog.Logger
	client *http.Client

	mu      sync.Mutex
	cfg     Config
	loaded  time.Time
	pending []store.NotableEvent
	sent    []Sent
}

// Sent records one delivery attempt for the UI.
type Sent struct {
	Time    string `json:"time"`
	Channel string `json:"channel"`
	Title   string `json:"title"`
	Error   string `json:"error,omitempty"`
}

// New creates a Dispatcher.
func New(st *store.Store, log *slog.Logger) *Dispatcher {
	return &Dispatcher{st: st, log: log, client: &http.Client{Timeout: 15 * time.Second}}
}

// Config returns the current configuration, reloading it at most every 30 s.
func (d *Dispatcher) Config(ctx context.Context) Config {
	d.mu.Lock()
	fresh := time.Since(d.loaded) < 30*time.Second
	cfg := d.cfg
	d.mu.Unlock()
	if fresh {
		return cfg
	}
	raw, err := d.st.GetSetting(ctx, SettingKey)
	if err != nil {
		return cfg
	}
	var c Config
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &c)
	}
	if c.MinSeverity == "" {
		c.MinSeverity = "medium"
	}
	d.mu.Lock()
	d.cfg, d.loaded = c, time.Now()
	d.mu.Unlock()
	return c
}

// Save stores a new configuration.
func (d *Dispatcher) Save(ctx context.Context, c Config) error {
	b, _ := json.Marshal(c)
	if err := d.st.SetSetting(ctx, SettingKey, string(b)); err != nil {
		return err
	}
	d.mu.Lock()
	d.cfg, d.loaded = c, time.Now()
	d.mu.Unlock()
	return nil
}

// History returns recent delivery attempts, newest first.
func (d *Dispatcher) History() []Sent {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := append([]Sent(nil), d.sent...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time > out[j].Time })
	return out
}

// Enqueue is the store's notable hook.
func (d *Dispatcher) Enqueue(n store.NotableEvent) {
	d.mu.Lock()
	if len(d.pending) < 500 {
		d.pending = append(d.pending, n)
	}
	d.mu.Unlock()
}

// Run flushes queued events every 20 seconds and sends the daily summary.
func (d *Dispatcher) Run(ctx context.Context, summary func(context.Context) (string, string)) {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.flush(ctx)
			d.maybeSummary(ctx, summary)
		}
	}
}

func (d *Dispatcher) flush(ctx context.Context) {
	d.mu.Lock()
	batch := d.pending
	d.pending = nil
	d.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	cfg := d.Config(ctx)
	if !cfg.Enabled || len(cfg.Channels()) == 0 {
		return
	}
	quiet := map[string]bool{}
	for _, r := range cfg.QuietRules {
		quiet[strings.TrimSpace(r)] = true
	}
	min := sevRank[cfg.MinSeverity]
	var keep []store.NotableEvent
	for _, n := range batch {
		if sevRank[n.Severity] >= min && !quiet[n.RuleName] {
			keep = append(keep, n)
		}
	}
	if len(keep) == 0 {
		return
	}
	title, body, prio := formatBatch(keep)
	d.Send(ctx, cfg, title, body, prio)
}

// formatBatch writes one plain message for a group of events.
func formatBatch(ev []store.NotableEvent) (title, body string, priority int) {
	top := "info"
	byRule := map[string]int{}
	for _, n := range ev {
		if sevRank[n.Severity] > sevRank[top] {
			top = n.Severity
		}
		byRule[n.RuleName]++
	}
	priority = map[string]int{"info": 2, "low": 2, "medium": 3, "high": 4, "critical": 5}[top]
	if len(ev) == 1 {
		title = fmt.Sprintf("Daru [%s]: %s", strings.ToUpper(top), ev[0].RuleName)
	} else {
		title = fmt.Sprintf("Daru [%s]: %d new incidents", strings.ToUpper(top), len(ev))
	}
	var b strings.Builder
	for i, n := range ev {
		if i == 15 {
			fmt.Fprintf(&b, "...and %d more. Open Daru, Incidents, to see them all.\n", len(ev)-15)
			break
		}
		line := n.Detail
		if line == "" {
			line = n.Entity
		}
		fmt.Fprintf(&b, "- %s (%s): %s\n", n.RuleName, n.Severity, line)
	}
	return title, strings.TrimSpace(b.String()), priority
}

// Send delivers a message on every configured channel.
func (d *Dispatcher) Send(ctx context.Context, cfg Config, title, body string, priority int) []Sent {
	var out []Sent
	for _, ch := range cfg.Channels() {
		var err error
		switch ch {
		case "ntfy":
			err = d.ntfy(ctx, cfg, title, body, priority)
		case "telegram":
			err = d.telegram(ctx, cfg, title, body)
		case "email":
			err = d.email(cfg, title, body)
		case "webhook":
			err = d.webhook(ctx, cfg, title, body, priority)
		}
		s := Sent{Time: time.Now().UTC().Format(time.RFC3339), Channel: ch, Title: title}
		if err != nil {
			s.Error = err.Error()
			d.log.Warn("notification failed", "channel", ch, "err", err)
		}
		out = append(out, s)
	}
	d.mu.Lock()
	d.sent = append(d.sent, out...)
	if len(d.sent) > 50 {
		d.sent = d.sent[len(d.sent)-50:]
	}
	d.mu.Unlock()
	return out
}

func (d *Dispatcher) post(ctx context.Context, u string, body []byte, hdr map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	return nil
}

func (d *Dispatcher) ntfy(ctx context.Context, cfg Config, title, body string, priority int) error {
	server := strings.TrimRight(cfg.NtfyServer, "/")
	if server == "" {
		server = "https://ntfy.sh"
	}
	hdr := map[string]string{"Title": title, "Priority": fmt.Sprint(priority), "Tags": "shield"}
	if cfg.NtfyToken != "" {
		hdr["Authorization"] = "Bearer " + cfg.NtfyToken
	}
	return d.post(ctx, server+"/"+url.PathEscape(cfg.NtfyTopic), []byte(body), hdr)
}

func (d *Dispatcher) telegram(ctx context.Context, cfg Config, title, body string) error {
	b, _ := json.Marshal(map[string]any{"chat_id": cfg.TelegramChatID, "text": title + "\n\n" + body, "disable_web_page_preview": true})
	return d.post(ctx, "https://api.telegram.org/bot"+url.PathEscape(cfg.TelegramToken)+"/sendMessage", b,
		map[string]string{"Content-Type": "application/json"})
}

func (d *Dispatcher) webhook(ctx context.Context, cfg Config, title, body string, priority int) error {
	b, _ := json.Marshal(map[string]any{"title": title, "text": body, "priority": priority, "source": "daru", "time": time.Now().UTC().Format(time.RFC3339)})
	return d.post(ctx, cfg.WebhookURL, b, map[string]string{"Content-Type": "application/json"})
}

func (d *Dispatcher) email(cfg Config, title, body string) error {
	addr := net.JoinHostPort(cfg.SMTPHost, fmt.Sprint(cfg.SMTPPort))
	to := splitList(cfg.MailTo)
	msg := "From: " + cfg.MailFrom + "\r\nTo: " + strings.Join(to, ", ") + "\r\nSubject: " + headerSafe(title) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\n\r\n" + strings.ReplaceAll(body, "\n", "\r\n") + "\r\n"
	var auth smtp.Auth
	if cfg.SMTPUser != "" {
		auth = smtp.PlainAuth("", cfg.SMTPUser, cfg.SMTPPass, cfg.SMTPHost)
	}
	if cfg.SMTPPort == 465 {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 15 * time.Second}, "tcp", addr, &tls.Config{ServerName: cfg.SMTPHost, MinVersion: tls.VersionTLS12})
		if err != nil {
			return err
		}
		c, err := smtp.NewClient(conn, cfg.SMTPHost)
		if err != nil {
			return err
		}
		defer c.Close()
		if auth != nil {
			if err := c.Auth(auth); err != nil {
				return err
			}
		}
		if err := c.Mail(cfg.MailFrom); err != nil {
			return err
		}
		for _, r := range to {
			if err := c.Rcpt(r); err != nil {
				return err
			}
		}
		w, err := c.Data()
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(msg)); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		return c.Quit()
	}
	// smtp.SendMail upgrades with STARTTLS when the server offers it.
	return smtp.SendMail(addr, auth, cfg.MailFrom, to, []byte(msg))
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func headerSafe(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// maybeSummary sends the daily summary once a day at the configured hour.
func (d *Dispatcher) maybeSummary(ctx context.Context, summary func(context.Context) (string, string)) {
	cfg := d.Config(ctx)
	if !cfg.Enabled || !cfg.DailySummary || summary == nil || len(cfg.Channels()) == 0 {
		return
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	if now.Hour() < cfg.SummaryHour || cfg.LastSummary == today {
		return
	}
	title, body := summary(ctx)
	d.Send(ctx, cfg, title, body, 2)
	cfg.LastSummary = today
	_ = d.Save(ctx, cfg)
}
