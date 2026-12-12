package control

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// EnvSetting is one of Daru's own settings (daru.env).
type EnvSetting struct {
	Setting
	Group   string `json:"group"`
	Restart bool   `json:"restart"`
}

func es(group, key, label, typ, def, help string) EnvSetting {
	return EnvSetting{Setting: Setting{Key: key, Label: label, Type: typ, Default: def, Help: help}, Group: group, Restart: true}
}

// DaruSettings lists the settings the page offers, in display order.
var DaruSettings = []EnvSetting{
	es("Basics", "DARU_LISTEN", "Address Daru listens on", "text", "127.0.0.1:8088", "Keep 127.0.0.1 unless you know why; use Phone access for other devices."),
	es("Basics", "DARU_SECURE_COOKIES", "Secure cookies", "text", "", "Write true when Daru is served over HTTPS."),
	es("Features", "DARU_COLLECT", "Collect this computer's logs", "bool", "1", ""),
	es("Features", "DARU_INTEL", "Threat feeds", "bool", "1", ""),
	es("Features", "DARU_IDS", "Read the network monitor", "bool", "1", ""),
	es("Features", "DARU_IDS_EVE", "Network monitor log file", "text", "/var/log/suricata/eve.json", ""),
	es("Features", "DARU_AGENTS", "AI agents and the model gateway", "bool", "1", ""),
	es("Features", "DARU_AGENTS_WORKSPACE", "Agents' working folder", "text", "", "Empty means ~/agents-workspace."),
	es("Features", "DARU_WORLDVIEW_URL", "Globe address", "text", "http://127.0.0.1:4173/", "Empty hides the World view page."),
	es("Features", "DARU_WORLDVIEW_HOST", "Globe hostname for other computers", "text", "", "A hostname that points at Daru (e.g. through a tunnel) under the same domain as Daru's own address, such as globe.example.org next to daru.example.org. Daru serves the globe there behind its login. Empty keeps the globe on this computer only."),
	es("Features", "DARU_GEOIP_DB", "Location database", "text", "", "Empty means ~/.daru/geoip/dbip-city-lite.mmdb."),
	es("Network DNS", "DARU_DNS_LISTEN", "DNS server address", "text", "", "For example 0.0.0.0:5354. Devices that use it show up in Live traffic with the sites they visit. Empty is off."),
	es("Network DNS", "DARU_DNS_UPSTREAM", "Forward lookups to", "text", "", "Empty uses this computer's own resolver. For example 1.1.1.1 or 9.9.9.9."),
	es("Network DNS", "DARU_DNS_ALLOW", "Networks allowed to use it", "text", "", "Comma list. Empty means home networks only (10.x, 172.16-31.x, 192.168.x)."),
	es("Phone access", "DARU_LAN_LISTEN", "HTTPS address for other devices", "text", "", "For example 0.0.0.0:8443. Empty turns phone access off."),
	es("Phone access", "DARU_LAN_ALLOW", "Networks allowed in", "text", "", "Comma list, for example 192.168.2.0/24."),
	es("Phone access", "DARU_LAN_CERT", "Certificate file", "text", "", ""),
	es("Phone access", "DARU_LAN_KEY", "Certificate key file", "text", "", ""),
	es("Scans", "DARU_SCAN_CONCURRENT_PER_USER", "Scans at once per person", "number", "2", "-1 means no limit."),
	es("Scans", "DARU_SCAN_PER_HOUR_PER_USER", "Scans per hour per person", "number", "30", "-1 means no limit."),
	es("Scans", "DARU_SCHEDULES_PER_USER", "Repeat scans per person", "number", "20", "-1 means no limit."),
	es("Scans", "DARU_ALLOW_TOOL_UPDATE", "Allow updating scan tools from Daru", "text", "", "true to allow."),
	es("Scans", "DARU_ALLOW_ROOT_UPDATE", "Allow tool updates while Daru runs as root", "text", "", "1 to allow. Needed as well when Daru runs as root."),
	es("Scans", "DARU_CAPTURE_IFACES", "Network cards for live capture", "text", "", "Comma list; empty allows all."),
	es("Scans", "DARU_PCAP_DIR", "Folder for saved captures", "text", "", ""),
	es("Receiving logs", "DARU_INGEST_MAX_EPS", "Most events per second", "number", "50000", "-1 means no limit."),
	es("Receiving logs", "DARU_SYSLOG_UDP", "Syslog UDP address", "text", "", "For example 0.0.0.0:5514. Empty is off."),
	es("Receiving logs", "DARU_SYSLOG_TCP", "Syslog TCP address", "text", "", ""),
	es("Receiving logs", "DARU_SYSLOG_ALLOW", "Devices allowed to send syslog", "text", "", "Comma list of networks."),
	es("Receiving logs", "DARU_SYSLOG_INDEX", "Index for syslog", "text", "", ""),
	es("Security", "DARU_TLS_CERT", "HTTPS certificate for the main address", "text", "", ""),
	es("Security", "DARU_TLS_KEY", "HTTPS key for the main address", "text", "", ""),
	es("Security", "DARU_METRICS_TOKEN", "Token for /metrics", "secret", "", ""),
	es("Security", "DARU_WEBHOOK_SECRET", "Signing key for alert webhooks", "secret", "", "16 characters or more."),
	es("Single sign-on", "DARU_OIDC_ISSUER", "OIDC issuer URL", "text", "", "Setting it turns on sign-in with Google, Microsoft, Okta and others."),
	es("Single sign-on", "DARU_OIDC_CLIENT_ID", "OIDC client id", "text", "", ""),
	es("Single sign-on", "DARU_OIDC_CLIENT_SECRET", "OIDC client secret", "secret", "", ""),
	es("Single sign-on", "DARU_OIDC_REDIRECT_URL", "OIDC redirect URL", "text", "", "https://<daru address>/api/oidc/callback"),
	es("Single sign-on", "DARU_OIDC_ALLOWED_DOMAINS", "Allowed email domains", "text", "", ""),
	es("Single sign-on", "DARU_LDAP_URL", "LDAP server", "text", "", "ldaps://host:636"),
	es("Single sign-on", "DARU_LDAP_BIND_DN", "LDAP service account", "text", "", ""),
	es("Single sign-on", "DARU_LDAP_BIND_PASSWORD", "LDAP service password", "secret", "", ""),
	es("Single sign-on", "DARU_LDAP_BASE_DN", "LDAP search base", "text", "", ""),
	es("Database", "DARU_CLICKHOUSE_URL", "ClickHouse address", "text", "http://127.0.0.1:8123", "Changing database settings wrongly stops Daru from starting."),
	es("Database", "DARU_CLICKHOUSE_DB", "Database name", "text", "daru", ""),
	es("Database", "DARU_CLICKHOUSE_USER", "Database user", "text", "", ""),
	es("Database", "DARU_CLICKHOUSE_PASSWORD", "Database password", "secret", "", ""),
}

func envFile() string {
	if p := os.Getenv("DARU_ENV_FILE"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return home + "/.daru/daru.env"
}

func readEnv(path string) (map[string]string, []string, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path is Daru's own data folder or a configured file
	if err != nil && !os.IsNotExist(err) {
		return nil, nil, err
	}
	vals := map[string]string{}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	for _, l := range lines {
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(k), "#") {
			vals[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return vals, lines, nil
}

// DaruValues returns Daru's settings for the page, secrets hidden.
func DaruValues() (map[string]string, error) {
	vals, _, err := readEnv(envFile())
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, s := range DaruSettings {
		v := vals[s.Key]
		if s.Type == "secret" && v != "" {
			v = "(stored)"
		}
		out[s.Key] = v
	}
	return out, nil
}

// SaveDaru writes Daru's settings. Empty clears a setting (except secrets,
// where empty keeps it and "-" clears it). Other lines are kept as they are.
func SaveDaru(in map[string]string) error {
	known := map[string]EnvSetting{}
	for _, s := range DaruSettings {
		known[s.Key] = s
	}
	path := envFile()
	_, lines, err := readEnv(path)
	if err != nil {
		return err
	}
	set := map[string]string{}
	for k, v := range in {
		s, ok := known[k]
		if !ok {
			return fmt.Errorf("%s cannot be changed here", k)
		}
		v = strings.TrimSpace(v)
		if len(v) > 4000 || !reValue.MatchString(v) {
			return fmt.Errorf("%s: quotes, $, backslashes and line breaks are not allowed", s.Label)
		}
		if s.Type == "secret" {
			if v == "" {
				continue
			}
			if v == "-" {
				v = ""
			}
		}
		if s.Type == "bool" && v != "" && v != "0" && v != "1" {
			return fmt.Errorf("%s must be on or off", s.Label)
		}
		set[k] = v
	}
	if v, ok := set["DARU_CLICKHOUSE_PASSWORD"]; ok && v == "" {
		return fmt.Errorf("the database password cannot be empty")
	}
	done := map[string]bool{}
	var out []string
	for _, l := range lines {
		k, _, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(k)
		if ok && !strings.HasPrefix(k, "#") {
			if v, has := set[k]; has {
				done[k] = true
				if v == "" {
					continue
				}
				l = k + "=" + v
			}
		}
		out = append(out, l)
	}
	for _, s := range DaruSettings {
		if v, has := set[s.Key]; has && !done[s.Key] && v != "" {
			out = append(out, s.Key+"="+v)
		}
	}
	// Keep a copy of the previous file next to it, then replace atomically.
	backup := filepath.Clean(path + ".previous")
	if old, err := os.ReadFile(path); err == nil { // #nosec G304 -- path is Daru's own data folder or a configured file
		if err := os.WriteFile(backup, old, 0o600); err != nil { // #nosec G703 -- path is Daru's own settings file or a configured file
			return fmt.Errorf("could not keep a copy of the settings: %w", err)
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RestartDaru asks systemd to restart Daru; the page reconnects by itself.
func (c *Center) RestartDaru(ctx context.Context) error {
	_, err := c.run(ctx, 10*time.Second, "systemctl", "--user", "--no-block", "restart", "daru.service")
	return err
}
