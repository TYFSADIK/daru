package store

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
)

// Asset is one discovered device or host.
type Asset struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Vendor    string `json:"vendor"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	OpenPorts string `json:"open_ports"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	Label     string `json:"label"`
	Trusted   bool   `json:"trusted"`
	Notes     string `json:"notes"`
}

// UpsertAssetsFromFindings records host-kind findings as inventory assets,
// preserving first_seen and merging in any newly learned attributes.
func (s *Store) UpsertAssetsFromFindings(ctx context.Context, source string, findings []ScanFinding) error {
	for _, f := range findings {
		if f.Fields == nil || f.Fields["_kind"] != "host" {
			continue
		}
		ip := f.Fields["ip"]
		if ip == "" {
			ip = f.Target
		}
		if ip == "" {
			continue
		}
		a := Asset{
			IP: ip, MAC: f.Fields["mac"], Vendor: f.Fields["vendor"],
			Hostname: f.Fields["hostname"], OS: f.Fields["os"],
			OpenPorts: f.Fields["ports"], Status: "up", Source: source,
		}
		if err := s.upsertAsset(ctx, a); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) upsertAsset(ctx context.Context, a Asset) error {
	// Keep the earliest first_seen and fill blanks from the prior record.
	prev, _ := s.getAsset(ctx, a.IP)
	incomingPorts := a.OpenPorts // the ports this scan actually observed
	firstSeen := "now64(3)"
	// A device whose address changed (DHCP) is recognised by its MAC, so
	// it keeps its name and trust instead of being reported as new.
	var moved *Asset
	if prev == nil && a.MAC != "" {
		moved, _ = s.assetByMAC(ctx, a.MAC, a.IP)
		if moved != nil {
			a.Label, a.Trusted, a.Notes = moved.Label, moved.Trusted, moved.Notes
			a.Vendor = firstNonEmpty(a.Vendor, moved.Vendor)
			a.Hostname = firstNonEmpty(a.Hostname, moved.Hostname)
			a.OS = firstNonEmpty(a.OS, moved.OS)
			firstSeen = quoteTime(moved.FirstSeen)
		}
	}
	if prev != nil {
		a.Label, a.Trusted, a.Notes = prev.Label, prev.Trusted, prev.Notes
		firstSeen = quoteTime(prev.FirstSeen)
		a.MAC = firstNonEmpty(a.MAC, prev.MAC)
		a.Vendor = firstNonEmpty(a.Vendor, prev.Vendor)
		a.Hostname = firstNonEmpty(a.Hostname, prev.Hostname)
		a.OS = firstNonEmpty(a.OS, prev.OS)
		// Union prior and newly-seen ports so the record accumulates.
		a.OpenPorts = unionPorts(prev.OpenPorts, incomingPorts)
	}
	sql := fmt.Sprintf(`INSERT INTO assets
		(ip, mac, vendor, hostname, os, open_ports, status, source, first_seen, last_seen, updated_at, label, trusted, notes)
		VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now64(3), now64(3), %s, %d, %s)`,
		quote(a.IP), quote(a.MAC), quote(a.Vendor), quote(a.Hostname), quote(a.OS),
		quote(a.OpenPorts), quote(a.Status), quote(a.Source), firstSeen, quote(a.Label), boolInt(a.Trusted), quote(a.Notes))
	if err := s.exec(ctx, sql); err != nil {
		return err
	}
	name := a.IP
	if a.Label != "" {
		name = a.Label + " (" + a.IP + ")"
	} else if a.Hostname != "" {
		name = a.IP + " (" + a.Hostname + ")"
	}
	if moved != nil {
		// Known hardware on a new address: note it quietly, never as new.
		if !moved.Trusted {
			_ = s.InsertNotable(ctx, NotableEvent{
				RuleName: "Device changed address", Severity: "info", Entity: a.IP,
				Detail: fmt.Sprintf("%s moved from %s to %s (same MAC %s)", firstNonEmpty(moved.Label, moved.Hostname, "A device"), moved.IP, a.IP, a.MAC),
			})
		}
		return nil
	}
	if prev != nil && prev.Status == "down" {
		_ = s.InsertNotable(ctx, NotableEvent{
			RuleName: "Device back online", Severity: "info", Entity: a.IP,
			Detail: name + " is answering again after being offline.",
		})
	}
	if prev != nil && prev.OS != "" && a.OS != prev.OS && !strings.Contains(prev.OS+incomingOS(a), "?") && incomingOS(a) != "" {
		_ = s.InsertNotable(ctx, NotableEvent{
			RuleName: "Device type changed", Severity: "low", Entity: a.IP,
			Detail: fmt.Sprintf("%s was identified as %q and is now %q. A different device may be using this address.", name, prev.OS, a.OS),
		})
	}
	// A genuinely new device on the network is a notable security event.
	if prev == nil {
		desc := a.IP
		if a.Hostname != "" {
			desc += " (" + a.Hostname + ")"
		}
		detail := "New device joined the network: " + desc
		if a.Vendor != "" {
			detail += " · vendor " + a.Vendor
		}
		if a.OS != "" {
			detail += " · " + a.OS
		}
		_ = s.InsertNotable(ctx, NotableEvent{
			RuleName: "New device on network", Severity: "low", Entity: a.IP,
			Mitre: "T1200", Detail: detail,
		})
	} else if newly := newPorts(prev.OpenPorts, incomingPorts); len(newly) > 0 {
		// A known device exposing a port it did not have before is a signal.
		who := a.IP
		if a.Hostname != "" {
			who += " (" + a.Hostname + ")"
		}
		_ = s.InsertNotable(ctx, NotableEvent{
			RuleName: "New open port on device", Severity: "medium", Entity: a.IP,
			Mitre: "T1046", Detail: "Device " + who + " exposed new port(s): " + strings.Join(newly, ", "),
		})
	}
	return nil
}

// unionPorts merges two comma-separated port lists, numerically sorted.
func unionPorts(a, b string) string {
	seen := map[string]bool{}
	var all []string
	for _, p := range append(splitPorts(a), splitPorts(b)...) {
		if p != "" && !seen[p] {
			seen[p] = true
			all = append(all, p)
		}
	}
	sort.Slice(all, func(i, j int) bool { return atoiSafe(all[i]) < atoiSafe(all[j]) })
	return strings.Join(all, ",")
}

// newPorts returns ports present in cur but not in prev.
func newPorts(prev, cur string) []string {
	have := map[string]bool{}
	for _, p := range splitPorts(prev) {
		have[p] = true
	}
	var out []string
	for _, p := range splitPorts(cur) {
		if p != "" && !have[p] {
			out = append(out, p)
		}
	}
	return out
}

func splitPorts(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		// Keep just the numeric port (handles "80/tcp" or "80/http" entries).
		parts[i] = strings.TrimSpace(strings.SplitN(parts[i], "/", 2)[0])
	}
	return parts
}

func atoiSafe(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return n
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// GetAsset returns the inventory record for one IP, or nil if unknown.
func (s *Store) GetAsset(ctx context.Context, ip string) (*Asset, error) {
	return s.getAsset(ctx, ip)
}

func (s *Store) getAsset(ctx context.Context, ip string) (*Asset, error) {
	res, err := s.Query(ctx, fmt.Sprintf(
		"SELECT ip, mac, vendor, hostname, os, open_ports, status, source, toString(first_seen), toString(last_seen), label, trusted, notes FROM assets FINAL WHERE ip = %s LIMIT 1", quote(ip)))
	if err != nil || len(res.Rows) == 0 {
		return nil, err
	}
	return rowToAsset(res.Rows[0]), nil
}

// ListAssets returns the device inventory, most recently seen first, at
// most 1000 rows.
func (s *Store) ListAssets(ctx context.Context) ([]Asset, error) {
	res, err := s.Query(ctx, `SELECT ip, mac, vendor, hostname, os, open_ports, status, source, toString(first_seen), toString(last_seen), label, trusted, notes FROM assets FINAL ORDER BY last_seen DESC, ip LIMIT 1000`)
	if err != nil {
		return nil, err
	}
	var out []Asset
	for _, r := range res.Rows {
		if a := rowToAsset(r); a != nil {
			out = append(out, *a)
		}
	}
	return out, nil
}

func rowToAsset(r []any) *Asset {
	if len(r) < 10 {
		return nil
	}
	return &Asset{
		IP: asString(r[0]), MAC: asString(r[1]), Vendor: asString(r[2]), Hostname: asString(r[3]),
		OS: asString(r[4]), OpenPorts: asString(r[5]), Status: asString(r[6]), Source: asString(r[7]),
		FirstSeen: asString(r[8]), LastSeen: asString(r[9]),
		Label: cellAt(r, 10), Trusted: cellAt(r, 11) == "1" || cellAt(r, 11) == "true", Notes: cellAt(r, 12),
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// incomingOS is the OS this scan reported, before merging with history.
func incomingOS(a Asset) string { return a.OS }

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func cellAt(r []any, i int) string {
	if i < len(r) {
		return asString(r[i])
	}
	return ""
}

// assetByMAC finds another asset with this MAC at a different address.
func (s *Store) assetByMAC(ctx context.Context, mac, notIP string) (*Asset, error) {
	res, err := s.Query(ctx, fmt.Sprintf(
		"SELECT ip, mac, vendor, hostname, os, open_ports, status, source, toString(first_seen), toString(last_seen), label, trusted, notes FROM assets FINAL WHERE lower(mac) = lower(%s) AND ip != %s ORDER BY last_seen DESC LIMIT 1",
		quote(mac), quote(notIP)))
	if err != nil || len(res.Rows) == 0 {
		return nil, err
	}
	return rowToAsset(res.Rows[0]), nil
}

// AssetControl is the user-editable part of an asset.
type AssetControl struct {
	Label   string `json:"label"`
	Trusted bool   `json:"trusted"`
	Notes   string `json:"notes"`
}

// SetAssetControl updates an asset's name, trust flag and notes, keeping
// everything a scan learned.
func (s *Store) SetAssetControl(ctx context.Context, ip string, c AssetControl) error {
	a, err := s.getAsset(ctx, ip)
	if err != nil {
		return err
	}
	if a == nil {
		return fmt.Errorf("unknown device %s", ip)
	}
	return s.exec(ctx, fmt.Sprintf(`INSERT INTO assets
		(ip, mac, vendor, hostname, os, open_ports, status, source, first_seen, last_seen, updated_at, label, trusted, notes)
		VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now64(3), %s, %d, %s)`,
		quote(a.IP), quote(a.MAC), quote(a.Vendor), quote(a.Hostname), quote(a.OS), quote(a.OpenPorts),
		quote(a.Status), quote(a.Source), quoteTime(a.FirstSeen), quoteTime(a.LastSeen),
		quote(c.Label), boolInt(c.Trusted), quote(c.Notes)))
}

// MarkMissingOffline sets status 'down' for assets inside the swept networks
// that the sweep did not see. Trusted devices that disappear raise a quiet
// notable, so a person can notice a known device has gone.
func (s *Store) MarkMissingOffline(ctx context.Context, nets []*net.IPNet, seen map[string]bool) (int, error) {
	if len(nets) == 0 {
		return 0, nil
	}
	assets, err := s.ListAssets(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range assets {
		ip := net.ParseIP(a.IP)
		if ip == nil || seen[a.IP] || a.Status == "down" {
			continue
		}
		in := false
		for _, nw := range nets {
			if nw.Contains(ip) {
				in = true
				break
			}
		}
		if !in {
			continue
		}
		if err := s.exec(ctx, fmt.Sprintf(`INSERT INTO assets
			(ip, mac, vendor, hostname, os, open_ports, status, source, first_seen, last_seen, updated_at, label, trusted, notes)
			VALUES (%s, %s, %s, %s, %s, %s, 'down', %s, %s, %s, now64(3), %s, %d, %s)`,
			quote(a.IP), quote(a.MAC), quote(a.Vendor), quote(a.Hostname), quote(a.OS), quote(a.OpenPorts),
			quote(a.Source), quoteTime(a.FirstSeen), quoteTime(a.LastSeen), quote(a.Label), boolInt(a.Trusted), quote(a.Notes))); err != nil {
			return n, err
		}
		n++
		if a.Trusted {
			_ = s.InsertNotable(ctx, NotableEvent{
				RuleName: "Known device offline", Severity: "info", Entity: a.IP,
				Detail: firstNonEmpty(a.Label, a.Hostname, a.IP) + " did not answer the latest network sweep.",
			})
		}
	}
	return n, nil
}

// DeviceChangeRules are the notable rules that describe inventory changes.
var DeviceChangeRules = []string{"New device on network", "New open port on device", "Device changed address",
	"Device back online", "Device type changed", "Known device offline", "New listening service on this computer"}

// DeviceChanges returns recent inventory-change events, newest first.
func (s *Store) DeviceChanges(ctx context.Context, days int) ([]NotableEvent, error) {
	if days <= 0 || days > 365 {
		days = 7
	}
	quoted := make([]string, len(DeviceChangeRules))
	for i, r := range DeviceChangeRules {
		quoted[i] = quote(r)
	}
	res, err := s.Query(ctx, fmt.Sprintf(`SELECT toString(created_at), rule_name, severity, entity, detail
		FROM notable_events FINAL WHERE rule_name IN (%s) AND created_at > now64(3) - INTERVAL %d DAY
		ORDER BY created_at DESC LIMIT 300`, strings.Join(quoted, ","), days))
	if err != nil {
		return nil, err
	}
	out := make([]NotableEvent, 0, len(res.Rows))
	for _, r := range res.Rows {
		out = append(out, NotableEvent{CreatedAt: cellAt(r, 0), RuleName: cellAt(r, 1), Severity: cellAt(r, 2), Entity: cellAt(r, 3), Detail: cellAt(r, 4)})
	}
	return out, nil
}
