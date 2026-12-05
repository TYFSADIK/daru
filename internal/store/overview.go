package store

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// Overview is the home page rollup: one request that answers "what is going
// on" across events, incidents, alerts, recon, and (for admins) the system
// itself. Every section loads independently; a section that fails is
// reported in Errors and the rest of the page still renders.
type Overview struct {
	Range       string            `json:"range"`
	Since       string            `json:"since"`
	Until       string            `json:"until"`
	BucketSecs  int64             `json:"bucket_seconds"`
	GeneratedAt string            `json:"generated_at"`
	Events      *OverviewEvents   `json:"events"`
	Notable     *OverviewNotable  `json:"notable"`
	Alerts      *OverviewAlerts   `json:"alerts"`
	Recon       *OverviewRecon    `json:"recon"`
	System      *OverviewSystem   `json:"system,omitempty"`
	Auth        *OverviewAuth     `json:"auth,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
}

// Count is one row of a breakdown: a key and how many times it occurred.
type Count struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// TimePoint is one bucket of a time series, split by series name.
type TimePoint struct {
	Time   string           `json:"time"`
	Total  int64            `json:"total"`
	Series map[string]int64 `json:"series,omitempty"`
}

// OverviewEvents summarizes ingested events in the caller's visible indexes.
type OverviewEvents struct {
	NoAccess      bool        `json:"no_access,omitempty"`
	Total         int64       `json:"total"`
	Previous      int64       `json:"previous"`
	AllTime       int64       `json:"all_time"`
	LastFiveMin   int64       `json:"last_five_min"`
	ErrorLike     int64       `json:"error_like"`
	Hosts         int64       `json:"hosts"`
	Sources       int64       `json:"sources"`
	Sourcetypes   int64       `json:"sourcetypes"`
	LastEvent     string      `json:"last_event"`
	MedianLagMs   float64     `json:"median_lag_ms"`
	Timeline      []TimePoint `json:"timeline"`
	Series        []string    `json:"series"`
	ByIndex       []Count     `json:"by_index"`
	BySourcetype  []Count     `json:"by_sourcetype"`
	ByHost        []Count     `json:"by_host"`
	BySource      []Count     `json:"by_source"`
	BySeverity    []Count     `json:"by_severity"`
	ErrorTimeline []int64     `json:"error_timeline"`
}

// OverviewNotable summarizes the incident queue. Notable events are not
// index scoped; every user can already list them.
type OverviewNotable struct {
	Total          int64          `json:"total"`
	Open           int64          `json:"open"`
	NewInRange     int64          `json:"new_in_range"`
	NewPrevious    int64          `json:"new_previous"`
	Unassigned     int64          `json:"unassigned"`
	AvgCloseSecs   float64        `json:"avg_close_seconds"`
	OpenBySeverity map[string]int `json:"open_by_severity"`
	ByStatus       []Count        `json:"by_status"`
	TopRules       []Count        `json:"top_rules"`
	TopEntities    []Count        `json:"top_entities"`
	ByMitre        []Count        `json:"by_mitre"`
	Recent         []NotableBrief `json:"recent"`
}

// NotableBrief is a compact notable event for lists.
type NotableBrief struct {
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
	Rule      string `json:"rule_name"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	Entity    string `json:"entity"`
	Owner     string `json:"owner"`
	Mitre     string `json:"mitre"`
}

// OverviewAlerts summarizes scheduled alerts and what they fired.
type OverviewAlerts struct {
	RulesEnabled  int64        `json:"rules_enabled"`
	RulesTotal    int64        `json:"rules_total"`
	SavedSearches int64        `json:"saved_searches"`
	Dashboards    int64        `json:"dashboards"`
	Fired         int64        `json:"fired"`
	FiredPrevious int64        `json:"fired_previous"`
	Undelivered   int64        `json:"undelivered"`
	BySeverity    []Count      `json:"by_severity"`
	TopRules      []Count      `json:"top_rules"`
	Recent        []AlertBrief `json:"recent"`
}

// AlertBrief is one alert firing.
type AlertBrief struct {
	Name      string `json:"name"`
	FiredAt   string `json:"fired_at"`
	Results   int64  `json:"result_count"`
	Severity  string `json:"severity"`
	Delivered bool   `json:"delivered"`
}

// OverviewRecon summarizes assets, scans, and findings.
type OverviewRecon struct {
	Assets           int64            `json:"assets"`
	AssetsUp         int64            `json:"assets_up"`
	AssetsNew        int64            `json:"assets_new"`
	AssetsSeen       int64            `json:"assets_seen"`
	TopVendors       []Count          `json:"top_vendors"`
	TopOS            []Count          `json:"top_os"`
	NewAssets        []AssetBrief     `json:"new_assets"`
	Scans            int64            `json:"scans"`
	ScansPrevious    int64            `json:"scans_previous"`
	ScansRunning     int64            `json:"scans_running"`
	ScansByStatus    []Count          `json:"scans_by_status"`
	ScansByTool      []Count          `json:"scans_by_tool"`
	AvgScanSecs      float64          `json:"avg_scan_seconds"`
	RecentScans      []ScanBrief      `json:"recent_scans"`
	Schedules        int64            `json:"schedules_enabled"`
	Findings         int64            `json:"findings"`
	FindingsInRange  int64            `json:"findings_in_range"`
	FindingsBySev    map[string]int64 `json:"findings_by_severity"`
	TopHosts         []HostFindingAgg `json:"top_hosts"`
	TopFindingTitles []Count          `json:"top_finding_titles"`
	TopPorts         []Count          `json:"top_ports"`
}

// AssetBrief is a compact inventory entry.
type AssetBrief struct {
	IP        string `json:"ip"`
	Hostname  string `json:"hostname"`
	Vendor    string `json:"vendor"`
	OS        string `json:"os"`
	Status    string `json:"status"`
	FirstSeen string `json:"first_seen"`
}

// ScanBrief is a compact scan entry.
type ScanBrief struct {
	ID        string `json:"id"`
	Connector string `json:"connector"`
	Target    string `json:"target"`
	Status    string `json:"status"`
	Findings  int64  `json:"finding_count"`
	CreatedBy string `json:"created_by"`
	Started   string `json:"started_at"`
	Finished  string `json:"finished_at"`
}

// OverviewSystem is admin only: ClickHouse health and storage.
type OverviewSystem struct {
	ClickHouseVersion string       `json:"clickhouse_version"`
	ClickHouseUptime  int64        `json:"clickhouse_uptime_seconds"`
	DiskFree          int64        `json:"disk_free_bytes"`
	DiskTotal         int64        `json:"disk_total_bytes"`
	StorageBytes      int64        `json:"storage_bytes"`
	StorageRaw        int64        `json:"storage_uncompressed_bytes"`
	Tables            []TableUsage `json:"tables"`
	ActiveTokens      int64        `json:"active_ingest_tokens"`
	Indexes           int64        `json:"indexes"`
	// StorageLimited is set when the ClickHouse user may not read
	// system.parts or system.disks; Tables then holds row counts only.
	StorageLimited bool `json:"storage_limited,omitempty"`
}

// overviewTables are the Daru tables counted when system.parts is not
// readable.
var overviewTables = []string{"events", "notable_events", "notable_activity", "alert_history", "audit_log",
	"assets", "scans", "scan_findings", "scheduled_scans", "saved_searches", "dashboards", "users", "sessions",
	"ingest_tokens", "indexes"}

// TableUsage is the on-disk footprint of one Daru table.
type TableUsage struct {
	Table        string `json:"table"`
	Rows         int64  `json:"rows"`
	Bytes        int64  `json:"bytes"`
	Uncompressed int64  `json:"uncompressed_bytes"`
	Parts        int64  `json:"parts"`
}

// OverviewAuth is admin only: accounts, sessions, and sign in activity.
type OverviewAuth struct {
	Users          int64        `json:"users"`
	UsersEnabled   int64        `json:"users_enabled"`
	UsersTOTP      int64        `json:"users_totp"`
	ByRole         []Count      `json:"by_role"`
	ActiveSessions int64        `json:"active_sessions"`
	ActiveUsers    int64        `json:"active_users"`
	Logins         int64        `json:"logins"`
	LoginFailures  int64        `json:"login_failures"`
	RateLimited    int64        `json:"rate_limited"`
	FailedOutcomes int64        `json:"failed_outcomes"`
	TopFailureIPs  []Count      `json:"top_failure_ips"`
	TopEvents      []Count      `json:"top_events"`
	Recent         []AuditBrief `json:"recent"`
}

// AuditBrief is one audit log entry.
type AuditBrief struct {
	Time    string `json:"time"`
	Event   string `json:"event"`
	Actor   string `json:"actor"`
	IP      string `json:"ip"`
	Outcome string `json:"outcome"`
}

// OverviewOptions selects what the overview covers.
type OverviewOptions struct {
	Range  string        // label echoed back, e.g. "24h"
	Window time.Duration // how far back "in range" reaches
	Bucket time.Duration // timeline bucket width
	// AllIndexes lets the caller see every index; otherwise only Indexes.
	AllIndexes bool
	Indexes    []string
	// Admin adds the system and auth sections.
	Admin bool
	Now   time.Time // zero means time.Now()
}

// maxTimelineSeries caps how many indexes get their own timeline series;
// the rest fold into "other" so the chart legend stays readable.
const maxTimelineSeries = 5

// Overview builds the home page rollup.
func (s *Store) Overview(ctx context.Context, o OverviewOptions) *Overview {
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	if o.Window <= 0 {
		o.Window = 24 * time.Hour
	}
	if o.Bucket <= 0 {
		o.Bucket = time.Hour
	}
	since := now.Add(-o.Window)
	prev := since.Add(-o.Window)

	ov := &Overview{
		Range:       o.Range,
		Since:       since.Format(time.RFC3339),
		Until:       now.Format(time.RFC3339),
		BucketSecs:  int64(o.Bucket / time.Second),
		GeneratedAt: now.Format(time.RFC3339),
	}

	var mu sync.Mutex
	fail := func(section string, err error) {
		mu.Lock()
		defer mu.Unlock()
		if ov.Errors == nil {
			ov.Errors = map[string]string{}
		}
		if _, ok := ov.Errors[section]; !ok {
			ov.Errors[section] = err.Error()
		}
	}

	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Add(1)
		go func() { defer wg.Done(); fn() }()
	}
	run(func() { ov.Events = s.overviewEvents(ctx, o, now, since, prev, func(e error) { fail("events", e) }) })
	run(func() { ov.Notable = s.overviewNotable(ctx, since, prev, func(e error) { fail("notable", e) }) })
	run(func() { ov.Alerts = s.overviewAlerts(ctx, since, prev, func(e error) { fail("alerts", e) }) })
	run(func() { ov.Recon = s.overviewRecon(ctx, since, prev, func(e error) { fail("recon", e) }) })
	if o.Admin {
		run(func() { ov.System = s.overviewSystem(ctx, func(e error) { fail("system", e) }) })
		run(func() { ov.Auth = s.overviewAuth(ctx, since, func(e error) { fail("auth", e) }) })
	}
	wg.Wait()
	return ov
}

// q runs a query and reports a failure through fail, returning nil rows.
func (s *Store) q(ctx context.Context, fail func(error), sql string) [][]any {
	res, err := s.Query(ctx, sql)
	if err != nil {
		fail(err)
		return nil
	}
	return res.Rows
}

func counts(rows [][]any) []Count {
	out := make([]Count, 0, len(rows))
	for _, r := range rows {
		if len(r) < 2 {
			continue
		}
		out = append(out, Count{Key: asString(r[0]), Count: asInt(r[1])})
	}
	return out
}

func asFloat(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case nil:
		return 0
	default:
		var f float64
		if _, err := fmt.Sscan(asString(v), &f); err != nil {
			return 0
		}
		return f
	}
}

func cell(r [][]any, row, col int) any {
	if row >= len(r) || col >= len(r[row]) {
		return nil
	}
	return r[row][col]
}

// indexFilter is the SQL condition limiting events to the visible indexes.
// It returns ok=false when the caller can see no index at all.
func indexFilter(o OverviewOptions) (string, bool) {
	if o.AllIndexes {
		return "1", true
	}
	var names []string
	for _, n := range o.Indexes {
		if validName(n) {
			names = append(names, quote(n))
		}
	}
	if len(names) == 0 {
		return "", false
	}
	return `"index" IN (` + strings.Join(names, ", ") + `)`, true
}

// errorLikeTerms are words that mark an event as a likely error or failure.
const errorLikeTerms = `['error','fail','denied','fatal','critical','refused','unauthorized','panic','exception']`

func (s *Store) overviewEvents(ctx context.Context, o OverviewOptions, now, since, prev time.Time, fail func(error)) *OverviewEvents {
	ev := &OverviewEvents{}
	scope, ok := indexFilter(o)
	if !ok {
		ev.NoAccess = true
		return ev
	}
	inRange := fmt.Sprintf("%s AND _time >= %s AND _time <= %s", scope, chTime(since), chTime(now))

	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT count(), uniqExact(host), uniqExact(source), uniqExact(sourcetype),
		toString(max(_time)), quantile(0.5)(dateDiff('millisecond', _time, _received)),
		countIf(multiSearchAnyCaseInsensitive(_raw, %s))
		FROM events WHERE %s`, errorLikeTerms, inRange)); len(r) > 0 {
		ev.Total = asInt(cell(r, 0, 0))
		ev.Hosts = asInt(cell(r, 0, 1))
		ev.Sources = asInt(cell(r, 0, 2))
		ev.Sourcetypes = asInt(cell(r, 0, 3))
		if ev.Total > 0 {
			ev.LastEvent = asString(cell(r, 0, 4))
			ev.MedianLagMs = asFloat(cell(r, 0, 5))
		}
		ev.ErrorLike = asInt(cell(r, 0, 6))
	}
	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT count() FROM events WHERE %s AND _time >= %s AND _time < %s`,
		scope, chTime(prev), chTime(since))); len(r) > 0 {
		ev.Previous = asInt(cell(r, 0, 0))
	}
	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT count(), countIf(_time >= %s) FROM events WHERE %s`,
		chTime(now.Add(-5*time.Minute)), scope)); len(r) > 0 {
		ev.AllTime = asInt(cell(r, 0, 0))
		ev.LastFiveMin = asInt(cell(r, 0, 1))
	}
	if ev.Total == 0 && ev.LastEvent == "" && ev.AllTime > 0 {
		if r := s.q(ctx, fail, fmt.Sprintf(`SELECT toString(max(_time)) FROM events WHERE %s`, scope)); len(r) > 0 {
			ev.LastEvent = asString(cell(r, 0, 0))
		}
	}

	top := func(expr string, n int) []Count {
		return counts(s.q(ctx, fail, fmt.Sprintf(`SELECT %s AS k, count() AS c FROM events WHERE %s AND k != ''
			GROUP BY k ORDER BY c DESC LIMIT %d`, expr, inRange, n)))
	}
	ev.ByIndex = top(`"index"`, 20)
	ev.BySourcetype = top("sourcetype", 8)
	ev.ByHost = top("host", 10)
	ev.BySource = top("source", 8)
	ev.BySeverity = top("lower(fields['severity'])", 6)

	// Timeline, split by the busiest indexes.
	bucket := int64(o.Bucket / time.Second)
	if bucket < 60 {
		bucket = 60
	}
	start := since.Unix() / bucket * bucket
	nb := int((now.Unix()-start)/bucket) + 1
	if nb > 400 {
		nb = 400
	}
	keep := map[string]bool{}
	for i, c := range ev.ByIndex {
		if i < maxTimelineSeries {
			keep[c.Key] = true
			ev.Series = append(ev.Series, c.Key)
		}
	}
	if len(ev.ByIndex) > maxTimelineSeries {
		ev.Series = append(ev.Series, "other")
	}
	ev.Timeline = make([]TimePoint, nb)
	ev.ErrorTimeline = make([]int64, nb)
	for i := range ev.Timeline {
		ev.Timeline[i] = TimePoint{Time: time.Unix(start+int64(i)*bucket, 0).UTC().Format(time.RFC3339), Series: map[string]int64{}}
	}
	rows := s.q(ctx, fail, fmt.Sprintf(`SELECT intDiv(toUnixTimestamp(_time), %d) * %d AS t, "index", count(),
		countIf(multiSearchAnyCaseInsensitive(_raw, %s))
		FROM events WHERE %s GROUP BY t, "index"`, bucket, bucket, errorLikeTerms, inRange))
	for _, r := range rows {
		if len(r) < 4 {
			continue
		}
		i := int((asInt(r[0]) - start) / bucket)
		if i < 0 || i >= nb {
			continue
		}
		name, c := asString(r[1]), asInt(r[2])
		if !keep[name] {
			name = "other"
		}
		ev.Timeline[i].Series[name] += c
		ev.Timeline[i].Total += c
		ev.ErrorTimeline[i] += asInt(r[3])
	}
	return ev
}

func (s *Store) overviewNotable(ctx context.Context, since, prev time.Time, fail func(error)) *OverviewNotable {
	n := &OverviewNotable{OpenBySeverity: map[string]int{}}
	status := map[string]int64{}
	for _, r := range s.q(ctx, fail, `SELECT severity, status, count() FROM notable_events FINAL GROUP BY severity, status`) {
		if len(r) < 3 {
			continue
		}
		sev, st, c := asString(r[0]), asString(r[1]), asInt(r[2])
		n.Total += c
		status[st] += c
		if st != "closed" {
			n.Open += c
			n.OpenBySeverity[sev] += int(c)
		}
	}
	for k, v := range status {
		n.ByStatus = append(n.ByStatus, Count{Key: k, Count: v})
	}
	sort.Slice(n.ByStatus, func(i, j int) bool { return n.ByStatus[i].Count > n.ByStatus[j].Count })

	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT countIf(created_at >= %s), countIf(created_at >= %s AND created_at < %s),
		countIf(status != 'closed' AND owner = ''),
		avgIf(dateDiff('second', created_at, updated_at), status = 'closed')
		FROM notable_events FINAL`, chTime(since), chTime(prev), chTime(since))); len(r) > 0 {
		n.NewInRange = asInt(cell(r, 0, 0))
		n.NewPrevious = asInt(cell(r, 0, 1))
		n.Unassigned = asInt(cell(r, 0, 2))
		n.AvgCloseSecs = asFloat(cell(r, 0, 3))
	}
	open := `FROM notable_events FINAL WHERE status != 'closed'`
	n.TopRules = counts(s.q(ctx, fail, `SELECT rule_name, count() AS c `+open+` GROUP BY rule_name ORDER BY c DESC LIMIT 6`))
	n.TopEntities = counts(s.q(ctx, fail, `SELECT entity, count() AS c `+open+` AND entity != '' GROUP BY entity ORDER BY c DESC LIMIT 6`))
	n.ByMitre = counts(s.q(ctx, fail, `SELECT mitre, count() AS c FROM notable_events FINAL WHERE mitre != '' GROUP BY mitre ORDER BY c DESC LIMIT 8`))
	for _, r := range s.q(ctx, fail, `SELECT toString(id), toString(created_at), rule_name, severity, status, entity, owner, mitre
		`+open+` ORDER BY multiIf(severity='critical',0,severity='high',1,severity='medium',2,3), created_at DESC LIMIT 8`) {
		if len(r) < 8 {
			continue
		}
		n.Recent = append(n.Recent, NotableBrief{ID: asString(r[0]), CreatedAt: asString(r[1]), Rule: asString(r[2]),
			Severity: asString(r[3]), Status: asString(r[4]), Entity: asString(r[5]), Owner: asString(r[6]), Mitre: asString(r[7])})
	}
	return n
}

func (s *Store) overviewAlerts(ctx context.Context, since, prev time.Time, fail func(error)) *OverviewAlerts {
	a := &OverviewAlerts{}
	if r := s.q(ctx, fail, `SELECT countIf(is_alert = 1 AND disabled = 0), countIf(is_alert = 1), countIf(is_alert = 0)
		FROM saved_searches FINAL`); len(r) > 0 {
		a.RulesEnabled = asInt(cell(r, 0, 0))
		a.RulesTotal = asInt(cell(r, 0, 1))
		a.SavedSearches = asInt(cell(r, 0, 2))
	}
	if r := s.q(ctx, fail, `SELECT count() FROM dashboards FINAL`); len(r) > 0 {
		a.Dashboards = asInt(cell(r, 0, 0))
	}
	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT countIf(fired_at >= %s), countIf(fired_at >= %s AND fired_at < %s),
		countIf(fired_at >= %s AND delivered = 0) FROM alert_history`,
		chTime(since), chTime(prev), chTime(since), chTime(since))); len(r) > 0 {
		a.Fired = asInt(cell(r, 0, 0))
		a.FiredPrevious = asInt(cell(r, 0, 1))
		a.Undelivered = asInt(cell(r, 0, 2))
	}
	w := fmt.Sprintf(`FROM alert_history WHERE fired_at >= %s`, chTime(since))
	a.BySeverity = counts(s.q(ctx, fail, `SELECT severity, count() AS c `+w+` GROUP BY severity ORDER BY c DESC`))
	a.TopRules = counts(s.q(ctx, fail, `SELECT search_name, count() AS c `+w+` GROUP BY search_name ORDER BY c DESC LIMIT 6`))
	for _, r := range s.q(ctx, fail, `SELECT search_name, toString(fired_at), result_count, severity, delivered
		FROM alert_history ORDER BY fired_at DESC LIMIT 8`) {
		if len(r) < 5 {
			continue
		}
		a.Recent = append(a.Recent, AlertBrief{Name: asString(r[0]), FiredAt: asString(r[1]), Results: asInt(r[2]),
			Severity: asString(r[3]), Delivered: asInt(r[4]) == 1})
	}
	return a
}

func (s *Store) overviewRecon(ctx context.Context, since, prev time.Time, fail func(error)) *OverviewRecon {
	rc := &OverviewRecon{FindingsBySev: map[string]int64{}}
	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT count(), countIf(status = 'up'), countIf(first_seen >= %s), countIf(last_seen >= %s)
		FROM assets FINAL`, chTime(since), chTime(since))); len(r) > 0 {
		rc.Assets = asInt(cell(r, 0, 0))
		rc.AssetsUp = asInt(cell(r, 0, 1))
		rc.AssetsNew = asInt(cell(r, 0, 2))
		rc.AssetsSeen = asInt(cell(r, 0, 3))
	}
	rc.TopVendors = counts(s.q(ctx, fail, `SELECT vendor, count() AS c FROM assets FINAL WHERE vendor != '' GROUP BY vendor ORDER BY c DESC LIMIT 6`))
	rc.TopOS = counts(s.q(ctx, fail, `SELECT os, count() AS c FROM assets FINAL WHERE os != '' GROUP BY os ORDER BY c DESC LIMIT 6`))
	for _, r := range s.q(ctx, fail, `SELECT ip, hostname, vendor, os, status, toString(first_seen) FROM assets FINAL
		ORDER BY first_seen DESC LIMIT 6`) {
		if len(r) < 6 {
			continue
		}
		rc.NewAssets = append(rc.NewAssets, AssetBrief{IP: asString(r[0]), Hostname: asString(r[1]), Vendor: asString(r[2]),
			OS: asString(r[3]), Status: asString(r[4]), FirstSeen: asString(r[5])})
	}

	if r := s.q(ctx, fail, fmt.Sprintf(`SELECT countIf(started_at >= %s), countIf(started_at >= %s AND started_at < %s),
		countIf(status = 'running'),
		avgIf(dateDiff('second', started_at, finished_at), status = 'completed' AND finished_at > started_at AND started_at >= %s)
		FROM scans FINAL`, chTime(since), chTime(prev), chTime(since), chTime(since))); len(r) > 0 {
		rc.Scans = asInt(cell(r, 0, 0))
		rc.ScansPrevious = asInt(cell(r, 0, 1))
		rc.ScansRunning = asInt(cell(r, 0, 2))
		rc.AvgScanSecs = asFloat(cell(r, 0, 3))
	}
	sw := fmt.Sprintf(`FROM scans FINAL WHERE started_at >= %s`, chTime(since))
	rc.ScansByStatus = counts(s.q(ctx, fail, `SELECT status, count() AS c `+sw+` GROUP BY status ORDER BY c DESC`))
	rc.ScansByTool = counts(s.q(ctx, fail, `SELECT connector, count() AS c `+sw+` GROUP BY connector ORDER BY c DESC LIMIT 8`))
	for _, r := range s.q(ctx, fail, `SELECT toString(id), connector, target, status, finding_count, created_by,
		toString(started_at), toString(finished_at) FROM scans FINAL ORDER BY started_at DESC LIMIT 8`) {
		if len(r) < 8 {
			continue
		}
		fin := asString(r[7])
		if strings.HasPrefix(fin, "1970-") {
			fin = ""
		}
		rc.RecentScans = append(rc.RecentScans, ScanBrief{ID: asString(r[0]), Connector: asString(r[1]), Target: asString(r[2]),
			Status: asString(r[3]), Findings: asInt(r[4]), CreatedBy: asString(r[5]), Started: asString(r[6]), Finished: fin})
	}
	if r := s.q(ctx, fail, `SELECT count() FROM scheduled_scans FINAL WHERE enabled = 1`); len(r) > 0 {
		rc.Schedules = asInt(cell(r, 0, 0))
	}

	for _, r := range s.q(ctx, fail, fmt.Sprintf(`SELECT severity, count(), countIf(created_at >= %s) FROM scan_findings GROUP BY severity`, chTime(since))) {
		if len(r) < 3 {
			continue
		}
		c := asInt(r[1])
		rc.FindingsBySev[asString(r[0])] = c
		rc.Findings += c
		rc.FindingsInRange += asInt(r[2])
	}
	for _, r := range s.q(ctx, fail, `SELECT target, count() AS c,
		countIf(severity='critical') AS crit, countIf(severity='high') AS hi, countIf(severity='medium') AS med
		FROM scan_findings WHERE target != '' GROUP BY target ORDER BY crit DESC, hi DESC, med DESC, c DESC LIMIT 8`) {
		if len(r) < 5 {
			continue
		}
		rc.TopHosts = append(rc.TopHosts, HostFindingAgg{Host: asString(r[0]), Total: asInt(r[1]),
			Critical: asInt(r[2]), High: asInt(r[3]), Medium: asInt(r[4])})
	}
	rc.TopFindingTitles = counts(s.q(ctx, fail, `SELECT title, count() AS c FROM scan_findings WHERE severity != 'info'
		GROUP BY title ORDER BY c DESC LIMIT 6`))
	rc.TopPorts = counts(s.q(ctx, fail, `SELECT if(service != '', concat(port, '/', service), port) AS k, uniqExact(target) AS c
		FROM scan_findings WHERE port != '' AND port != '0' GROUP BY k ORDER BY c DESC LIMIT 8`))
	return rc
}

func (s *Store) overviewSystem(ctx context.Context, fail func(error)) *OverviewSystem {
	sy := &OverviewSystem{}
	if r := s.q(ctx, fail, `SELECT version(), uptime()`); len(r) > 0 {
		sy.ClickHouseVersion = asString(cell(r, 0, 0))
		sy.ClickHouseUptime = asInt(cell(r, 0, 1))
	}
	// Storage needs SELECT on system tables, which a least privilege
	// ClickHouse user may not have. Those failures are expected, so they
	// mark the section limited instead of reporting an error.
	quiet := func(error) { sy.StorageLimited = true }
	if r := s.q(ctx, quiet, `SELECT free_space, total_space FROM system.disks WHERE name = 'default'`); len(r) > 0 {
		sy.DiskFree = asInt(cell(r, 0, 0))
		sy.DiskTotal = asInt(cell(r, 0, 1))
	}
	parts := s.q(ctx, quiet, `SELECT table, sum(rows), sum(bytes_on_disk), sum(data_uncompressed_bytes), count()
		FROM system.parts WHERE active AND database = currentDatabase() GROUP BY table ORDER BY sum(bytes_on_disk) DESC`)
	for _, r := range parts {
		if len(r) < 5 {
			continue
		}
		t := TableUsage{Table: asString(r[0]), Rows: asInt(r[1]), Bytes: asInt(r[2]), Uncompressed: asInt(r[3]), Parts: asInt(r[4])}
		sy.StorageBytes += t.Bytes
		sy.StorageRaw += t.Uncompressed
		sy.Tables = append(sy.Tables, t)
	}
	if len(parts) == 0 {
		var sel []string
		for _, t := range overviewTables {
			sel = append(sel, fmt.Sprintf("SELECT '%s' AS t, count() AS c FROM %s", t, t))
		}
		for _, r := range s.q(ctx, fail, strings.Join(sel, " UNION ALL ")) {
			if len(r) < 2 || asInt(r[1]) == 0 {
				continue
			}
			sy.Tables = append(sy.Tables, TableUsage{Table: asString(r[0]), Rows: asInt(r[1])})
		}
		sort.Slice(sy.Tables, func(i, j int) bool { return sy.Tables[i].Rows > sy.Tables[j].Rows })
	}
	if r := s.q(ctx, fail, `SELECT countIf(disabled = 0) FROM ingest_tokens FINAL`); len(r) > 0 {
		sy.ActiveTokens = asInt(cell(r, 0, 0))
	}
	if r := s.q(ctx, fail, `SELECT uniqExact(name) FROM indexes`); len(r) > 0 {
		sy.Indexes = asInt(cell(r, 0, 0))
	}
	return sy
}

// loginFailureEvents are the audit events that count as a failed sign in.
const loginFailureEvents = `('login.failure','login.ldap_refused','login.oidc_failure','login.saml_failure')`

func (s *Store) overviewAuth(ctx context.Context, since time.Time, fail func(error)) *OverviewAuth {
	au := &OverviewAuth{}
	if r := s.q(ctx, fail, `SELECT count(), countIf(disabled = 0), countIf(totp_enabled = 1) FROM users FINAL`); len(r) > 0 {
		au.Users = asInt(cell(r, 0, 0))
		au.UsersEnabled = asInt(cell(r, 0, 1))
		au.UsersTOTP = asInt(cell(r, 0, 2))
	}
	au.ByRole = counts(s.q(ctx, fail, `SELECT role, count() AS c FROM users FINAL WHERE disabled = 0 GROUP BY role ORDER BY c DESC`))
	if r := s.q(ctx, fail, `SELECT count(), uniqExact(username) FROM sessions FINAL WHERE revoked = 0 AND expires_at > now64(3)`); len(r) > 0 {
		au.ActiveSessions = asInt(cell(r, 0, 0))
		au.ActiveUsers = asInt(cell(r, 0, 1))
	}
	w := fmt.Sprintf(`FROM audit_log WHERE time >= %s`, chTime(since))
	if r := s.q(ctx, fail, `SELECT countIf(event = 'login.success'), countIf(event IN `+loginFailureEvents+`),
		countIf(event = 'login.rate_limited'), countIf(outcome != 'ok') `+w); len(r) > 0 {
		au.Logins = asInt(cell(r, 0, 0))
		au.LoginFailures = asInt(cell(r, 0, 1))
		au.RateLimited = asInt(cell(r, 0, 2))
		au.FailedOutcomes = asInt(cell(r, 0, 3))
	}
	au.TopFailureIPs = counts(s.q(ctx, fail, `SELECT ip, count() AS c `+w+` AND event IN `+loginFailureEvents+` AND ip != ''
		GROUP BY ip ORDER BY c DESC LIMIT 5`))
	au.TopEvents = counts(s.q(ctx, fail, `SELECT event, count() AS c `+w+` GROUP BY event ORDER BY c DESC LIMIT 8`))
	for _, r := range s.q(ctx, fail, `SELECT toString(time), event, actor, ip, outcome FROM audit_log ORDER BY time DESC LIMIT 10`) {
		if len(r) < 5 {
			continue
		}
		au.Recent = append(au.Recent, AuditBrief{Time: asString(r[0]), Event: asString(r[1]), Actor: asString(r[2]),
			IP: asString(r[3]), Outcome: asString(r[4])})
	}
	return au
}
