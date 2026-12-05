package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// IntelFeedCount is how many indicators one feed holds.
type IntelFeedCount struct {
	Source  string `json:"source"`
	Kind    string `json:"kind"`
	Count   int64  `json:"count"`
	Updated string `json:"updated"`
}

// ReplaceIntel stores a feed's indicators and drops the ones the feed no
// longer lists.
func (s *Store) ReplaceIntel(ctx context.Context, source, kind string, indicators []string) error {
	if !validName(strings.ReplaceAll(source, "-", "_")) {
		return fmt.Errorf("invalid feed name %q", source)
	}
	stamp := time.Now().UTC().Format("2006-01-02 15:04:05.000")
	for start := 0; start < len(indicators); start += 20000 {
		end := min(start+20000, len(indicators))
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		for _, ind := range indicators[start:end] {
			_ = enc.Encode(map[string]string{"indicator": ind, "kind": kind, "source": source, "updated_at": stamp})
		}
		if err := s.insertJSON(ctx, "threat_intel", buf.Bytes()); err != nil {
			return err
		}
	}
	return s.exec(ctx, fmt.Sprintf("DELETE FROM threat_intel WHERE source = %s AND updated_at < %s",
		quote(source), quote(stamp)))
}

// IntelCounts summarises the stored feeds.
func (s *Store) IntelCounts(ctx context.Context) ([]IntelFeedCount, error) {
	res, err := s.Query(ctx, `SELECT source, any(kind), count(), toString(max(updated_at)) FROM threat_intel FINAL GROUP BY source ORDER BY source`)
	if err != nil {
		return nil, err
	}
	var out []IntelFeedCount
	for _, r := range res.Rows {
		out = append(out, IntelFeedCount{Source: cellAt(r, 0), Kind: cellAt(r, 1), Count: int64(asFloat(r[2])), Updated: cellAt(r, 3)})
	}
	return out, nil
}

// IntelLookup returns the feeds that list each of the given indicators.
func (s *Store) IntelLookup(ctx context.Context, indicators []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(indicators) == 0 {
		return out, nil
	}
	q := make([]string, 0, len(indicators))
	for _, i := range indicators {
		q = append(q, quote(strings.ToLower(strings.TrimSpace(i))))
	}
	res, err := s.Query(ctx, fmt.Sprintf("SELECT indicator, groupUniqArray(source) FROM threat_intel FINAL WHERE indicator IN (%s) GROUP BY indicator", strings.Join(q, ",")))
	if err != nil {
		return nil, err
	}
	for _, r := range res.Rows {
		if arr, ok := r[1].([]any); ok {
			for _, v := range arr {
				out[cellAt(r, 0)] = append(out[cellAt(r, 0)], asString(v))
			}
		}
	}
	return out, nil
}

// IntelHit is an indicator seen in recent events.
type IntelHit struct {
	Indicator string `json:"indicator"`
	Sources   string `json:"sources"`
	Index     string `json:"index"`
	Host      string `json:"host"`
	Raw       string `json:"raw"`
	Count     int64  `json:"count"`
}

// intelFields are the event fields that may hold an address or domain.
var intelFields = []string{"remote_ip", "dest_ip", "src_ip", "dns_query", "tls_sni", "http_host"}

// RecentIntelHits finds known-bad indicators in events received in the last
// window.
func (s *Store) RecentIntelHits(ctx context.Context, window time.Duration) ([]IntelHit, error) {
	parts := make([]string, len(intelFields))
	for i, f := range intelFields {
		parts[i] = fmt.Sprintf("lower(fields[%s])", quote(f))
	}
	sql := fmt.Sprintf(`SELECT e.ind, groupUniqArray(t.source), any(e.idx), any(e.h), any(e.raw), count()
		FROM (SELECT arrayJoin([%s]) AS ind, "index" AS idx, host AS h, _raw AS raw
		      FROM events WHERE _received > now64(3) - INTERVAL %d SECOND) AS e
		INNER JOIN (SELECT indicator, source FROM threat_intel FINAL) AS t ON e.ind = t.indicator
		WHERE e.ind != '' GROUP BY e.ind LIMIT 200`, strings.Join(parts, ", "), int(window.Seconds()))
	res, err := s.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	var out []IntelHit
	for _, r := range res.Rows {
		var src []string
		if arr, ok := r[1].([]any); ok {
			for _, v := range arr {
				src = append(src, asString(v))
			}
		}
		out = append(out, IntelHit{Indicator: cellAt(r, 0), Sources: strings.Join(src, ", "), Index: cellAt(r, 2), Host: cellAt(r, 3), Raw: cellAt(r, 4), Count: int64(asFloat(r[5]))})
	}
	return out, nil
}

// RemoteEndpoint is one outside address this network talked to.
type RemoteEndpoint struct {
	IP       string `json:"ip"`
	Count    int64  `json:"count"`
	Programs string `json:"programs"`
	Devices  string `json:"devices"`
	Ports    string `json:"ports"`
	LastSeen string `json:"last_seen"`
}

// RemoteEndpoints lists outside addresses seen in connection, IDS and
// capture events in the last window, busiest first.
func (s *Store) RemoteEndpoints(ctx context.Context, window time.Duration, limit int) ([]RemoteEndpoint, error) {
	sql := fmt.Sprintf(`SELECT ip, count(), arrayStringConcat(groupUniqArray(5)(prog), ', '), arrayStringConcat(groupUniqArray(5)(dev), ', '),
		arrayStringConcat(groupUniqArray(6)(port), ', '), toString(max(t))
		FROM (SELECT if(fields['remote_ip'] != '', fields['remote_ip'], fields['dest_ip']) AS ip, fields['program'] AS prog,
		             if(fields['src_ip'] != '', fields['src_ip'], host) AS dev,
		             if(fields['remote_port'] != '', fields['remote_port'], fields['dest_port']) AS port, _time AS t
		      FROM events WHERE _time > now64(3) - INTERVAL %d SECOND AND (fields['remote_ip'] != '' OR fields['dest_ip'] != ''))
		WHERE ip != '' AND isIPv4String(ip) AND NOT (isIPAddressInRange(ip, '10.0.0.0/8') OR isIPAddressInRange(ip, '172.16.0.0/12')
		  OR isIPAddressInRange(ip, '192.168.0.0/16') OR isIPAddressInRange(ip, '127.0.0.0/8') OR isIPAddressInRange(ip, '169.254.0.0/16')
		  OR isIPAddressInRange(ip, '224.0.0.0/4') OR isIPAddressInRange(ip, '100.64.0.0/10') OR ip = '255.255.255.255' OR ip = '0.0.0.0')
		GROUP BY ip ORDER BY count() DESC LIMIT %d`, int(window.Seconds()), limit)
	res, err := s.Query(ctx, sql)
	if err != nil {
		return nil, err
	}
	var out []RemoteEndpoint
	for _, r := range res.Rows {
		out = append(out, RemoteEndpoint{IP: cellAt(r, 0), Count: int64(asFloat(r[1])), Programs: cellAt(r, 2), Devices: cellAt(r, 3), Ports: cellAt(r, 4), LastSeen: cellAt(r, 5)})
	}
	return out, nil
}

// insertJSON inserts newline-delimited JSON rows into a table.
func (s *Store) insertJSON(ctx context.Context, table string, rows []byte) error {
	if len(rows) == 0 {
		return nil
	}
	return s.insert(ctx, "INSERT INTO "+table+" FORMAT JSONEachRow\n"+string(rows))
}
