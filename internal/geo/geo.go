// Package geo places IP addresses on the map with the free DB-IP "IP to
// City Lite" database (CC BY 4.0, https://db-ip.com). The file is read
// locally, so no address ever leaves this computer to be located.
package geo

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// Attribution must be shown wherever locations are displayed.
const Attribution = "IP geolocation by DB-IP (db-ip.com), CC BY 4.0"

// Place is where an address is.
type Place struct {
	City    string  `json:"city,omitempty"`
	Region  string  `json:"region,omitempty"`
	Country string  `json:"country,omitempty"`
	ISO     string  `json:"iso,omitempty"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
}

// DB is a loaded location database; it is safe for concurrent use.
type DB struct {
	mu   sync.RWMutex
	r    *maxminddb.Reader
	path string
}

// Open loads the database at path. A missing file is not an error: the DB
// then answers nothing until Update downloads it.
func Open(path string) (*DB, error) {
	d := &DB{path: path}
	if _, err := os.Stat(path); err == nil {
		r, err := maxminddb.Open(path)
		if err != nil {
			return d, err
		}
		d.r = r
	}
	return d, nil
}

// Ready reports whether a database is loaded.
func (d *DB) Ready() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.r != nil
}

type record struct {
	City struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"city"`
	Country struct {
		ISO   string            `maxminddb:"iso_code"`
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"country"`
	Subdivisions []struct {
		Names map[string]string `maxminddb:"names"`
	} `maxminddb:"subdivisions"`
	Location struct {
		Lat float64 `maxminddb:"latitude"`
		Lon float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

// Lookup returns where ip is, or ok=false when unknown.
func (d *DB) Lookup(ip string) (Place, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return Place{}, false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return Place{}, false
	}
	var rec record
	res := d.r.Lookup(addr)
	if !res.Found() || res.Decode(&rec) != nil {
		return Place{}, false
	}
	p := Place{City: rec.City.Names["en"], Country: rec.Country.Names["en"], ISO: rec.Country.ISO, Lat: rec.Location.Lat, Lon: rec.Location.Lon}
	if len(rec.Subdivisions) > 0 {
		p.Region = rec.Subdivisions[0].Names["en"]
	}
	if p.Lat == 0 && p.Lon == 0 {
		return p, false
	}
	return p, true
}

// Updated returns when the database file was last replaced.
func (d *DB) Updated() time.Time {
	fi, err := os.Stat(d.path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// Update downloads this month's database (or last month's, early in the
// month) and swaps it in.
func (d *DB) Update(ctx context.Context) error {
	now := time.Now().UTC()
	var lastErr error
	for _, m := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-city-lite-%s.mmdb.gz", m.Format("2006-01"))
		if lastErr = d.download(ctx, url); lastErr == nil {
			return nil
		}
	}
	return lastErr
}

func (d *DB) download(ctx context.Context, url string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", url, resp.Status)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	f, err := os.Create(tmp) // #nosec G304 -- path is Daru's own data folder or a configured file
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(zr, 1<<30)); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = f.Close()
	r, err := maxminddb.Open(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("downloaded database is not valid: %w", err)
	}
	_ = r.Close()
	if err := os.Rename(tmp, d.path); err != nil {
		return err
	}
	nr, err := maxminddb.Open(d.path)
	if err != nil {
		return err
	}
	d.mu.Lock()
	old := d.r
	d.r = nr
	d.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Run refreshes the database every 30 days, and at start when missing.
func (d *DB) Run(ctx context.Context, logf func(msg string, args ...any)) {
	for {
		if !d.Ready() || time.Since(d.Updated()) > 30*24*time.Hour {
			if err := d.Update(ctx); err != nil {
				logf("geo: database update failed", "err", err)
			} else {
				logf("geo: location database updated")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}
