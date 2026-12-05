package geo

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLookupRealDB(t *testing.T) {
	home, _ := os.UserHomeDir()
	p := filepath.Join(home, ".daru", "geoip", "dbip-city-lite.mmdb")
	if _, err := os.Stat(p); err != nil {
		t.Skip("no local database")
	}
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	pl, ok := d.Lookup("8.8.8.8")
	if !ok || pl.ISO != "US" {
		t.Fatalf("8.8.8.8 -> %+v %v", pl, ok)
	}
	if _, ok := d.Lookup("192.168.1.1"); ok {
		t.Fatal("a private address must not be placed")
	}
}
