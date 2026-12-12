package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWorldGeoSearchMergesSources(t *testing.T) {
	nom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/search" || r.URL.Query().Get("q") != "mall town" || r.Header.Get("User-Agent") == "" {
			t.Errorf("unexpected Nominatim request %s %v", r.URL, r.Header)
		}
		_, _ = w.Write([]byte(`[{"lat":"23.75","lon":"90.39","name":"Big Mall","display_name":"Big Mall, Dhaka","category":"shop","type":"mall","boundingbox":["23.74","23.76","90.38","90.40"],"address":{"city":"Dhaka"},"extratags":{"website":"https://x.example","junk":"no"},"osm_type":"way","osm_id":7}]`))
	}))
	defer nom.Close()
	ph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"features":[
			{"properties":{"osm_type":"W","osm_id":7,"name":"Big Mall"},"geometry":{"coordinates":[90.39,23.75]}},
			{"properties":{"osm_type":"N","osm_id":9,"osm_key":"leisure","osm_value":"stadium","name":"Arena","street":"Road 8","city":"Dhaka","country":"Bangladesh","countrycode":"BD","extent":[90.1,23.9,90.2,23.8]},"geometry":{"coordinates":[90.15,23.85]}}]}`))
	}))
	defer ph.Close()
	oldN, oldP := geoNominatimURL, geoPhotonURL
	geoNominatimURL, geoPhotonURL = nom.URL, ph.URL
	defer func() { geoNominatimURL, geoPhotonURL = oldN, oldP }()

	rec := httptest.NewRecorder()
	(&Server{}).handleWorldGeoSearch(rec, httptest.NewRequest("GET", "/x?q=mall+town", nil))
	if rec.Code != 200 {
		t.Fatalf("code %d: %s", rec.Code, rec.Body)
	}
	var out struct{ Results []geoPlace }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 2 {
		t.Fatalf("want the mall once and the arena, got %+v", out.Results)
	}
	m, a := out.Results[0], out.Results[1]
	if m.Name != "Big Mall" || m.Extra["website"] == "" || m.Extra["junk"] != "" || len(m.BBox) != 4 || m.OSM != "https://www.openstreetmap.org/way/7" {
		t.Errorf("mall: %+v", m)
	}
	if a.Name != "Arena" || a.Lat != 23.85 || a.Address["country_code"] != "bd" || a.BBox[0] != 23.8 || a.BBox[1] != 23.9 || a.OSM != "https://www.openstreetmap.org/node/9" {
		t.Errorf("arena: %+v", a)
	}

	rec = httptest.NewRecorder()
	(&Server{}).handleWorldGeoSearch(rec, httptest.NewRequest("GET", "/x?q=a", nil))
	if rec.Code != 400 {
		t.Errorf("a one-letter search answered %d", rec.Code)
	}
}

func TestWorldGeoDetailsRejectsBadPoints(t *testing.T) {
	for _, q := range []string{"", "lat=91&lon=0", "lat=0&lon=181", "lat=x&lon=1"} {
		rec := httptest.NewRecorder()
		(&Server{}).handleWorldGeoDetails(rec, httptest.NewRequest("GET", "/x?"+q, nil))
		if rec.Code != 400 {
			t.Errorf("%q answered %d", q, rec.Code)
		}
	}
}
