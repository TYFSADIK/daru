package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Place search and place details for the World view page. The browser asks
// Daru, and Daru asks free public services, so the page needs no extra
// permissions and repeated questions are answered from a cache:
//
//   - OpenStreetMap Nominatim: names to places, and places to addresses.
//   - Photon (komoot): a second, more forgiving search over the same
//     OpenStreetMap data, for misspelt or partial names.
//     Its usage policy allows one request a second with an identifying
//     User-Agent, which is enforced here for every user together.
//   - Open-Meteo: weather, the forecast, elevation, time zone, air quality.
//   - Wikipedia: articles about things near the point.
//   - Wikipedia: summaries of the town, region and country.

// The services' addresses; tests point them at local servers.
var (
	geoNominatimURL = "https://nominatim.openstreetmap.org"
	geoPhotonURL    = "https://photon.komoot.io"
	geoMeteoURL     = "https://api.open-meteo.com"
	geoAirURL       = "https://air-quality-api.open-meteo.com"
	geoWikiURL      = "https://en.wikipedia.org"
)

const geoUserAgent = "Daru-SIEM/1 (self-hosted security console; World view place search)"

type geoCacheEntry struct {
	at   time.Time
	ttl  time.Duration
	body []byte
}

type geoService struct {
	client *http.Client

	mu    sync.Mutex
	cache map[string]geoCacheEntry

	nomMu   sync.Mutex // one Nominatim request at a time
	nomLast time.Time
}

var worldGeo = &geoService{client: &http.Client{Timeout: 10 * time.Second}, cache: map[string]geoCacheEntry{}}

func (g *geoService) cached(key string) ([]byte, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.cache[key]
	if !ok || time.Since(e.at) > e.ttl {
		return nil, false
	}
	return e.body, true
}

func (g *geoService) store(key string, body []byte, ttl time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.cache) >= 2000 {
		// Drop the expired entries, then the oldest half if still full.
		for k, e := range g.cache {
			if time.Since(e.at) > e.ttl {
				delete(g.cache, k)
			}
		}
		if len(g.cache) >= 2000 {
			cut := time.Now()
			for _, e := range g.cache {
				if e.at.Before(cut) {
					cut = e.at
				}
			}
			mid := cut.Add(time.Since(cut) / 2)
			for k, e := range g.cache {
				if e.at.Before(mid) {
					delete(g.cache, k)
				}
			}
		}
	}
	g.cache[key] = geoCacheEntry{at: time.Now(), ttl: ttl, body: body}
}

// get fetches a URL and decodes its JSON into out, through the cache.
func (g *geoService) get(ctx context.Context, rawURL string, ttl time.Duration, out any) error {
	if b, ok := g.cached(rawURL); ok {
		return json.Unmarshal(b, out)
	}
	if strings.HasPrefix(rawURL, geoNominatimURL) {
		// Nominatim: at most one request a second, for everyone together.
		g.nomMu.Lock()
		wait := time.Until(g.nomLast.Add(1100 * time.Millisecond))
		if wait > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				g.nomMu.Unlock()
				return ctx.Err()
			}
		}
		g.nomLast = time.Now()
		g.nomMu.Unlock()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", geoUserAgent)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en")
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d", req.URL.Host, resp.StatusCode)
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s: unreadable answer", req.URL.Host)
	}
	g.store(rawURL, b, ttl)
	return nil
}

// geoPlace is one place, as the page shows it.
type geoPlace struct {
	Name     string            `json:"name"`
	Display  string            `json:"display"`
	Lat      float64           `json:"lat"`
	Lon      float64           `json:"lon"`
	Category string            `json:"category,omitempty"`
	Type     string            `json:"type,omitempty"`
	BBox     []float64         `json:"bbox,omitempty"` // south, north, west, east
	Address  map[string]string `json:"address,omitempty"`
	Extra    map[string]string `json:"extra,omitempty"`
	OSM      string            `json:"osm,omitempty"`
}

type nominatimPlace struct {
	Lat         string            `json:"lat"`
	Lon         string            `json:"lon"`
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name"`
	Category    string            `json:"category"`
	Class       string            `json:"class"`
	Type        string            `json:"type"`
	BoundingBox []string          `json:"boundingbox"`
	Address     map[string]string `json:"address"`
	ExtraTags   map[string]string `json:"extratags"`
	OSMType     string            `json:"osm_type"`
	OSMID       int64             `json:"osm_id"`
	Error       string            `json:"error"`
}

// Extra tags worth showing; the rest is noise for people.
var geoExtraKeys = []string{"population", "wikipedia", "wikidata", "website", "opening_hours", "phone", "ele", "capital", "official_name", "operator", "brand", "cuisine", "denomination", "religion", "heritage", "start_date", "height", "iata", "icao", "surface", "maxspeed", "lanes", "ref", "oneway"}

func (p nominatimPlace) toPlace() geoPlace {
	lat, _ := strconv.ParseFloat(p.Lat, 64)
	lon, _ := strconv.ParseFloat(p.Lon, 64)
	out := geoPlace{Name: p.Name, Display: p.DisplayName, Lat: lat, Lon: lon, Category: firstNonBlank(p.Category, p.Class), Type: p.Type, Address: p.Address}
	if out.Name == "" {
		out.Name, _, _ = strings.Cut(p.DisplayName, ",")
	}
	if len(p.BoundingBox) == 4 {
		bb := make([]float64, 4)
		ok := true
		for i, s := range p.BoundingBox {
			v, err := strconv.ParseFloat(s, 64)
			if err != nil {
				ok = false
				break
			}
			bb[i] = v
		}
		if ok {
			out.BBox = bb
		}
	}
	for _, k := range geoExtraKeys {
		if v := p.ExtraTags[k]; v != "" {
			if out.Extra == nil {
				out.Extra = map[string]string{}
			}
			out.Extra[k] = v
		}
	}
	if p.OSMType != "" && p.OSMID != 0 {
		t := map[string]string{"N": "node", "W": "way", "R": "relation", "node": "node", "way": "way", "relation": "relation"}[p.OSMType]
		if t != "" {
			out.OSM = fmt.Sprintf("https://www.openstreetmap.org/%s/%d", t, p.OSMID)
		}
	}
	return out
}

func firstNonBlank(a ...string) string {
	for _, s := range a {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func (s *Server) handleWorldGeoSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 || len(q) > 200 {
		writeError(w, http.StatusBadRequest, "type at least 2 characters")
		return
	}
	limit := 10
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 25 {
		limit = n
	}
	v := url.Values{"format": {"jsonv2"}, "q": {q}, "limit": {strconv.Itoa(limit)}, "addressdetails": {"1"}, "extratags": {"1"}}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	var found []nominatimPlace
	var photon photonAnswer
	var nomErr, phErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		nomErr = worldGeo.get(ctx, geoNominatimURL+"/search?"+v.Encode(), 24*time.Hour, &found)
	}()
	go func() {
		defer wg.Done()
		pv := url.Values{"q": {q}, "limit": {strconv.Itoa(limit)}, "lang": {"en"}}
		phErr = worldGeo.get(ctx, geoPhotonURL+"/api/?"+pv.Encode(), 24*time.Hour, &photon)
	}()
	wg.Wait()
	if nomErr != nil && phErr != nil {
		writeError(w, http.StatusBadGateway, "place search is unavailable right now: "+nomErr.Error())
		return
	}
	out := make([]geoPlace, 0, len(found)+len(photon.Features))
	seen := map[string]bool{}
	for _, p := range found {
		gp := p.toPlace()
		seen[gp.OSM] = gp.OSM != ""
		out = append(out, gp)
	}
	// Photon's answers that Nominatim did not give, after Nominatim's.
	for _, f := range photon.Features {
		gp := f.toPlace()
		if gp.OSM != "" && seen[gp.OSM] {
			continue
		}
		seen[gp.OSM] = gp.OSM != ""
		out = append(out, gp)
		if len(out) >= limit+5 {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out, "attribution": "Search by OpenStreetMap Nominatim and Photon (komoot), © OpenStreetMap contributors (ODbL)"})
}

type photonAnswer struct {
	Features []photonFeature `json:"features"`
}

type photonFeature struct {
	Properties struct {
		OSMType     string    `json:"osm_type"`
		OSMID       int64     `json:"osm_id"`
		OSMKey      string    `json:"osm_key"`
		OSMValue    string    `json:"osm_value"`
		Name        string    `json:"name"`
		HouseNumber string    `json:"housenumber"`
		Street      string    `json:"street"`
		Locality    string    `json:"locality"`
		District    string    `json:"district"`
		City        string    `json:"city"`
		County      string    `json:"county"`
		State       string    `json:"state"`
		Country     string    `json:"country"`
		CountryCode string    `json:"countrycode"`
		Postcode    string    `json:"postcode"`
		Extent      []float64 `json:"extent"` // west, north, east, south
	} `json:"properties"`
	Geometry struct {
		Coordinates []float64 `json:"coordinates"`
	} `json:"geometry"`
}

func (f photonFeature) toPlace() geoPlace {
	pr := f.Properties
	out := geoPlace{Name: pr.Name, Category: pr.OSMKey, Type: pr.OSMValue, Address: map[string]string{}}
	if len(f.Geometry.Coordinates) == 2 {
		out.Lon, out.Lat = f.Geometry.Coordinates[0], f.Geometry.Coordinates[1]
	}
	street := strings.TrimSpace(strings.Join([]string{pr.HouseNumber, pr.Street}, " "))
	if out.Name == "" {
		out.Name = street
	}
	parts := []string{}
	for _, x := range []string{out.Name, street, pr.Locality, pr.District, pr.City, pr.County, pr.State, pr.Postcode, pr.Country} {
		if x != "" && !slices.Contains(parts, x) {
			parts = append(parts, x)
		}
	}
	out.Display = strings.Join(parts, ", ")
	for k, v := range map[string]string{"house_number": pr.HouseNumber, "road": pr.Street, "suburb": pr.District, "neighbourhood": pr.Locality, "city": pr.City, "county": pr.County, "state": pr.State, "country": pr.Country, "postcode": pr.Postcode, "country_code": strings.ToLower(pr.CountryCode)} {
		if v != "" {
			out.Address[k] = v
		}
	}
	if len(pr.Extent) == 4 {
		out.BBox = []float64{pr.Extent[3], pr.Extent[1], pr.Extent[0], pr.Extent[2]}
	}
	if t := map[string]string{"N": "node", "W": "way", "R": "relation"}[pr.OSMType]; t != "" && pr.OSMID != 0 {
		out.OSM = fmt.Sprintf("https://www.openstreetmap.org/%s/%d", t, pr.OSMID)
	}
	return out
}

type wikiPage struct {
	Title   string  `json:"title"`
	Desc    string  `json:"desc,omitempty"`
	Extract string  `json:"extract,omitempty"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
	DistM   float64 `json:"dist_m"`
	URL     string  `json:"url"`
}

func geoDistM(lat1, lon1, lat2, lon2 float64) float64 {
	const r = 6371000.0
	p1, p2 := lat1*math.Pi/180, lat2*math.Pi/180
	dp, dl := (lat2-lat1)*math.Pi/180, (lon2-lon1)*math.Pi/180
	a := math.Sin(dp/2)*math.Sin(dp/2) + math.Cos(p1)*math.Cos(p2)*math.Sin(dl/2)*math.Sin(dl/2)
	return 2 * r * math.Asin(math.Min(1, math.Sqrt(a)))
}

func (s *Server) handleWorldGeoDetails(w http.ResponseWriter, r *http.Request) {
	lat, err1 := strconv.ParseFloat(r.URL.Query().Get("lat"), 64)
	lon, err2 := strconv.ParseFloat(r.URL.Query().Get("lon"), 64)
	if err1 != nil || err2 != nil || math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 {
		writeError(w, http.StatusBadRequest, "lat and lon are needed")
		return
	}
	// About 100 m: nearby points share the cache.
	lat, lon = math.Round(lat*1000)/1000, math.Round(lon*1000)/1000
	zoom := 18
	if z, err := strconv.Atoi(r.URL.Query().Get("zoom")); err == nil && z >= 3 && z <= 18 {
		zoom = z
	}
	radius := 10000
	if v, err := strconv.Atoi(r.URL.Query().Get("radius")); err == nil && v >= 100 && v <= 10000 {
		radius = v
	}
	ll := func(v url.Values) url.Values {
		v.Set("latitude", strconv.FormatFloat(lat, 'f', 3, 64))
		v.Set("longitude", strconv.FormatFloat(lon, 'f', 3, 64))
		return v
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	out := map[string]any{"lat": lat, "lon": lon}
	errs := map[string]string{}
	var mu sync.Mutex
	set := func(k string, v any, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			errs[k] = err.Error()
			return
		}
		out[k] = v
	}
	var wg sync.WaitGroup
	var place *geoPlace
	wg.Add(4)
	go func() {
		defer wg.Done()
		v := url.Values{"format": {"jsonv2"}, "lat": {strconv.FormatFloat(lat, 'f', 5, 64)}, "lon": {strconv.FormatFloat(lon, 'f', 5, 64)},
			"zoom": {strconv.Itoa(zoom)}, "addressdetails": {"1"}, "extratags": {"1"}}
		var p nominatimPlace
		err := worldGeo.get(ctx, geoNominatimURL+"/reverse?"+v.Encode(), 7*24*time.Hour, &p)
		if err == nil && p.Error != "" {
			// Open sea, the poles: nothing has an address there.
			set("place", nil, nil)
			return
		}
		if err == nil {
			pp := p.toPlace()
			mu.Lock()
			place = &pp
			mu.Unlock()
		}
		set("place", place, err)
	}()
	go func() {
		defer wg.Done()
		v := ll(url.Values{
			"current":       {"temperature_2m,relative_humidity_2m,apparent_temperature,is_day,precipitation,weather_code,cloud_cover,pressure_msl,wind_speed_10m,wind_direction_10m,wind_gusts_10m,visibility,uv_index"},
			"daily":         {"weather_code,temperature_2m_max,temperature_2m_min,sunrise,sunset,daylight_duration,precipitation_sum,precipitation_probability_max,wind_speed_10m_max,uv_index_max"},
			"timezone":      {"auto"},
			"forecast_days": {"5"},
		})
		var m map[string]any
		err := worldGeo.get(ctx, geoMeteoURL+"/v1/forecast?"+v.Encode(), 15*time.Minute, &m)
		set("weather", m, err)
	}()
	go func() {
		defer wg.Done()
		v := ll(url.Values{"current": {"us_aqi,european_aqi,pm2_5,pm10,ozone,nitrogen_dioxide,carbon_monoxide,dust"}, "timezone": {"auto"}})
		var m map[string]any
		err := worldGeo.get(ctx, geoAirURL+"/v1/air-quality?"+v.Encode(), 30*time.Minute, &m)
		set("air", m, err)
	}()
	go func() {
		defer wg.Done()
		v := url.Values{"action": {"query"}, "format": {"json"}, "generator": {"geosearch"},
			"ggscoord":  {strconv.FormatFloat(lat, 'f', 4, 64) + "|" + strconv.FormatFloat(lon, 'f', 4, 64)},
			"ggsradius": {strconv.Itoa(radius)}, "ggslimit": {"15"},
			"prop": {"coordinates|description|extracts"}, "exintro": {"1"}, "explaintext": {"1"}, "exsentences": {"2"}, "exlimit": {"max"}}
		var m struct {
			Query struct {
				Pages map[string]struct {
					Title       string `json:"title"`
					Description string `json:"description"`
					Extract     string `json:"extract"`
					Coordinates []struct {
						Lat float64 `json:"lat"`
						Lon float64 `json:"lon"`
					} `json:"coordinates"`
				} `json:"pages"`
			} `json:"query"`
		}
		err := worldGeo.get(ctx, geoWikiURL+"/w/api.php?"+v.Encode(), 24*time.Hour, &m)
		pages := []wikiPage{}
		for _, p := range m.Query.Pages {
			wp := wikiPage{Title: p.Title, Desc: p.Description, Extract: p.Extract, URL: "https://en.wikipedia.org/wiki/" + url.PathEscape(strings.ReplaceAll(p.Title, " ", "_"))}
			if len(p.Coordinates) > 0 {
				wp.Lat, wp.Lon = p.Coordinates[0].Lat, p.Coordinates[0].Lon
				wp.DistM = math.Round(geoDistM(lat, lon, wp.Lat, wp.Lon))
			}
			pages = append(pages, wp)
		}
		for i := 1; i < len(pages); i++ {
			for j := i; j > 0 && pages[j].DistM < pages[j-1].DistM; j-- {
				pages[j], pages[j-1] = pages[j-1], pages[j]
			}
		}
		set("wiki", pages, err)
	}()
	wg.Wait()

	// Wikipedia's summaries of the town and the country the address names.
	if place != nil {
		type summary struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Extract     string `json:"extract"`
			Type        string `json:"type"`
			URLs        struct {
				Desktop struct {
					Page string `json:"page"`
				} `json:"desktop"`
			} `json:"content_urls"`
		}
		about := []map[string]string{}
		var amu sync.Mutex
		var awg sync.WaitGroup
		town := firstNonBlank(place.Address["city"], place.Address["town"], place.Address["village"], place.Address["municipality"], place.Address["county"])
		names := []string{}
		for _, n := range []string{town, place.Address["state"], place.Address["country"]} {
			if n != "" && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		results := make([]map[string]string, len(names))
		for i, n := range names {
			awg.Add(1)
			go func(i int, n string) {
				defer awg.Done()
				var sm summary
				if err := worldGeo.get(ctx, geoWikiURL+"/api/rest_v1/page/summary/"+url.PathEscape(strings.ReplaceAll(n, " ", "_")), 7*24*time.Hour, &sm); err != nil || sm.Type != "standard" || sm.Extract == "" {
					return
				}
				amu.Lock()
				results[i] = map[string]string{"name": n, "title": sm.Title, "desc": sm.Description, "extract": sm.Extract, "url": sm.URLs.Desktop.Page}
				amu.Unlock()
			}(i, n)
		}
		awg.Wait()
		for _, r := range results {
			if r != nil {
				about = append(about, r)
			}
		}
		set("about", about, nil)
	}
	out["errors"] = errs
	out["attribution"] = "Address © OpenStreetMap contributors (Nominatim) · Weather and air: Open-Meteo.com (CC BY 4.0) · Articles: Wikipedia (CC BY-SA) "
	writeJSON(w, http.StatusOK, out)
}
