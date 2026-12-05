package wifi

import "testing"

func TestParseIWDev(t *testing.T) {
	out := `phy#1
	Interface wlan1
		ifindex 3
		addr 5a:86:86:e2:b3:b9
		type managed
phy#0
	Unnamed/non-netdev interface
		wdev 0x2
		addr 84:5c:f3:f1:0e:eb
		type P2P-device
	Interface wlan0
		ifindex 2
		addr 9e:b0:03:d8:ed:63
		ssid HomeNet
		type managed
		channel 44 (5220 MHz), width: 160 MHz`
	ads := parseIWDev(out)
	if len(ads) != 2 {
		t.Fatalf("want 2 named interfaces, got %d: %+v", len(ads), ads)
	}
	var w0 *Adapter
	for i := range ads {
		if ads[i].Iface == "wlan0" {
			w0 = &ads[i]
		}
	}
	if w0 == nil {
		t.Fatal("wlan0 not found")
	}
	if w0.Phy != "phy0" || w0.Connected != "HomeNet" || w0.Channel != 44 || w0.Mode != "managed" {
		t.Fatalf("wlan0 parsed wrong: %+v", w0)
	}
}

func TestParsePhyInfo(t *testing.T) {
	out := `Wiphy phy1
	Supported interface modes:
		 * managed
		 * AP
		 * AP/VLAN
		 * monitor
	Band 1:
		Frequencies:
			* 2412 MHz [1] (20.0 dBm)
			* 2437 MHz [6] (20.0 dBm)
	Band 2:
		Frequencies:
			* 5180 MHz [36] (20.0 dBm)`
	modes, bands := parsePhyInfo(out)
	hasMon := false
	for _, m := range modes {
		if m == "monitor" {
			hasMon = true
		}
	}
	if !hasMon {
		t.Fatalf("monitor mode not detected in %v", modes)
	}
	if len(bands) != 2 || bands[0] != "2.4 GHz" || bands[1] != "5 GHz" {
		t.Fatalf("bands wrong: %v", bands)
	}
}

func TestParseAirodumpCSV(t *testing.T) {
	csv := "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n" +
		"AA:BB:CC:DD:EE:FF, 2026-12-05 10:00:00, 2026-12-05 10:05:00, 6, 130, WPA2, CCMP, PSK, -42, 120, 10, 0.0.0.0, 7, MyHome, \n" +
		"11:22:33:44:55:66, 2026-12-05 10:00:00, 2026-12-05 10:05:00, 11, 54, WPA2, CCMP, PSK, -70, 30, 0, 0.0.0.0, 0, , \n" +
		"\n" +
		"Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n" +
		"99:88:77:66:55:44, 2026-12-05 10:01:00, 2026-12-05 10:05:00, -50, 200, AA:BB:CC:DD:EE:FF, HomeA,HomeB\n" +
		"12:34:56:78:9A:BC, 2026-12-05 10:02:00, 2026-12-05 10:05:00, -80, 5, (not associated), SomeNet\n"
	res := parseAirodumpCSV(csv)
	if len(res.APs) != 2 {
		t.Fatalf("want 2 APs, got %d", len(res.APs))
	}
	if res.APs[0].ESSID != "MyHome" || res.APs[0].Channel != 6 || res.APs[0].Power != -42 || res.APs[0].Privacy != "WPA2" {
		t.Fatalf("AP0 parsed wrong: %+v", res.APs[0])
	}
	if res.APs[1].ESSID != "(hidden)" {
		t.Fatalf("hidden ESSID not labelled: %+v", res.APs[1])
	}
	if res.APs[0].Clients != 1 {
		t.Fatalf("AP0 should have 1 client, got %d", res.APs[0].Clients)
	}
	if len(res.Clients) != 2 {
		t.Fatalf("want 2 clients, got %d", len(res.Clients))
	}
	if len(res.Clients[0].Probes) != 2 || res.Clients[0].Probes[0] != "HomeA" {
		t.Fatalf("client probes wrong: %+v", res.Clients[0])
	}
}

func TestValidIfaceAndMAC(t *testing.T) {
	for _, ok := range []string{"wlan0", "wlp0s20f0u6", "wlan0mon"} {
		if !validIface(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "wlan0;rm -rf", "a b", "$(x)", "../x"} {
		if validIface(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
	if !isMAC("aa:bb:cc:dd:ee:ff") || isMAC("aa:bb:cc") || isMAC("zz:bb:cc:dd:ee:ff") {
		t.Error("isMAC wrong")
	}
}

func TestCatalogAndInstallScript(t *testing.T) {
	if len(Catalog) < 20 {
		t.Fatalf("catalog too small: %d", len(Catalog))
	}
	seen := map[string]bool{}
	for _, tool := range Catalog {
		if tool.ID == "" || tool.Binary == "" || tool.Group == "" {
			t.Errorf("tool missing fields: %+v", tool)
		}
		if seen[tool.ID] {
			t.Errorf("duplicate id %q", tool.ID)
		}
		seen[tool.ID] = true
	}
	if _, ok := ToolByID("aircrack-ng"); !ok {
		t.Error("aircrack-ng missing from catalog")
	}
	if s := InstallScript(); len(s) < 40 || s[:2] != "#!" {
		t.Errorf("install script looks wrong")
	}
}

func TestSafeName(t *testing.T) {
	for _, ok := range []string{"hs-MyHome-120000-01.cap", "pmkid-x.pcapng", "a.22000"} {
		if !safeName(ok) {
			t.Errorf("%q should be a safe name", ok)
		}
	}
	for _, bad := range []string{"", "../x.cap", "x.txt", "a/b.cap", "x.cap.exe"} {
		if safeName(bad) {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestEstimate(t *testing.T) {
	if estimate(36, 8) < 1_000_000_000 {
		t.Error("estimate too small for 36^8")
	}
	if estimate(10, 2) != 100 {
		t.Errorf("10^2 should be 100, got %d", estimate(10, 2))
	}
}
