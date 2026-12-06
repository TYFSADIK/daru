package api

import "testing"

import "github.com/TYFSADIK/daru/internal/wifi"

func TestSecurityClass(t *testing.T) {
	cases := map[[2]string]string{
		{"WPA2", "PSK"}:   "wpa2",
		{"WPA3", "SAE"}:   "wpa3",
		{"WPA", "TKIP"}:   "wpa",
		{"WEP", ""}:       "wep",
		{"", ""}:          "open",
		{"OPN", ""}:       "open",
		{"WPA2 WPA3", ""}: "wpa3",
	}
	for in, want := range cases {
		if got := securityClass(in[0], in[1]); got != want {
			t.Errorf("securityClass(%q,%q)=%q want %q", in[0], in[1], got, want)
		}
	}
}

func TestWifiBand(t *testing.T) {
	for ch, want := range map[int]string{0: "", 6: "2.4 GHz", 36: "5 GHz", 165: "5 GHz", 189: "6 GHz"} {
		if got := wifiBand(ch); got != want {
			t.Errorf("wifiBand(%d)=%q want %q", ch, got, want)
		}
	}
}

func TestScanStats(t *testing.T) {
	res := wifi.ScanResult{
		APs: []wifi.AP{
			{BSSID: "aa", Channel: 6, Privacy: "", Power: -40},
			{BSSID: "bb", Channel: 36, Privacy: "WPA2", Auth: "PSK", Power: -70},
			{BSSID: "cc", Channel: 1, Privacy: "WEP", Power: -55},
		},
		Clients: []wifi.Client{{MAC: "dd"}},
	}
	s := scanStats(res)
	if s["aps"] != 3 || s["clients"] != 1 || s["open"] != 1 || s["wep"] != 1 || s["insecure"] != 2 {
		t.Fatalf("stats wrong: %+v", s)
	}
	if s["band_24"] != 2 || s["band_5"] != 1 || s["strongest"] != -40 {
		t.Fatalf("band/strongest wrong: %+v", s)
	}
	en := enrichScan(res)
	if len(en["aps"].([]map[string]any)) != 3 {
		t.Fatal("enrichScan ap count")
	}
	if en["aps"].([]map[string]any)[0]["security"] != "open" {
		t.Fatal("enrichScan security")
	}
}
