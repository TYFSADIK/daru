package recon

import "testing"

// A host line with no vendor must not take the following line as its
// vendor (regression: the columns were split with \s, which spans lines).
func TestParseArpScanVendorStaysOnItsLine(t *testing.T) {
	out := "Interface: wlan0, type: EN10MB, MAC: 00:11:22:33:44:55, IPv4: 192.168.2.149\n" +
		"Starting arp-scan 1.10.0 with 256 hosts\n" +
		"192.168.2.1\ta0:39:f9:2c:51:b5\n" +
		"192.168.2.19\t36:47:9d:46:d3:f1\tApple, Inc.\n" +
		"192.168.2.148\tb2:78:9c:54:c4:4c\n" +
		"\n" +
		"9 packets received by filter, 0 packets dropped by kernel\n"
	macs, vendors := parseArpScan(out)
	if len(macs) != 3 {
		t.Fatalf("got %d hosts, want 3: %v", len(macs), macs)
	}
	if v := vendors["192.168.2.1"]; v != "" {
		t.Errorf("192.168.2.1 vendor = %q, want empty", v)
	}
	if v := vendors["192.168.2.148"]; v != "" {
		t.Errorf("192.168.2.148 vendor = %q, want empty", v)
	}
	if v := vendors["192.168.2.19"]; v != "Apple, Inc." {
		t.Errorf("192.168.2.19 vendor = %q, want Apple, Inc.", v)
	}
	if macs["192.168.2.19"] != "36:47:9d:46:d3:f1" {
		t.Errorf("192.168.2.19 mac = %q", macs["192.168.2.19"])
	}
}
