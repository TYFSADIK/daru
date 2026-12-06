package recon

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseRustscanGreppable(t *testing.T) {
	out := []byte("192.168.2.1 -> [53,80,443,445]\n")
	f := parseRustscan(out, Request{Target: "192.168.2.1"})
	if len(f) != 4 || f[0].Port != "53" || f[3].Port != "445" || f[0].Target != "192.168.2.1" {
		t.Fatalf("got %+v", f)
	}
	if f := parseRustscan([]byte("Open 10.0.0.1:22\n"), Request{}); len(f) != 1 || f[0].Port != "22" {
		t.Fatalf("plain form: got %+v", f)
	}
}

func TestRustscanPorts(t *testing.T) {
	cases := map[string][]string{
		"1-1000":       {"-r", "1-1000"},
		"22,80,443":    {"-p", "22,80,443"},
		"20-22,80":     {"-p", "20,21,22,80"},
		"80, 80 ,8080": {"-p", "80,8080"},
	}
	for in, want := range cases {
		if got := rustscanPorts(in); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
}

func TestFpingArgsSingleHost(t *testing.T) {
	c, _ := Get("fping")
	one, _ := c.build(c, Request{Target: "192.168.2.1"})
	if strings.Contains(strings.Join(one, " "), "-g") {
		t.Fatalf("single host must not use -g: %v", one)
	}
	net, _ := c.build(c, Request{Target: "192.168.2.0/24"})
	if !strings.Contains(strings.Join(net, " "), "-g") {
		t.Fatalf("a network needs -g: %v", net)
	}
}

func TestNormalizeHostTarget(t *testing.T) {
	cases := []struct{ conn, in, ports, wantT, wantP string }{
		{"sslscan", "127.0.0.1:8443", "", "127.0.0.1", "8443"},
		{"tls-cert", "https://example.com/x", "", "example.com", "443"},
		{"sslscan", "example.com", "", "example.com", ""},
		{"hping3", "10.0.0.1:22", "80", "10.0.0.1", "80"},
		{"nmap", "10.0.0.1:22", "", "10.0.0.1:22", ""}, // not a host connector
		{"sslscan", "2001:db8::1", "", "2001:db8::1", ""},
		{"sslscan", "[2001:db8::1]:443", "", "2001:db8::1", "443"},
	}
	for _, c := range cases {
		r := Request{Connector: c.conn, Target: c.in, Ports: c.ports}
		NormalizeHostTarget(&r)
		if r.Target != c.wantT || r.Ports != c.wantP {
			t.Errorf("%s %q: got %q/%q want %q/%q", c.conn, c.in, r.Target, r.Ports, c.wantT, c.wantP)
		}
	}
}

func TestHakrawlerReadsStdin(t *testing.T) {
	c, _ := Get("hakrawler")
	args, _ := c.build(c, Request{Target: "http://127.0.0.1"})
	if !c.stdinTarget || strings.Contains(strings.Join(args, " "), "-url") {
		t.Fatalf("hakrawler must take the URL on stdin: %v", args)
	}
}

func TestZmapDefaultPort(t *testing.T) {
	c, _ := Get("zmap")
	if _, err := c.build(c, Request{Target: "10.0.0.1"}); err != nil {
		t.Fatalf("zmap without ports should default: %v", err)
	}
	if _, err := c.build(c, Request{Target: "10.0.0.1", Ports: "22,80"}); err == nil {
		t.Fatal("zmap must refuse a port list")
	}
}

func TestParseAmassV4Graph(t *testing.T) {
	out := []byte("example.com (FQDN) --> mx_record --> route1.mx.cloudflare.net (FQDN)\n" +
		"www.example.com (FQDN) --> a_record --> 192.0.2.1 (IPAddress)\n" +
		"dev.example.com (FQDN) --> cname_record --> www.example.com (FQDN)\n" +
		"plain.example.com\n")
	f := parseHostList(out, Request{Target: "example.com"})
	got := map[string]bool{}
	for _, x := range f {
		got[x.Title] = true
	}
	for _, want := range []string{"example.com", "www.example.com", "dev.example.com", "plain.example.com"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	if got["route1.mx.cloudflare.net"] {
		t.Error("a provider's MX host is not a subdomain")
	}
}

func TestBenignNoResult(t *testing.T) {
	if _, ok := benignNoResult("snmpwalk", "Timeout: No Response from 192.168.2.1"); !ok {
		t.Error("snmp timeout is an answer")
	}
	if _, ok := benignNoResult("nmap", "anything"); ok {
		t.Error("unrelated tool")
	}
}

func TestParseDnsreconJSON(t *testing.T) {
	out := []byte(`[{"arguments":"x","type":"ScanInfo"},
{"address":"192.0.2.1","domain":"example.com","mname":"ns1.example.net","type":"SOA"},
{"address":"192.0.2.10","name":"example.com","type":"A"},
{"address":"192.0.2.10","name":"example.com","type":"A"},
{"strings":"v=spf1 -all","name":"example.com","type":"TXT"}]`)
	f := parseDnsrecon(out, Request{Target: "example.com"})
	if len(f) != 3 {
		t.Fatalf("want 3 records, got %d: %+v", len(f), f)
	}
	if f[1].Title != "A example.com → 192.0.2.10" || f[2].Fields["strings"] != "v=spf1 -all" {
		t.Fatalf("got %+v", f)
	}
}
