package intel

import "testing"

func TestParsers(t *testing.T) {
	if plainIP("1.2.3.4 # botnet") != "1.2.3.4" || plainIP("# comment") != "" || plainIP("::1") != "" {
		t.Fatal("plainIP")
	}
	if domainLine("*.Evil.Example") != "evil.example" || domainLine("0.0.0.0 bad.example") != "bad.example" || domainLine("localhost") != "" {
		t.Fatal("domainLine")
	}
	if urlHost("https://login.bad.example:8443/x?y") != "login.bad.example" {
		t.Fatal("urlHost")
	}
	if urlHost("https://docs.google.com/forms/abc") != "" {
		t.Fatal("shared platforms must never be listed whole")
	}
	if hostsLine("127.0.0.1 x.example") != "x.example" {
		t.Fatal("hostsLine")
	}
}
