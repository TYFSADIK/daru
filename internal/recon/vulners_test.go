package recon

import "testing"

func TestVulnersFindings(t *testing.T) {
	out := `
  cpe:/a:openbsd:openssh:8.2p1:
    	CVE-2023-38408	9.8	https://vulners.com/cve/CVE-2023-38408	*EXPLOIT*
    	CVE-2020-15778	7.8	https://vulners.com/cve/CVE-2020-15778
    	PACKETSTORM:173661	9.8	https://vulners.com/packetstorm/PACKETSTORM:173661	*EXPLOIT*
    	CVE-2021-41617	4.4	https://vulners.com/cve/CVE-2021-41617`
	f := vulnersFindings(out, "10.0.0.5", "22/tcp", "ssh", "OpenSSH 8.2p1")
	if len(f) != 3 {
		t.Fatalf("want 3 CVE findings, got %d: %+v", len(f), f)
	}
	if f[0].Fields["cve"] != "CVE-2023-38408" || f[0].Severity != "critical" || f[0].Fields["exploit"] != "true" {
		t.Errorf("first finding wrong: %+v", f[0])
	}
	if f[1].Severity != "high" || f[2].Severity != "medium" {
		t.Errorf("severity mapping wrong: %s %s", f[1].Severity, f[2].Severity)
	}
}
