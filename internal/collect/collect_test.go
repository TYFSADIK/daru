package collect

import "testing"

func TestClassify(t *testing.T) {
	cases := map[string][2]string{
		"auth_failure":    {"sshd", "Failed password for invalid user admin from 10.0.0.9 port 4242 ssh2"},
		"sudo":            {"sudo", "taki : TTY=pts/1 ; PWD=/home/taki ; USER=root ; COMMAND=/usr/bin/dnf"},
		"auth_success":    {"sshd", "Accepted publickey for taki from 10.0.0.2"},
		"firewall":        {"kernel", "filter_IN_public_REJECT: IN=wlp0s20f3 SRC=10.0.0.9 DST=10.0.0.2 PROTO=TCP"},
		"service_failure": {"systemd", "foo.service: Failed with result 'exit-code'."},
		"general":         {"gnome-shell", "Window manager warning"},
	}
	for want, c := range cases {
		if got := classify(c[0], c[1]); got != want {
			t.Errorf("classify(%q) = %q, want %q", c[1], got, want)
		}
	}
	if m := reSrcIP.FindStringSubmatch("Failed password for root from 192.168.2.9 port 22"); m == nil || m[1] != "192.168.2.9" {
		t.Errorf("source IP not found: %v", m)
	}
}
