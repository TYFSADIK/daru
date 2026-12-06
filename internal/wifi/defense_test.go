package wifi

import "testing"

func TestFrameSource(t *testing.T) {
	cases := map[string]string{
		"12:00:00.0 ... SA:aa:bb:cc:dd:ee:ff DA:ff:ff:ff:ff:ff:ff DeAuthentication": "aa:bb:cc:dd:ee:ff",
		"no addresses here Disassociation":                                          "",
		"SA:zz:zz:zz:zz:zz:zz bad mac":                                              "",
	}
	for line, want := range cases {
		if got := frameSource(line); got != want {
			t.Errorf("frameSource(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestDeauthWatchFlood(t *testing.T) {
	j := &Job{}
	w := &deauthWatch{bySrc: map[string]int{}, job: j}
	line := "SA:aa:bb:cc:dd:ee:ff DA:ff:ff:ff:ff:ff:ff DeAuthentication"
	for i := 0; i < watchThresh; i++ {
		w.line(line)
	}
	j.mu.Lock()
	res := j.Result
	j.mu.Unlock()
	if res == "" {
		t.Fatal("expected a flood verdict after the threshold was crossed")
	}
	if w.total != watchThresh {
		t.Errorf("total = %d, want %d", w.total, watchThresh)
	}
	// A line that is not a deauth/disassoc frame must be ignored.
	before := w.total
	w.line("12:00:00 Beacon (homewifi)")
	if w.total != before {
		t.Errorf("non-deauth line changed the count: %d -> %d", before, w.total)
	}
}
