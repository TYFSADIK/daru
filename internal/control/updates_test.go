package control

import "testing"

func TestCompare(t *testing.T) {
	cases := []struct{ id, installed, latest, want string }{
		{"ollama", "0.40.22", "0.40.22", "no"},
		{"ollama", "0.40.21", "0.40.22", "yes"},
		{"ollama", "0.41.0", "0.40.22", "no"},
		{"llamacpp", "1.1.1-dev", "1.1.1", "no"},
		{"vllm", "0.34.0+cpu", "0.35.0", "yes"},
		{"node", "24.23.0", "24.24.0", "yes"},
		{"worldview", "0.4.0 (92a8b8a)", "92a8b8a", "no"},
		{"worldview", "0.4.0 (92a8b8a)", "2d50a64", "yes"},
		{"hermes", "", "1.0.2", ""},
		{"hermes", "1.0.2", "", ""},
	}
	for _, c := range cases {
		if got := compare(c.id, c.installed, c.latest); got != c.want {
			t.Errorf("compare(%q, %q, %q) = %q, want %q", c.id, c.installed, c.latest, got, c.want)
		}
	}
}
