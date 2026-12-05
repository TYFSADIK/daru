package control

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newCenter(t *testing.T) *Center {
	c, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestScriptsWritten(t *testing.T) {
	c := newCenter(t)
	for _, comp := range Components {
		if comp.Script == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(c.dir, comp.Script)); err != nil || st.Mode()&0o100 == 0 {
			t.Fatalf("%s not written or not executable", comp.Script)
		}
	}
	for _, f := range []string{"lib.sh", "clickhouse.sh", "setup-suricata.sh", "install-recon-tools.sh"} {
		if _, err := os.Stat(filepath.Join(c.dir, f)); err != nil {
			t.Fatalf("%s missing", f)
		}
	}
}

func TestSettings(t *testing.T) {
	c := newCenter(t)
	ctx := context.Background()
	p := c.envPath(Find("vllm"))
	_ = os.WriteFile(p, []byte("# keep me\nVLLM_PORT=8000\nCUSTOM=1\nHF_TOKEN=secret\n"), 0o600)
	if _, err := c.SaveSettings(ctx, "vllm", map[string]string{"VLLM_PORT": "9000", "VLLM_MODEL": "Qwen/Qwen3-1.7B", "HF_TOKEN": ""}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	for _, want := range []string{"# keep me", "VLLM_PORT=9000", "CUSTOM=1", "HF_TOKEN=secret", "VLLM_MODEL=Qwen/Qwen3-1.7B"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("missing %q in %s", want, b)
		}
	}
	if c.MaskedSettings(Find("vllm"))["HF_TOKEN"] != "(stored)" {
		t.Fatal("secret shown")
	}
	if c.Endpoint(Find("vllm")) != "http://127.0.0.1:9000/v1" {
		t.Fatal(c.Endpoint(Find("vllm")))
	}
	for _, bad := range []map[string]string{{"VLLM_PORT": "80; rm -rf /"}, {"VLLM_MODEL": "a\nEVIL=1"}, {"VLLM_MODEL": "$(id)"}, {"NOT_A_SETTING": "1"}} {
		if _, err := c.SaveSettings(ctx, "vllm", bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, err := c.SaveSettings(ctx, "ollama", map[string]string{"OLLAMA_VULKAN": "yes"}); err == nil {
		t.Fatal("bool accepted yes")
	}
	if c.Endpoint(Find("ollama")) != "http://127.0.0.1:11434/v1" {
		t.Fatal(c.Endpoint(Find("ollama")))
	}
	if err := c.Act(ctx, "node", "start"); err == nil {
		t.Fatal("started a non-service")
	}
	if err := c.Act(ctx, "suricata", "install"); err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("root component: %v", err)
	}
}

func TestDaruEnv(t *testing.T) {
	p := filepath.Join(t.TempDir(), "daru.env")
	t.Setenv("DARU_ENV_FILE", p)
	_ = os.WriteFile(p, []byte("DARU_CLICKHOUSE_PASSWORD=pw\nDARU_ADMIN_USER=admin\nDARU_INTEL=1\n"), 0o600)
	if err := SaveDaru(map[string]string{"DARU_INTEL": "0", "DARU_LAN_ALLOW": "192.168.2.0/24", "DARU_CLICKHOUSE_PASSWORD": ""}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), "DARU_INTEL=0") || !strings.Contains(string(b), "DARU_ADMIN_USER=admin") || !strings.Contains(string(b), "DARU_CLICKHOUSE_PASSWORD=pw") || !strings.Contains(string(b), "DARU_LAN_ALLOW=192.168.2.0/24") {
		t.Fatalf("%s", b)
	}
	if _, err := os.Stat(p + ".previous"); err != nil {
		t.Fatal("no backup")
	}
	v, _ := DaruValues()
	if v["DARU_CLICKHOUSE_PASSWORD"] != "(stored)" {
		t.Fatal("password shown")
	}
	if SaveDaru(map[string]string{"DARU_ADMIN_PASSWORD": "x"}) == nil || SaveDaru(map[string]string{"DARU_CLICKHOUSE_PASSWORD": "-"}) == nil {
		t.Fatal("unsafe change accepted")
	}
}

func TestHelpers(t *testing.T) {
	if p, ok := progressFrom("pulling 45.5% of 1.2 GB"); !ok || p < 0.45 || p > 0.46 {
		t.Fatal(p)
	}
	if cleanProgress("a\rb\rc\nd") != "c\nd\n" {
		t.Fatal("progress lines")
	}
	if reOllamaName.MatchString("qwen3:4b; rm") || !reOllamaName.MatchString("hf.co/Qwen/Qwen3-4B-GGUF:Q4_K_M") {
		t.Fatal("ollama names")
	}
	if reFile.MatchString("../x.gguf") && !strings.Contains("../x.gguf", "..") {
		t.Fatal("file names")
	}
}

func TestHardware(t *testing.T) {
	if f := splitQuoted(`01:00.0 "VGA compatible controller" "NVIDIA Corporation" "TU117M [GeForce GTX 1650 Ti Mobile]" -ra1`); len(f) != 3 || f[1] != "NVIDIA Corporation" {
		t.Fatal(f)
	}
	h := newCenter(t).Hardware(context.Background())
	if h.Cores == 0 || h.RAMMB == 0 {
		t.Fatalf("%+v", h)
	}
	t.Logf("%+v", h)
}
