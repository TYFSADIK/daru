package homenet

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type memSettings struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memSettings) GetSetting(_ context.Context, k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[k], nil
}
func (s *memSettings) SetSetting(_ context.Context, k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

func TestProc(t *testing.T) {
	d := t.TempDir()
	_ = os.MkdirAll(filepath.Join(d, "net"), 0o700)
	_ = os.WriteFile(filepath.Join(d, "net", "route"), []byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
		"wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n"+
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"+
		"wlan0\t0002A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n"), 0o600)
	_ = os.WriteFile(filepath.Join(d, "net", "arp"), []byte("IP address       HW type     Flags       HW address            Mask     Device\n"+
		"192.168.1.1      0x1         0x2         A0:39:F9:00:00:01     *        eth0\n"+
		"192.168.2.7      0x1         0x0         00:00:00:00:00:00     *        wlan0\n"), 0o600)
	old := procDir
	procDir = d
	defer func() { procDir = old }()
	if i, g := defaultRoute(); i != "eth0" || g != "192.168.1.1" {
		t.Fatalf("%s %s", i, g)
	}
	a := readARP()
	if a["192.168.1.1"] != "a0:39:f9:00:00:01" || a["192.168.2.7"] != "" {
		t.Fatalf("%v", a)
	}
	if !Private("36:47:9d:46:d3:f1") || Private("a0:39:f9:2c:51:b5") {
		t.Fatal("private")
	}
	if !IsSelf("127.0.0.1") || IsSelf("203.0.113.9") || DeviceKey("::1") != "self" {
		t.Fatal("self")
	}
}

func TestRegistry(t *testing.T) {
	ctx := context.Background()
	st := &memSettings{m: map[string]string{}}
	r := NewRegistry(ctx, st)
	r.Seen(ctx, Network{ID: "gw-aa", SSID: "BELL", Subnet: "192.168.2.0/24", SelfIP: "192.168.2.5"})
	r.Seen(ctx, Network{ID: "gw-bb", Subnet: "192.168.1.0/24"})
	if err := r.NameDevice(ctx, "gw-aa", "36:47:9d:46:d3:f1", "Mom's phone"); err != nil {
		t.Fatal(err)
	}
	if err := r.Rename(ctx, "gw-bb", "Cottage"); err != nil {
		t.Fatal(err)
	}
	if r.NameDevice(ctx, "gw-aa", "x", "<script>") == nil || r.Rename(ctx, "nope", "x") == nil {
		t.Fatal("bad input accepted")
	}
	r2 := NewRegistry(ctx, st)
	if h := r2.Get("gw-aa"); h == nil || h.Name != "BELL" || h.Names["36:47:9d:46:d3:f1"] != "Mom's phone" {
		t.Fatalf("%+v", h)
	}
	if h := r2.Get("gw-bb"); h == nil || h.Name != "Cottage" {
		t.Fatalf("%+v", h)
	}
	if len(r2.List()) != 2 {
		t.Fatal("list")
	}
	t.Logf("current: %+v", Current())
}
