package netdns

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func query(id uint16, name string, t uint16) []byte {
	m := make([]byte, 12)
	binary.BigEndian.PutUint16(m, id)
	m[2] = 1 // recursion desired
	binary.BigEndian.PutUint16(m[4:], 1)
	for _, l := range strings.Split(name, ".") {
		m = append(m, byte(len(l)))
		m = append(m, l...)
	}
	m = append(m, 0, byte(t>>8), byte(t), 0, 1)
	return m
}

// fakeUpstream answers every A question with 93.184.216.34.
func fakeUpstream(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			r := append([]byte(nil), buf[:n]...)
			r[2] |= 0x80
			r[3] = 0x80
			binary.BigEndian.PutUint16(r[6:], 1)
			r = append(r, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
			_, _ = pc.WriteTo(r, a)
		}
	}()
	return pc.LocalAddr().String()
}

func TestForward(t *testing.T) {
	up := fakeUpstream(t)
	allow, _ := ParseAllow("192.168.0.0/16")
	s := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "127.0.0.1:0", up, allow)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-ctx.Done(); pc.Close() }()
	go s.serveUDP(ctx, pc)

	c, _ := net.Dial("udp", pc.LocalAddr().String())
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(query(0xBEEF, "www.YouTube.com", 1))
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil || binary.BigEndian.Uint16(buf) != 0xBEEF {
		t.Fatalf("no answer: %v", err)
	}
	if a := Answers(buf[:n]); len(a) != 1 || a[0] != "93.184.216.34" {
		t.Fatalf("answers %v", a)
	}
	select {
	case ev := <-s.out:
		f := ev.Fields
		if f["src_ip"] != "127.0.0.1" || f["dns_query"] != "www.youtube.com" || f["service"] != "YouTube" || f["category"] != "Video" || f["answer"] != "93.184.216.34" || f["dns_rcode"] != "NOERROR" || f["dns_type"] != "A" {
			t.Fatalf("%v", f)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lookup not recorded")
	}
	if s.Stats().Queries != 1 || s.Stats().Devices != 1 {
		t.Fatalf("%+v", s.Stats())
	}
}

func TestAllowAndParse(t *testing.T) {
	allow, err := ParseAllow("")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{allow: allow}
	for ip, want := range map[string]bool{"192.168.2.20": true, "10.1.2.3": true, "127.0.0.1": true, "8.8.8.8": false, "::ffff:192.168.2.5": true, "2001:db8::1": false} {
		if s.allowed(netip.MustParseAddr(ip)) != want {
			t.Errorf("%s: want %v", ip, want)
		}
	}
	if _, err := ParseAllow("0.0.0.0/0"); err == nil {
		t.Fatal("open resolver accepted")
	}
	if _, err := ParseAllow("192.168.2.0/24, 10.0.0.5"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := Question([]byte{1, 2, 3}); ok {
		t.Fatal("short message")
	}
	// A pointer loop must not hang.
	m := query(1, "a", 1)
	m[12] = 0xC0
	m[13] = 12
	if _, _, ok := Question(m); ok {
		t.Fatal("loop accepted")
	}
	if r := servfail(query(7, "x.com", 1)); r[3]&0x0F != 2 || r[2]&0x80 == 0 {
		t.Fatal("servfail")
	}
}

func TestClassify(t *testing.T) {
	for d, want := range map[string]string{
		"rr3---sn-abc.googlevideo.com": "YouTube", "music.youtube.com": "YouTube Music", "www.youtube.com": "YouTube",
		"scontent.cdninstagram.com": "Instagram", "web.whatsapp.com": "WhatsApp", "mail.google.com": "Google Workspace",
		"printer.local": "Home network", "1.2.168.192.in-addr.arpa": "Home network", "news.bbc.co.uk": "News",
		"cdn.some-random-site.co.uk": "some-random-site.co.uk", "api.example.org.": "example.org", "router": "Home network",
	} {
		if got := Classify(d).Name; got != want {
			t.Errorf("%s: got %s want %s", d, got, want)
		}
	}
}
