package ids

import (
	"context"
	"io"
	"log/slog"
	"testing"
)

func TestParseEve(t *testing.T) {
	r := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "/nonexistent")
	ev, ok := r.parse(context.Background(), []byte(`{"timestamp":"2026-12-05T11:00:00.123456-0500","event_type":"dns","src_ip":"192.168.2.149","src_port":5353,"dest_ip":"192.168.2.1","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"Example.COM","rrtype":"A"}}`))
	if !ok || ev.Fields["dns_query"] != "example.com" || ev.Index != Index || ev.Sourcetype != "suricata:dns" {
		t.Fatalf("dns parse wrong: %v %+v", ok, ev)
	}
	if _, ok := r.parse(context.Background(), []byte(`{"event_type":"stats"}`)); ok {
		t.Fatal("stats must be skipped")
	}
	if _, ok := r.parse(context.Background(), []byte(`{"event_type":"dns","dns":{"type":"answer","rrname":"x.com"}}`)); ok {
		t.Fatal("dns answers must be skipped")
	}
	ev, ok = r.parse(context.Background(), []byte(`{"timestamp":"2026-12-05T11:00:00.1-0500","event_type":"tls","src_ip":"192.168.2.149","dest_ip":"1.2.3.4","dest_port":443,"proto":"TCP","tls":{"sni":"Bad.Example","version":"TLS 1.3"}}`))
	if !ok || ev.Fields["tls_sni"] != "bad.example" || ev.Fields["dest_port"] != "443" {
		t.Fatalf("tls parse wrong: %+v", ev)
	}
	if sevName(1) != "high" || sevName(3) != "low" {
		t.Fatal("severity mapping")
	}
}
