package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAddCertIP(t *testing.T) {
	dir := t.TempDir()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0)}
	caDER, _ := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "daru"}, DNSNames: []string{"host.local"},
		IPAddresses: []net.IP{net.ParseIP("192.168.2.10")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	lDER, _ := x509.CreateCertificate(rand.Reader, lt, ca, &key.PublicKey, caKey)
	w := func(name, typ string, b []byte) {
		_ = os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: b}), 0o600)
	}
	ck, _ := x509.MarshalECPrivateKey(caKey)
	lk, _ := x509.MarshalPKCS8PrivateKey(key)
	w("ca.crt", "CERTIFICATE", caDER)
	w("ca.key", "EC PRIVATE KEY", ck)
	w("daru.crt", "CERTIFICATE", lDER)
	w("daru.key", "PRIVATE KEY", lk)

	if added, err := addCertIP(dir, "192.168.2.10"); err != nil || added {
		t.Fatalf("existing address: %v %v", added, err)
	}
	if added, err := addCertIP(dir, "10.0.0.7"); err != nil || !added {
		t.Fatalf("new address: %v %v", added, err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "daru.crt"))
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	for _, host := range []string{"10.0.0.7", "192.168.2.10", "host.local"} {
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool, DNSName: host}); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "daru.crt.previous")); err != nil {
		t.Fatal("no backup")
	}
}
