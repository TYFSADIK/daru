package api

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// addCertIP re-issues the phone-access certificate, signed by Daru's own
// certificate authority, with ip added, so browsers trust Daru at that
// address too. It reports whether the certificate changed.
func addCertIP(dir, ip string) (bool, error) {
	addr := net.ParseIP(ip)
	if addr == nil {
		return false, errors.New("no address")
	}
	read := func(name, typ string) (*pem.Block, error) {
		b, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- Daru's own certificate folder
		if err != nil {
			return nil, err
		}
		for {
			var blk *pem.Block
			blk, b = pem.Decode(b)
			if blk == nil {
				return nil, errors.New(name + " has no " + typ)
			}
			if blk.Type == typ || typ == "PRIVATE KEY" && (blk.Type == "EC PRIVATE KEY" || blk.Type == "PRIVATE KEY") {
				return blk, nil
			}
		}
	}
	leafB, err := read("daru.crt", "CERTIFICATE")
	if err != nil {
		return false, err
	}
	leaf, err := x509.ParseCertificate(leafB.Bytes)
	if err != nil {
		return false, err
	}
	for _, have := range leaf.IPAddresses {
		if have.Equal(addr) {
			return false, nil
		}
	}
	caB, err := read("ca.crt", "CERTIFICATE")
	if err != nil {
		return false, err
	}
	ca, err := x509.ParseCertificate(caB.Bytes)
	if err != nil {
		return false, err
	}
	caKeyB, err := read("ca.key", "PRIVATE KEY")
	if err != nil {
		return false, err
	}
	caKey, err := parseKey(caKeyB)
	if err != nil {
		return false, err
	}
	keyB, err := read("daru.key", "PRIVATE KEY")
	if err != nil {
		return false, err
	}
	key, err := parseKey(keyB)
	if err != nil {
		return false, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return false, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: leaf.Subject, DNSNames: leaf.DNSNames,
		IPAddresses: append(append([]net.IP{}, leaf.IPAddresses...), addr),
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: leaf.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if time.Until(tmpl.NotAfter) < 30*24*time.Hour {
		tmpl.NotAfter = time.Now().AddDate(2, 0, 0)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return false, err
	}
	path := filepath.Join(dir, "daru.crt")
	if old, err := os.ReadFile(path); err == nil { // #nosec G304 -- Daru's own certificate folder
		if err := os.WriteFile(path+".previous", old, 0o600); err != nil { // #nosec G703 -- Daru's own certificate folder
			return false, err
		}
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path+".tmp", out, 0o600); err != nil { // #nosec G703 -- Daru's own certificate folder
		return false, err
	}
	return true, os.Rename(path+".tmp", path)
}

func parseKey(b *pem.Block) (*ecdsa.PrivateKey, error) {
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("only EC keys are supported")
	}
	return ek, nil
}
