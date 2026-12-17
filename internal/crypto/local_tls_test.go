// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestLocalTrustBindsAuthorityAndExpiry(t *testing.T) {
	now := time.Now()
	identity, e := LocalIdentity("localhost", now)
	if e != nil {
		t.Fatal(e)
	}
	tls, e := TLSWithCA([]byte(identity.CA))
	if e != nil || tls.InsecureSkipVerify {
		t.Fatalf("trust: %v", e)
	}
	block, _ := pem.Decode([]byte(identity.Certificate))
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	if len(cert.AuthorityKeyId) == 0 {
		t.Fatal("issued server certificate lacks the authority key identifier required by strict stock clients")
	}
	if _, e = cert.Verify(x509.VerifyOptions{Roots: tls.RootCAs, DNSName: "localhost", CurrentTime: now}); e != nil {
		t.Fatal(e)
	}
	for _, o := range []x509.VerifyOptions{{Roots: tls.RootCAs, DNSName: "other.example", CurrentTime: now}, {Roots: tls.RootCAs, DNSName: "localhost", CurrentTime: now.Add(31 * 24 * time.Hour)}, {Roots: x509.NewCertPool(), DNSName: "localhost", CurrentTime: now}} {
		if _, e = cert.Verify(o); e == nil {
			t.Fatal("wrong authority, expiry or trust accepted")
		}
	}
	if _, e = LocalIdentity("registry.example", now); e == nil {
		t.Fatal("local issuer accepted network hostname")
	}
	if _, e = TLSWithCA([]byte("not a certificate")); e == nil {
		t.Fatal("empty trust accepted")
	}
}

// A client trusting only the local identity's CA completes a TLS handshake
// with a server presenting ServerTLS, so strict clients that refuse
// self-signed leaves can be qualified against an issued chain.
func TestServerTLSPresentsTheIssuedChain(t *testing.T) {
	local, err := LocalIdentity("127.0.0.1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ServerTLS(local)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		if c, err := listener.Accept(); err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	client, err := TLSWithCA([]byte(local.CA))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", listener.Addr().String(), client)
	if err != nil {
		t.Fatal("handshake with the issued chain", err)
	}
	if chains := conn.ConnectionState().VerifiedChains; len(chains) != 1 || len(chains[0]) != 2 || chains[0][1].Subject.CommonName != "cratectl local installation CA" {
		t.Fatal("unexpected verified chain", chains)
	}
	conn.Close()
	if _, err := ServerTLS(LocalTLS{Certificate: local.Certificate, Key: "not a key"}); err == nil {
		t.Fatal("accepted an unreadable key")
	}
}
