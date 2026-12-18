// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"testing"
)

func TestNPMRegistrySignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public := base64.StdEncoding.EncodeToString(der)
	if _, err := ParseNPMRegistryKey(public); err != nil {
		t.Fatal(err)
	}
	const integrity = "sha512-AAAA"
	digest := sha256.Sum256([]byte("@scope/pkg@1.0.0:" + integrity))
	signature, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	sig := base64.StdEncoding.EncodeToString(signature)
	if !VerifyNPMRegistrySignature("@scope/pkg", "1.0.0", integrity, sig, public) {
		t.Fatal("valid signature refused")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	for name, ok := range map[string]bool{
		"another version":   VerifyNPMRegistrySignature("@scope/pkg", "1.0.1", integrity, sig, public),
		"another integrity": VerifyNPMRegistrySignature("@scope/pkg", "1.0.0", "sha512-BBBB", sig, public),
		"another key":       VerifyNPMRegistrySignature("@scope/pkg", "1.0.0", integrity, sig, base64.StdEncoding.EncodeToString(otherDER)),
		"not base64":        VerifyNPMRegistrySignature("@scope/pkg", "1.0.0", integrity, "!!", public),
	} {
		if ok {
			t.Fatal("accepted", name)
		}
	}
	for _, bad := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte("not a key"))} {
		if _, err := ParseNPMRegistryKey(bad); err == nil {
			t.Fatal("accepted key", bad)
		}
	}
}
