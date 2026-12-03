//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestOpenPGPVectorsReproduce regenerates the committed verification vectors.
// Ed25519 signatures are deterministic, so those vectors must match exactly;
// CRATECTL_WRITE_OPENPGP_VECTORS=1 rewrites all of them, including RSA.
func TestOpenPGPVectorsReproduce(t *testing.T) {
	dir := filepath.Join("testdata", "openpgp")
	write := os.Getenv("CRATECTL_WRITE_OPENPGP_VECTORS") == "1"
	message, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	seed := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	primary, err := NewOpenPGPEd25519Fixture(seed(1), created, "cratectl test publisher <publisher@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	withSubkey, err := NewOpenPGPEd25519Fixture(seed(2), created, "cratectl subkey publisher <subkey@example.invalid>")
	if err != nil {
		t.Fatal(err)
	}
	if err = withSubkey.AddSigningSubkey(seed(3), created); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for name, f := range map[string]*OpenPGPFixture{"ed25519": primary, "subkey": withSubkey} {
		sig, err := f.DetachSign(message, created)
		if err != nil {
			t.Fatal(err)
		}
		files[name+"-key.asc"], files[name+".sig"] = f.PublicKey(), sig
	}
	ids := map[string]string{"ed25519": primary.KeyID(), "subkey": withSubkey.KeyID()}
	if write {
		key, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			t.Fatal(err)
		}
		rsaFixture, err := NewOpenPGPRSAFixture(key, created, "cratectl RSA publisher <rsa@example.invalid>")
		if err != nil {
			t.Fatal(err)
		}
		sig, err := rsaFixture.DetachSign(message, created)
		if err != nil {
			t.Fatal(err)
		}
		files["rsa-key.asc"], files["rsa.sig.asc"], ids["rsa"] = rsaFixture.PublicKey(), ArmoredSignature(sig), rsaFixture.KeyID()
		encoded, _ := json.MarshalIndent(ids, "", "  ")
		files["key-ids.json"] = append(encoded, '\n')
	}
	for name, want := range files {
		path := filepath.Join(dir, name)
		if write {
			if err := os.WriteFile(path, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("OpenPGP vector no longer reproduces", name, err)
		}
		if _, err := VerifyOpenPGPDetached(files[name[:len(name)-len(filepath.Ext(name))]+"-key.asc"], want, message); filepath.Ext(name) == ".sig" && err != nil {
			t.Fatal(name, err)
		}
	}
}
