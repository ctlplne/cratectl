// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func openPGPVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "openpgp", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyOpenPGPDetachedAcceptsPublisherSignatures(t *testing.T) {
	message := openPGPVector(t, "SHA256SUMS")
	var ids map[string]string
	if err := json.Unmarshal(openPGPVector(t, "key-ids.json"), &ids); err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string]string{"ed25519": "ed25519.sig", "rsa": "rsa.sig.asc", "subkey": "subkey.sig"} {
		id, err := VerifyOpenPGPDetached(openPGPVector(t, name+"-key.asc"), openPGPVector(t, sig), message)
		if err != nil || id != ids[name] || len(id) != 16 {
			t.Fatal(name, id, err)
		}
	}
}

func TestVerifyOpenPGPDetachedRefusesMismatchesAndMalformedInput(t *testing.T) {
	message := openPGPVector(t, "SHA256SUMS")
	key, sig := openPGPVector(t, "ed25519-key.asc"), openPGPVector(t, "ed25519.sig")
	changed := bytes.Replace(message, []byte("linux_amd64"), []byte("linux_arm64"), 1)
	flipped := bytes.Clone(sig)
	flipped[len(flipped)-1] ^= 1
	weakHash := bytes.Clone(sig)
	weakHash[2+3] = 2 // SHA-1 digest algorithm in the signature packet body
	textMode := bytes.Clone(sig)
	textMode[2+1] = 1
	lines := strings.Split(string(key), "\n")
	badCRC := strings.Join(append(append([]string{}, lines[:len(lines)-3]...), "=AAAA", lines[len(lines)-2], ""), "\n")
	cases := map[string][3][]byte{
		"changed message":          {key, sig, changed},
		"another key":              {openPGPVector(t, "rsa-key.asc"), sig, message},
		"subkey owner's primary":   {openPGPVector(t, "subkey-key.asc"), sig, message},
		"flipped signature":        {key, flipped, message},
		"SHA-1 digest":             {key, weakHash, message},
		"text-mode signature":      {key, textMode, message},
		"armor checksum":           {[]byte(badCRC), sig, message},
		"signature as key":         {sig, sig, message},
		"empty key":                {nil, sig, message},
		"trailing garbage":         {append(bytes.Clone(key), "junk"...), sig, message},
		"two signatures":           {key, append(bytes.Clone(sig), sig...), message},
		"oversized key":            {bytes.Repeat([]byte{'a'}, MaxOpenPGPKeyBytes+1), sig, message},
		"oversized signature":      {key, bytes.Repeat([]byte{0x88}, MaxOpenPGPSignatureBytes+1), message},
		"truncated signature":      {key, sig[:len(sig)-10], message},
		"public key block as sig ": {key, key, message},
	}
	for name, c := range cases {
		if id, err := VerifyOpenPGPDetached(c[0], c[1], c[2]); !errors.Is(err, ErrOpenPGP) || id != "" {
			t.Fatal(name, id, err)
		}
	}
}

func TestOpenPGPKeyIDReadsOneUsableCertificate(t *testing.T) {
	var ids map[string]string
	if err := json.Unmarshal(openPGPVector(t, "key-ids.json"), &ids); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ed25519", "rsa", "subkey"} {
		if id, err := OpenPGPKeyID(openPGPVector(t, name+"-key.asc")); err != nil || id != ids[name] {
			t.Fatal(name, id, ids[name], err)
		}
	}
	key := openPGPVector(t, "ed25519-key.asc")
	for name, input := range map[string][]byte{
		"not armored":      []byte("not a key"),
		"a signature":      openPGPVector(t, "rsa.sig.asc"),
		"oversized":        bytes.Repeat([]byte{'a'}, MaxOpenPGPKeyBytes+1),
		"two certificates": append(append(bytes.Clone(key), '\n'), key...),
	} {
		if _, err := OpenPGPKeyID(input); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestVerifyOpenPGPDetachedReaderReadsOnceForAnyKey(t *testing.T) {
	message := openPGPVector(t, "SHA256SUMS")
	var ids map[string]string
	if err := json.Unmarshal(openPGPVector(t, "key-ids.json"), &ids); err != nil {
		t.Fatal(err)
	}
	keys := [][]byte{openPGPVector(t, "rsa-key.asc"), openPGPVector(t, "ed25519-key.asc"), openPGPVector(t, "subkey-key.asc")}
	for name, sig := range map[string]string{"ed25519": "ed25519.sig", "rsa": "rsa.sig.asc", "subkey": "subkey.sig"} {
		id, err := VerifyOpenPGPDetachedReader(keys, openPGPVector(t, sig), bytes.NewReader(message))
		if err != nil || id != ids[name] {
			t.Fatal(name, id, err)
		}
	}
	changed := bytes.Replace(message, []byte("linux_amd64"), []byte("linux_arm64"), 1)
	for name, c := range map[string]struct {
		keys    [][]byte
		message []byte
	}{
		"unpinned signer": {[][]byte{openPGPVector(t, "rsa-key.asc")}, message},
		"changed message": {keys, changed},
		"no keys":         {nil, message},
	} {
		if id, err := VerifyOpenPGPDetachedReader(c.keys, openPGPVector(t, "ed25519.sig"), bytes.NewReader(c.message)); !errors.Is(err, ErrOpenPGP) || id != "" {
			t.Fatal(name, id, err)
		}
	}
	if _, err := VerifyOpenPGPDetachedReader(keys, []byte("not a signature"), bytes.NewReader(message)); !errors.Is(err, ErrOpenPGP) {
		t.Fatal("garbage signature", err)
	}
}

func TestOpenPGPDetachedSignatureCoversBindsBytesWithoutAKey(t *testing.T) {
	message := openPGPVector(t, "SHA256SUMS")
	var ids map[string]string
	if err := json.Unmarshal(openPGPVector(t, "key-ids.json"), &ids); err != nil {
		t.Fatal(err)
	}
	for name, sig := range map[string]string{"ed25519": "ed25519.sig", "rsa": "rsa.sig.asc", "subkey": "subkey.sig"} {
		id, err := OpenPGPDetachedSignatureCovers(openPGPVector(t, sig), bytes.NewReader(message))
		if err != nil || len(id) != 16 || strings.ToUpper(id) != id || name != "subkey" && id != ids[name] {
			t.Fatal(name, id, err)
		}
	}
	sig := openPGPVector(t, "ed25519.sig")
	// Binding is not verification: a signature whose value was altered still
	// names these bytes, and the client's own check refuses it.
	flipped := bytes.Clone(sig)
	flipped[len(flipped)-1] ^= 1
	if _, err := OpenPGPDetachedSignatureCovers(flipped, bytes.NewReader(message)); err != nil {
		t.Fatal("the digest prefix of an altered signature value", err)
	}
	weakHash := bytes.Clone(sig)
	weakHash[2+3] = 2
	textMode := bytes.Clone(sig)
	textMode[2+1] = 1
	changed := bytes.Replace(message, []byte("linux_amd64"), []byte("linux_arm64"), 1)
	for name, c := range map[string][2][]byte{
		"changed message":     {sig, changed},
		"empty message":       {sig, nil},
		"SHA-1 digest":        {weakHash, message},
		"text-mode signature": {textMode, message},
		"two signatures":      {append(bytes.Clone(sig), sig...), message},
		"truncated":           {sig[:len(sig)-10], message},
		"oversized":           {bytes.Repeat([]byte{0x88}, MaxOpenPGPSignatureBytes+1), message},
		"public key block":    {openPGPVector(t, "ed25519-key.asc"), message},
		"garbage":             {[]byte("not a signature"), message},
		"empty":               {nil, message},
	} {
		if id, err := OpenPGPDetachedSignatureCovers(c[0], bytes.NewReader(c[1])); !errors.Is(err, ErrOpenPGP) || id != "" {
			t.Fatal(name, id, err)
		}
	}
	failed := errors.New("read failed")
	if _, err := OpenPGPDetachedSignatureCovers(sig, iotest.ErrReader(failed)); !errors.Is(err, failed) {
		t.Fatal("a message read error", err)
	}
}
