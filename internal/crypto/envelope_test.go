// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"testing"
)

func TestEnvelopeRoundTripsAndRejectsTampering(t *testing.T) {
	old := Keyring{Current: "k1", Keys: map[string][]byte{"k1": bytes.Repeat([]byte{1}, 32)}}
	for _, n := range []int{0, 1, envelopeChunk - 1, envelopeChunk, envelopeChunk + 1, 3*envelopeChunk + 5} {
		plain := bytes.Repeat([]byte{byte(n)}, n)
		var sealed bytes.Buffer
		if err := old.Seal(&sealed, bytes.NewReader(plain), int64(n)); err != nil {
			t.Fatal(n, err)
		}
		if int64(sealed.Len()) != EnvelopeSize(int64(n), "k1") {
			t.Fatal("size", n, sealed.Len(), EnvelopeSize(int64(n), "k1"))
		}
		if n > 16 && bytes.Contains(sealed.Bytes(), plain[:16]) {
			t.Fatal("plaintext visible")
		}
		var opened bytes.Buffer
		if got, err := old.Open(&opened, bytes.NewReader(sealed.Bytes()), int64(n)); err != nil || got != int64(n) || !bytes.Equal(opened.Bytes(), plain) {
			t.Fatal("open", n, err)
		}
		// Rotation: a newer current key still opens older objects.
		rotated := Keyring{Current: "k2", Keys: map[string][]byte{"k2": bytes.Repeat([]byte{2}, 32), "k1": old.Keys["k1"]}}
		if _, err := rotated.Open(&bytes.Buffer{}, bytes.NewReader(sealed.Bytes()), int64(n)); err != nil {
			t.Fatal("rotated open", n, err)
		}
		other := Keyring{Current: "k1", Keys: map[string][]byte{"k1": bytes.Repeat([]byte{9}, 32)}}
		if _, err := other.Open(&bytes.Buffer{}, bytes.NewReader(sealed.Bytes()), int64(n)); err == nil {
			t.Fatal("opened with the wrong key", n)
		}
		raw := sealed.Bytes()
		for _, damaged := range [][]byte{append(append([]byte{}, raw[:len(raw)-1]...), raw[len(raw)-1]^1), raw[:len(raw)-envelopeTag], append(append([]byte{}, raw...), 0)} {
			if _, err := old.Open(&bytes.Buffer{}, bytes.NewReader(damaged), int64(n)+1); err == nil {
				t.Fatal("accepted a damaged object", n)
			}
		}
	}
	// Truncating whole trailing chunks is detected by the last-chunk flag.
	plain := bytes.Repeat([]byte{7}, 2*envelopeChunk+10)
	var sealed bytes.Buffer
	old.Seal(&sealed, bytes.NewReader(plain), int64(len(plain)))
	header := sealed.Len() - len(plain) - 3*envelopeTag
	if _, err := old.Open(&bytes.Buffer{}, bytes.NewReader(sealed.Bytes()[:header+envelopeChunk+envelopeTag]), int64(len(plain))); err == nil {
		t.Fatal("accepted a truncated object")
	}
}
