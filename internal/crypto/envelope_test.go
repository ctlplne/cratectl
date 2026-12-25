// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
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

// What is wrong with an object is told apart from what is wrong with its key or its
// source. A connection that breaks at any point is that, and an object that ends at
// that point is damaged.
func TestEnvelopeNamesWhatIsMissing(t *testing.T) {
	old := Keyring{Current: "2026-06", Keys: map[string][]byte{"2026-06": bytes.Repeat([]byte{1}, 32)}}
	plain := bytes.Repeat([]byte("words "), envelopeChunk/3)
	var sealed bytes.Buffer
	if err := old.Seal(&sealed, bytes.NewReader(plain), int64(len(plain))); err != nil {
		t.Fatal(err)
	}
	later := Keyring{Current: "2026-12", Keys: map[string][]byte{"2026-12": bytes.Repeat([]byte{2}, 32)}}
	var missing *MissingKeyError
	if n, err := later.Open(io.Discard, bytes.NewReader(sealed.Bytes()), 1<<20); n != 0 || !errors.As(err, &missing) || missing.KeyID != "2026-06" || errors.Is(err, ErrEnvelope) || !strings.Contains(err.Error(), `"2026-06"`) {
		t.Fatal("without the key", n, err)
	}
	// Another key under the same name cannot open it.
	if _, err := (Keyring{Current: "2026-06", Keys: map[string][]byte{"2026-06": bytes.Repeat([]byte{3}, 32)}}).Open(io.Discard, bytes.NewReader(sealed.Bytes()), 1<<20); !errors.Is(err, ErrEnvelope) || errors.As(err, &missing) {
		t.Fatal("with another key", err)
	}
	// A name that no key can have is damage, and is not repeated.
	forged := bytes.Clone(sealed.Bytes())
	forged[len(envelopeMagic)+1] = '\n'
	if _, err := later.Open(io.Discard, bytes.NewReader(forged), 1<<20); !errors.Is(err, ErrEnvelope) {
		t.Fatal("a forged key name", err)
	}
	lost := errors.New("the connection was lost")
	for _, at := range []int{0, 3, len(envelopeMagic) + 1, len(envelopeMagic) + 5, 40, 90, 5000, envelopeChunk, envelopeChunk + 500, sealed.Len() - 1} {
		if _, err := old.Open(io.Discard, io.MultiReader(bytes.NewReader(sealed.Bytes()[:at]), iotest.ErrReader(lost)), 1<<20); !errors.Is(err, lost) || errors.Is(err, ErrEnvelope) {
			t.Error("lost after", at, err)
		}
		if _, err := old.Open(io.Discard, bytes.NewReader(sealed.Bytes()[:at]), 1<<20); !errors.Is(err, ErrEnvelope) {
			t.Error("ended after", at, err)
		}
	}
}
