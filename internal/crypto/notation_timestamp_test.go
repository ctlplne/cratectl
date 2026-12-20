// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Vectors from stock OpenSSL 4.1.1 acting as two time-stamping authorities,
// each with its own root, over the same message. Only their certificates and
// tokens are kept.
func timestampVector(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "timestamp", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVerifyRFC3161TimestampUnderPEMRoots(t *testing.T) {
	message, token := timestampVector(t, "message.txt"), timestampVector(t, "owned.token")
	owned, rogue := string(timestampVector(t, "owned-root.pem")), string(timestampVector(t, "rogue-root.pem"))
	at, err := VerifyRFC3161Timestamp(token, message, []string{owned})
	if err != nil || at.IsZero() || at.After(time.Now()) || at.Location() != time.UTC {
		t.Fatal("owned token", at, err)
	}
	if again, err := VerifyRFC3161Timestamp(token, message, []string{rogue, owned}); err != nil || !again.Equal(at) {
		t.Fatal("owned token among several roots", again, err)
	}
	flipped := bytes.Clone(token)
	flipped[len(flipped)-8] ^= 1
	for name, c := range map[string]struct {
		token, message []byte
		roots          []string
	}{
		"another authority's token": {timestampVector(t, "rogue.token"), message, []string{owned}},
		"untrusted authority":       {token, message, []string{rogue}},
		"another message":           {token, append(bytes.Clone(message), '!'), []string{owned}},
		"altered signature":         {flipped, message, []string{owned}},
		"no roots":                  {token, message, nil},
		"garbage roots":             {token, message, []string{"not a certificate"}},
		"empty token":               {nil, message, []string{owned}},
		"truncated token":           {token[:len(token)/2], message, []string{owned}},
	} {
		if at, err := VerifyRFC3161Timestamp(c.token, c.message, c.roots); !errors.Is(err, ErrTimestamp) || !at.IsZero() {
			t.Fatal(name, at, err)
		}
	}
}
