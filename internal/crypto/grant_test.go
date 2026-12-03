// SPDX-License-Identifier: BUSL-1.1
package crypto

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDownloadGrantsAreScopedExpiringAndSeparateFromCursors(t *testing.T) {
	secret, err := Token()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseCursorKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := ParseCursorKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	fields := []string{"tenant", "actor", "reader", strings.Repeat("a", 64), "infra", "modules/example/greeter/null/1.1.0.tar.gz"}
	grant, err := key.SealGrant("terraform-module", fields, now.Add(5*time.Minute))
	if err != nil || strings.Contains(grant, "tenant") || strings.Contains(grant, "infra") {
		t.Fatal("grant", grant, err)
	}
	if got, err := replica.OpenGrant("terraform-module", grant, now); err != nil || !slices.Equal(got, fields) {
		t.Fatal("another replica with the shared secret could not redeem", got, err)
	}
	for name, check := range map[string]func() ([]string, error){
		"expired":     func() ([]string, error) { return key.OpenGrant("terraform-module", grant, now.Add(5*time.Minute)) },
		"other scope": func() ([]string, error) { return key.OpenGrant("other", grant, now) },
		"tampered":    func() ([]string, error) { return key.OpenGrant("terraform-module", grant[:len(grant)-2]+"AA", now) },
		"cursor format": func() ([]string, error) {
			return key.OpenGrant("terraform-module", "p1."+strings.TrimPrefix(grant, "g1."), now)
		},
	} {
		if _, err := check(); !errors.Is(err, ErrGrant) {
			t.Errorf("%s: %v", name, err)
		}
	}
	other, _ := Token()
	otherKey, _ := ParseCursorKey(other)
	if _, err := otherKey.OpenGrant("terraform-module", grant, now); !errors.Is(err, ErrGrant) {
		t.Fatal("another secret opened the grant")
	}
	cursor, err := key.Seal("terraform-module", "modules/x", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.OpenGrant("terraform-module", "g1."+strings.TrimPrefix(cursor, "p1."), now); !errors.Is(err, ErrGrant) {
		t.Fatal("a cursor sealed with the cursor key opened as a grant")
	}
	if _, err := key.SealGrant("s", []string{"a\x00b"}, now); !errors.Is(err, ErrGrant) {
		t.Fatal("field separator accepted")
	}
}
