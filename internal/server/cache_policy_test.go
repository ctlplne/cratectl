// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"net/http"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

func TestSourceFreshnessCannotExpandConfiguredBudget(t *testing.T) {
	repo := store.Repository{Settings: store.RepositorySettings{Cache: store.CacheSettings{FreshSeconds: 300, StaleSeconds: 60}}}
	for _, c := range []struct {
		header, age  string
		fresh, stale int
		denied       bool
	}{{"max-age=60", "20", 40, 60, false}, {"max-age=600", "", 300, 60, false}, {"no-cache, max-age=600", "", 0, 0, false}, {"max-age=60, must-revalidate", "", 60, 0, false}, {"max-age=60", "invalid", 0, 60, false}, {"no-store", "", 0, 0, true}} {
		h := http.Header{}
		h.Set("Cache-Control", c.header)
		h.Set("Age", c.age)
		fresh, stale, e := cachePolicy(h, repo, store.Retrieval{}, 200)
		if (e != nil) != c.denied || (!c.denied && (fresh != c.fresh || stale != c.stale)) {
			t.Fatalf("freshness case %q gave %d/%d, err=%v", c.header, fresh, stale, e)
		}
	}
	fresh, stale, e := cachePolicy(http.Header{}, repo, store.Retrieval{SourceFresh: 0, SourceStale: 0}, 304)
	if e != nil || fresh != 0 || stale != 0 {
		t.Fatal("304 expanded a prior no-cache policy")
	}
}

// max-age overrides Expires (RFC 9111 section 5.3): a CDN relaying a
// long-past Expires beside a current max-age and Age stays fresh for the
// rest of max-age. Without max-age, a past or invalid Expires is expired and
// a future one bounds freshness.
func TestMaxAgeOverridesExpires(t *testing.T) {
	repo := store.Repository{Settings: store.RepositorySettings{Cache: store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 60}}}
	past, future := time.Now().Add(-5*time.Hour).UTC().Format(http.TimeFormat), time.Now().Add(120*time.Second).UTC().Format(http.TimeFormat)
	for _, c := range []struct {
		control, age, expires string
		low, high             int
	}{
		{"max-age=600", "483", past, 117, 117},
		{"s-maxage=300", "", past, 300, 300},
		{"", "", past, 0, 0},
		{"", "", "0", 0, 0},
		{"", "", future, 110, 120},
		{"public", "", future, 110, 120},
	} {
		h := http.Header{}
		if c.control != "" {
			h.Set("Cache-Control", c.control)
		}
		if c.age != "" {
			h.Set("Age", c.age)
		}
		h.Set("Expires", c.expires)
		fresh, _, e := cachePolicy(h, repo, store.Retrieval{}, 200)
		if e != nil || fresh < c.low || fresh > c.high {
			t.Fatalf("Cache-Control %q Expires %q gave %d, want %d..%d (%v)", c.control, c.expires, fresh, c.low, c.high, e)
		}
	}
}
