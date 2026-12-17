// SPDX-License-Identifier: BUSL-1.1
package hex

import (
	"strings"
	"testing"
)

func TestProxyKindAddsOnlyTheKeyLists(t *testing.T) {
	for p, want := range map[string]string{"keys/intermediate": "keys", "keys/signing": "keys", "names": "names", "packages/jason": "package", "tarballs/jason-1.4.4.tar": "tarball"} {
		if kind, _, _, ok := ProxyKind(p); !ok || kind != want {
			t.Fatal(p, kind, ok)
		}
	}
	for _, p := range []string{"keys", "keys/root", "keys/signing/x", "keys/../names"} {
		if kind, _, _, ok := ProxyKind(p); ok {
			t.Fatal("accepted", p, kind)
		}
	}
	if _, _, _, ok := Kind("keys/signing"); ok {
		t.Fatal("a hosted repository would accept a key list")
	}
}

func TestFreshnessHeaderSyntax(t *testing.T) {
	// repo.hex.pm's header for packages/jason (December 2026).
	observed := "expires=1797614524; key=a84b32586e50f0f5e15f13486d58e459273d62eb6ad9f65cdb02e26112fc609c; sig=MGUCMCJsxzXmgslmqoK4/jGCf1mPbYKTNE/vzcRLiER4u95Y5Z4eSiIOlJ6l0ug6r6e/tQIxAMd8J+fZThlL6d/O8PbXiIckSLSH9G9A9s+JduKLiKVtk42JMkvlSfj9yNxR0yb/0g=="
	if expires, ok := Freshness(observed); !ok || expires != 1797614524 {
		t.Fatal(expires, ok)
	}
	two := observed + ", expires=1797700000; key=ab; sig=AAAA"
	if expires, ok := Freshness(two); !ok || expires != 1797700000 {
		t.Fatal("latest of two entries", expires, ok)
	}
	for _, bad := range []string{"", "expires=1; key=ab", "expires=x; key=ab; sig=AAAA", "expires=1; key=zz; sig=AAAA", "expires=1; key=ab; sig=AAA",
		"expires=1; expires=2; key=ab; sig=AAAA", "expires=1; key=ab; sig=AAAA; junk", strings.Repeat("expires=1; key=ab; sig=AAAA,", 17) + "expires=1; key=ab; sig=AAAA",
		"expires=" + strings.Repeat("9", 19) + "; key=ab; sig=AAAA", strings.Repeat("x", MaxFreshnessBytes+1)} {
		if expires, ok := Freshness(bad); ok {
			t.Fatal("accepted", bad, expires)
		}
	}
}
