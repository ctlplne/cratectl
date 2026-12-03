// SPDX-License-Identifier: BUSL-1.1
package helmchart

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const remoteIndex = `apiVersion: v1
entries:
  web:
  - apiVersion: v2
    appVersion: "1.16.0"
    created: "2026-12-03T10:00:00.000000000Z"
    description: A web application
    digest: ` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `
    name: web
    type: application
    urls:
    - web-1.1.0.tgz
    version: 1.1.0
  - apiVersion: v2
    digest: ` + "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" + `
    name: web
    urls:
    - https://charts.example.test/web-1.0.0.tgz
    version: 1.0.0
    removed: false
  nodigest:
  - apiVersion: v2
    name: nodigest
    urls: [nodigest-1.0.0.tgz]
    version: 1.0.0
  loose:
  - apiVersion: v2
    digest: ` + "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" + `
    name: loose
    urls: [loose-v1.tgz]
    version: v1
  mismatch:
  - apiVersion: v2
    digest: ` + "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" + `
    name: other
    urls: [other-1.0.0.tgz]
    version: 1.0.0
  shape:
  - apiVersion: v2
    digest: ` + "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" + `
    name: shape
    keywords: {a: b}
    urls: [shape-1.0.0.tgz]
    version: 1.0.0
generated: "2026-12-03T10:00:00Z"
`

func TestParseIndexKeepsOnlyBoundDigestVersions(t *testing.T) {
	entries, skipped, err := ParseIndex(context.Background(), []byte(remoteIndex), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || skipped != 4 {
		t.Fatalf("entries=%d skipped=%d", len(entries), skipped)
	}
	first := entries[0]
	if first.Chart.Name != "web" || first.Chart.Version != "1.1.0" || first.Chart.AppVersion != "1.16.0" || first.URLs[0] != "web-1.1.0.tgz" ||
		first.Digest != strings.Repeat("a", 64) || first.Created != "2026-12-03T10:00:00.000000000Z" {
		t.Fatalf("%#v", first)
	}
	if entries[1].URLs[0] != "https://charts.example.test/web-1.0.0.tgz" {
		t.Fatalf("%#v", entries[1])
	}
	empty, _, err := ParseIndex(context.Background(), []byte("apiVersion: v1\nentries: {}\n"), 1)
	if err != nil || len(empty) != 0 {
		t.Fatal(empty, err)
	}
}

func TestParseIndexRefusesUnsafeOrMalformedDocuments(t *testing.T) {
	entry := "  - apiVersion: v2\n    digest: " + strings.Repeat("a", 64) + "\n    name: web\n    urls: [web-1.0.0.tgz]\n    version: 1.0.0\n"
	cases := map[string]string{
		"alias":         "apiVersion: v1\nentries:\n  web: &w\n" + entry + "  copy: *w\n",
		"merge":         "apiVersion: v1\nbase: &b {a: 1}\nentries:\n  web:\n  - <<: *b\n    name: web\n",
		"two documents": "apiVersion: v1\nentries: {}\n---\napiVersion: v1\n",
		"api version":   "apiVersion: v2\nentries:\n  web:\n" + entry,
		"no entries":    "apiVersion: v1\n",
		"list root":     "- apiVersion: v1\n",
		"versions map":  "apiVersion: v1\nentries:\n  web: {version: 1.0.0}\n",
		"version shape": "apiVersion: v1\nentries:\n  web:\n  - 1.0.0\n",
		"empty":         "",
	}
	for name, body := range cases {
		if _, _, err := ParseIndex(context.Background(), []byte(body), 100); !errors.Is(err, ErrChart) {
			t.Errorf("%s: %v", name, err)
		}
	}
	two := "apiVersion: v1\nentries:\n  web:\n" + entry + strings.Replace(entry, "1.0.0", "1.0.1", 2)
	if _, _, err := ParseIndex(context.Background(), []byte(two), 1); !errors.Is(err, ErrChart) {
		t.Fatal("entry limit", err)
	}
	if entries, skipped, err := ParseIndex(context.Background(), []byte("apiVersion: v1\nentries:\n  web:\n"+entry+entry), 10); err != nil ||
		len(entries) != 1 || skipped != 1 {
		t.Fatal("duplicate version", entries, skipped, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := ParseIndex(ctx, []byte(remoteIndex), 100); err == nil {
		t.Fatal("canceled parse accepted")
	}
	if _, _, err := ParseIndex(context.Background(), []byte(strings.Repeat(" ", MaxIndexBytes+1)), 100); !errors.Is(err, ErrChart) {
		t.Fatal("oversized index", err)
	}
}
