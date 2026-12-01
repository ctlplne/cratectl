// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json/v2"
	"errors"
	"reflect"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/conda"
	crypt "ctlplne.dev/cratectl/internal/crypto"
)

func proxyCondaCatalogFixture(t *testing.T) (Artifact, conda.ProxyCatalogRecord) {
	t.Helper()
	build := int64(3)
	path := "linux-64/cratectl-conda-app-1.4.0-fixture_3.conda"
	entry := conda.ProxyCatalogRecord{Path: path, Package: conda.Package{
		Name: "cratectl-conda-app", Version: "1.4.0", Build: "fixture_3", BuildNumber: &build,
		Subdir: "linux-64", Depends: []string{"cratectl-conda-data >=1.0,<2"},
	}, Size: 256, SHA256: strings.Repeat("a", 64), MD5: strings.Repeat("b", 32)}
	metadata, err := json.Marshal(map[string]conda.ProxyCatalogRecord{path: entry})
	if err != nil {
		t.Fatal(err)
	}
	return Artifact{Path: CondaProxyCatalogPath("linux-64"), Digest: crypt.Digest(metadata),
		MediaType: CondaProxyCatalogMedia, Size: int64(len(metadata)), Metadata: metadata}, entry
}

func TestCondaProxyCatalogBindsSubdirDigestAndNativeArchive(t *testing.T) {
	a, entry := proxyCondaCatalogFixture(t)
	entries, err := decodeCondaProxyCatalog(a, "linux-64", 1, int64(len(a.Metadata)))
	if err != nil || !reflect.DeepEqual(entries[entry.Path], entry) {
		t.Fatalf("valid source catalog rejected: %v, %+v", err, entries)
	}
	pinned, ok := CondaProxyPinnedPath(a.Digest, entry.Path)
	if !ok {
		t.Fatal("valid archive could not be pinned")
	}
	digest, coordinate, valid := ParseCondaProxyPinnedPath(pinned)
	if !valid || digest != a.Digest || coordinate.Path() != entry.Path {
		t.Fatalf("pinned URL lost catalog or archive identity: %q", pinned)
	}
	for _, bad := range []string{
		"snapshots/" + strings.Repeat("f", 64) + "/../" + entry.Path,
		"snapshots/" + strings.Repeat("F", 64) + "/" + entry.Path,
	} {
		if _, _, valid := ParseCondaProxyPinnedPath(bad); valid {
			t.Fatalf("unsafe archive URL accepted: %q", bad)
		}
	}
}

func TestCondaProxyCatalogRejectsCorruptOrUnboundedMetadata(t *testing.T) {
	a, entry := proxyCondaCatalogFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*Artifact)
	}{
		{"wrong subdir", func(a *Artifact) { a.Path = CondaProxyCatalogPath("noarch") }},
		{"wrong media", func(a *Artifact) { a.MediaType = "application/json" }},
		{"malformed digest", func(a *Artifact) { a.Digest = "bad" }},
		{"metadata budget", func(a *Artifact) { a.Metadata = append(a.Metadata, ' ') }},
		{"invalid source entry", func(a *Artifact) {
			invalid := entry
			invalid.SHA256 = ""
			a.Metadata, _ = json.Marshal(map[string]conda.ProxyCatalogRecord{invalid.Path: invalid})
			a.Digest = crypt.Digest(a.Metadata)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := a
			tc.edit(&candidate)
			if _, err := decodeCondaProxyCatalog(candidate, "linux-64", 1, int64(len(a.Metadata))); !errors.Is(err, ErrConflict) {
				t.Fatalf("invalid catalog accepted: %v", err)
			}
		})
	}
	if _, err := decodeCondaProxyCatalog(a, "linux-64", 0, int64(len(a.Metadata))); !errors.Is(err, ErrConflict) {
		t.Fatal("entry limit bypassed", err)
	}
}
