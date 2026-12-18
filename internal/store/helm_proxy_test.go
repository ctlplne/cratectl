// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json/v2"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/helmchart"
)

func TestHelmProxyCatalogBindsCoordinateDigestAndSourceURL(t *testing.T) {
	chart := helmchart.Chart{APIVersion: "v2", Name: "web", Version: "1.0.0", Type: "application",
		Dependencies: []helmchart.Dependency{{Name: "lib", Version: "0.1.0", Repository: "https://charts.example.test/"}}}
	entry := HelmProxyEntry{Chart: chart, Digest: strings.Repeat("a", 64), URL: "https://charts.example.test/stable/web-1.0.0.tgz"}
	if !entry.Valid("charts/web-1.0.0.tgz") || entry.Valid("charts/web-1.0.1.tgz") || entry.Valid("sha256/"+entry.Digest+"/web-1.0.0.tgz") {
		t.Fatal("entry coordinate binding")
	}
	for _, bad := range []HelmProxyEntry{
		{Chart: chart, Digest: strings.Repeat("A", 64), URL: entry.URL},
		{Chart: chart, Digest: entry.Digest, URL: "ftp://charts.example.test/web-1.0.0.tgz"},
		{Chart: chart, Digest: entry.Digest, URL: "https://user:secret@charts.example.test/web-1.0.0.tgz"},
		{Chart: chart, Digest: entry.Digest, URL: "web-1.0.0.tgz"},
	} {
		if bad.Valid("charts/web-1.0.0.tgz") {
			t.Errorf("accepted %#v", bad)
		}
	}
	changed := chart
	changed.Dependencies = []helmchart.Dependency{{Name: "lib", Version: "0.2.0", Repository: "https://charts.example.test/"}}
	described := chart
	described.Description = "Archive prose may differ from the index"
	if !entry.Binds(described) || entry.Binds(changed) {
		t.Fatal("archive binding must compare resolution fields only")
	}
	metadata, err := json.Marshal(map[string]HelmProxyEntry{"charts/web-1.0.0.tgz": entry})
	if err != nil {
		t.Fatal(err)
	}
	catalog := Artifact{Path: HelmProxyCatalogPath, MediaType: HelmProxyCatalogMedia, Digest: crypt.Digest(metadata), Metadata: metadata}
	if decoded, err := DecodeHelmProxyCatalog(catalog, 10); err != nil || decoded["charts/web-1.0.0.tgz"].URL != entry.URL {
		t.Fatal(decoded, err)
	}
	if _, err := DecodeHelmProxyCatalog(catalog, 0); err == nil {
		t.Fatal("catalog entry limit ignored")
	}
	moved, _ := json.Marshal(map[string]HelmProxyEntry{"charts/web-2.0.0.tgz": entry})
	if _, err := DecodeHelmProxyCatalog(Artifact{Path: HelmProxyCatalogPath, MediaType: HelmProxyCatalogMedia, Digest: crypt.Digest(moved), Metadata: moved}, 10); err == nil {
		t.Fatal("catalog accepted an entry under another coordinate")
	}
	archive := Artifact{Path: helmchart.Coordinate{Name: "web", Version: "1.0.0"}.PinnedPath(entry.Digest), Digest: entry.Digest, Size: 100,
		MediaType: HelmMedia}
	archive.Metadata, _ = json.Marshal(HelmChart{Chart: chart, Validated: true})
	if _, err := validateHelmProxyArchive(archive); err != nil {
		t.Fatal(err)
	}
	archive.Digest = strings.Repeat("b", 64)
	if _, err := validateHelmProxyArchive(archive); err == nil {
		t.Fatal("pinned locator accepted other bytes")
	}
}

func TestHelmProvenanceArtifactBindsArchiveDigestAndPath(t *testing.T) {
	chartDigest := strings.Repeat("c", 64)
	metadata, err := json.Marshal(HelmProvenance{ChartDigest: chartDigest, Validated: true})
	if err != nil {
		t.Fatal(err)
	}
	valid := Artifact{Path: "charts/web-1.0.0.tgz.prov", Digest: strings.Repeat("d", 64), Size: 900, MediaType: HelmProvenanceMedia, Metadata: metadata}
	if p, err := ValidateHelmProvenanceArtifact(valid); err != nil || p.ChartDigest != chartDigest {
		t.Fatal(p, err)
	}
	hosted := Repository{Format: HelmFormat, Mode: "hosted"}
	if !materializedLifecycleReference(hosted, valid) {
		t.Fatal("a provenance file is not a lifecycle and replication subject")
	}
	unvalidated, _ := json.Marshal(HelmProvenance{ChartDigest: chartDigest})
	for name, bad := range map[string]Artifact{
		"archive path":   {Path: "charts/web-1.0.0.tgz", Digest: valid.Digest, Size: 900, MediaType: HelmProvenanceMedia, Metadata: metadata},
		"pinned path":    {Path: "sha256/" + chartDigest + "/web-1.0.0.tgz.prov", Digest: valid.Digest, Size: 900, MediaType: HelmProvenanceMedia, Metadata: metadata},
		"archive media":  {Path: valid.Path, Digest: valid.Digest, Size: 900, MediaType: HelmMedia, Metadata: metadata},
		"oversized":      {Path: valid.Path, Digest: valid.Digest, Size: helmchart.MaxProvenanceBytes + 1, MediaType: HelmProvenanceMedia, Metadata: metadata},
		"unvalidated":    {Path: valid.Path, Digest: valid.Digest, Size: 900, MediaType: HelmProvenanceMedia, Metadata: unvalidated},
		"digest":         {Path: valid.Path, Digest: crypt.Digest([]byte("x"))[:63], Size: 900, MediaType: HelmProvenanceMedia, Metadata: metadata},
		"empty metadata": {Path: valid.Path, Digest: valid.Digest, Size: 900, MediaType: HelmProvenanceMedia},
	} {
		if _, err := ValidateHelmProvenanceArtifact(bad); err == nil {
			t.Error("accepted", name)
		}
	}
}
