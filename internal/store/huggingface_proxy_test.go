// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/hfhub"
)

func TestHFProxyCatalogIsCanonicalAndBounded(t *testing.T) {
	blob := strings.Repeat("a", 40)
	sha := strings.Repeat("b", 64)
	good := HFProxyCatalog{Commit: strings.Repeat("c", 40), Files: []hfhub.File{
		{Path: "weights/model.safetensors", Size: 20 << 20, BlobID: blob, LFS: true, SHA256: sha},
		{Path: "config.json", Size: 10, BlobID: blob},
	}}
	data, err := EncodeHFProxyCatalog(good)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeHFProxyCatalog(data)
	if err != nil || decoded.Files[0].Path != "config.json" {
		t.Fatal("round trip", err, decoded)
	}
	if _, err := DecodeHFProxyCatalog([]byte(strings.Replace(string(data), `"commit"`, ` "commit"`, 1))); err == nil {
		t.Fatal("non-canonical catalog accepted")
	}
	for name, mutate := range map[string]func(*HFProxyCatalog){
		"short commit":     func(c *HFProxyCatalog) { c.Commit = "abc" },
		"lfs without sha":  func(c *HFProxyCatalog) { c.Files[1].SHA256 = "" },
		"regular with sha": func(c *HFProxyCatalog) { c.Files[0].SHA256 = sha },
		"large regular":    func(c *HFProxyCatalog) { c.Files[0].Size = hfhub.RegularLimit },
		"bad blob":         func(c *HFProxyCatalog) { c.Files[0].BlobID = "x" },
		"traversal":        func(c *HFProxyCatalog) { c.Files[0].Path = "../config.json" },
		"duplicate": func(c *HFProxyCatalog) {
			c.Files[1].Path = c.Files[0].Path
			c.Files[1].LFS, c.Files[1].SHA256 = false, ""
		},
		"file and a directory": func(c *HFProxyCatalog) { c.Files[0].Path = "weights" },
	} {
		// Files[0] is config.json and Files[1] the LFS weights.
		c := HFProxyCatalog{Commit: good.Commit, Files: []hfhub.File{
			{Path: "config.json", Size: 10, BlobID: blob},
			{Path: "weights/model.safetensors", Size: 20 << 20, BlobID: blob, LFS: true, SHA256: sha},
		}}
		mutate(&c)
		if _, err := EncodeHFProxyCatalog(c); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestHFProxyArtifactPaths(t *testing.T) {
	sha := strings.Repeat("d", 64)
	blob := strings.Repeat("e", 40)
	catalog, ok := HFProxyRevisionPath("model", "demo/tiny", "main")
	if !ok || catalog != "hf-proxy/models/demo/tiny/revisions/main" {
		t.Fatal(catalog)
	}
	if _, ok := HFProxyRevisionPath("model", "demo/tiny", "feature"); ok {
		t.Fatal("branch other than main accepted")
	}
	lfs := HFProxyObjectPath("dataset", "demo/set", hfhub.File{LFS: true, SHA256: sha})
	regular := HFProxyObjectPath("model", "demo/tiny", hfhub.File{BlobID: blob})
	for _, a := range []Artifact{
		{Path: catalog, Digest: sha, Size: 10, MediaType: HFProxyCatalogMedia},
		{Path: lfs, Digest: sha, Size: 10, MediaType: HFObjectMedia},
		{Path: regular, Digest: sha, Size: 10, MediaType: HFObjectMedia},
	} {
		if ValidateHFProxyArtifact(a) != nil {
			t.Fatal("refused", a.Path)
		}
	}
	for _, a := range []Artifact{
		{Path: lfs, Digest: strings.Repeat("f", 64), Size: 10, MediaType: HFObjectMedia},
		{Path: regular, Digest: sha, Size: hfhub.RegularLimit, MediaType: HFObjectMedia},
		{Path: catalog, Digest: sha, Size: 10, MediaType: HFObjectMedia},
		{Path: "hf-proxy/models/demo/tiny/other/x", Digest: sha, Size: 10, MediaType: HFObjectMedia},
		{Path: "hf/models/demo/tiny/objects/" + sha, Digest: sha, Size: 10, MediaType: HFObjectMedia},
	} {
		if ValidateHFProxyArtifact(a) == nil {
			t.Fatal("accepted", a.Path, a.Digest)
		}
	}
}
