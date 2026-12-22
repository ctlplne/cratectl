//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vsix"
)

func TestVSIXReplicationPull(t *testing.T) { vsixReplication(t, false) }
func TestVSIXReplicationPush(t *testing.T) { vsixReplication(t, true) }

func vsixFixtures(t *testing.T) (map[string][]byte, map[string][]byte, []string) {
	t.Helper()
	files, manifests := map[string][]byte{}, map[string][]byte{}
	var old []string
	for _, version := range []string{"1.9.0", "1.10.0"} {
		for _, name := range []string{"base", "helpers"} {
			c := vsix.Coordinate{ID: "cratectl." + name, Version: version}
			files[c.Path()], manifests[c.Path()] = localVSIX(t, name, version, "test "+name+" "+version)
			if version == "1.9.0" {
				old = append(old, c.Path())
			}
		}
	}
	return files, manifests, old
}

func verifyVSIXLatest(t *testing.T, ca, reader, base, name, version string, files, manifests map[string][]byte) {
	t.Helper()
	read := func(url string) []byte { return galleryRead(t, ca, reader, url) }
	c := vsix.Coordinate{ID: "cratectl." + name, Version: version}
	data := read(base + vsix.GalleryPath + "cratectl/" + name + "/latest")
	var ext vsix.GalleryExtension
	if err := json.Unmarshal(data, &ext); err != nil || ext.Name != name || ext.Publisher.Name != "cratectl" || len(ext.Versions) != 1 {
		t.Fatal("gallery release", name, err)
	}
	v := ext.Versions[0]
	want := files[c.Path()]
	root := base + "assets/" + c.ID + "/" + version + "/" + crypt.Digest(want)
	if v.Version != version || v.AssetURI != root || v.Fallback != root || len(v.Files) != 2 {
		t.Fatal("release selection", name, version, v.Version)
	}
	assets := map[string][]byte{vsix.ArchiveAsset: want, vsix.ManifestAsset: manifests[c.Path()]}
	for _, asset := range v.Files {
		if assets[asset.Type] == nil || asset.Source != root+"/"+asset.Type || !bytes.Equal(read(asset.Source), assets[asset.Type]) {
			t.Fatal("wrong gallery asset", c, asset.Type)
		}
		delete(assets, asset.Type)
	}
}

func vsixReplication(t *testing.T, push bool) {
	p, done := newReplicationPairOn(t, "editor-replica", true, true)
	defer done()
	p.pushMode = push
	const repo = "editors"
	const base = "/vscode/" + repo + "/"
	p.replicaRepositories(repo, store.VSIXFormat)
	files, manifests, _ := vsixFixtures(t)
	for path, data := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", base+path, data); w.Code != 201 {
			t.Fatal(path, w.Code)
		}
	}
	pass := func(state string, count float64) {
		t.Helper()
		if got := p.sync(repo); got[state] != count {
			t.Fatal(state, got)
		}
	}
	pass("copied", 4)
	pass("unchanged", 4)
	check := func(version string) {
		t.Helper()
		verifyVSIXLatest(t, p.caFile, p.replicaReader, p.rbase+base, "helpers", version, files, manifests)
		verifyVSIXLatest(t, p.caFile, p.replicaReader, p.rbase+base, "base", "1.10.0", files, manifests)
	}
	check("1.10.0")
	const app = "extensions/cratectl.helpers/1.10.0.vsix"
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", base+app, files[app]); w.Code != 405 {
		t.Fatal("replica publication", w.Code)
	}
	digest := crypt.Digest(files[app])
	p.deny(repo, app, digest)
	pass("withdrawn", 1)
	check("1.9.0")
	for _, asset := range []string{vsix.ManifestAsset, vsix.ArchiveAsset} {
		if w := galleryRequest(p.rs, p.replicaReader, "GET", base+"assets/cratectl.helpers/1.10.0/"+digest+"/"+asset, nil); w.Code != 404 {
			t.Fatal("withdrawn download", asset, w.Code)
		}
	}
	galleryDecide(t, p.s, p.source, repo, app, files[app], "allowed")
	pass("restored", 1)
	check("1.10.0")
}

func TestVSIXReplicaRebuildsDescriptor(t *testing.T) {
	s, _, _, i := schemaServer(t)
	raw, _ := localVSIX(t, "helpers", "1.2.3", "in the VSIX")
	obj, err := s.Blobs.Put(t.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	repo := store.Repository{Name: "replica", Format: store.VSIXFormat, Mode: "hosted"}
	entry := store.ReplicationEntry{Path: "extensions/cratectl.helpers/1.2.3.vsix", Digest: obj.Digest, Size: obj.Size, MediaType: store.VSIXMedia,
		Metadata: []byte(`{"vsix_validated":true,"id":"cratectl.helpers","publisher":"cratectl","name":"helpers","version":"1.2.3","engine":"^1.1.0","description":"from feed","dependencies":["other.lib"]}`)}
	if !store.ValidReplicationEntry(repo, entry) {
		t.Fatal("well-formed feed metadata rejected before fetch")
	}
	if failure := s.replicationDerive(t.Context(), i, repo, &entry, obj); failure != "" {
		t.Fatal(failure)
	}
	p, err := store.ValidateVSIXArtifact(store.Artifact{Path: entry.Path, Digest: entry.Digest, Size: entry.Size, MediaType: entry.MediaType, Metadata: entry.Metadata})
	if err != nil || p.Engine != "^1.80.0" || len(p.Dependencies) != 0 || p.Description != "in the VSIX" {
		t.Fatal("trusted feed metadata", p, err)
	}
	entry.Path = "extensions/cratectl.helpers/2.0.0.vsix"
	if store.ValidReplicationEntry(repo, entry) {
		t.Fatal("accepted inconsistent entry")
	}
	if failure := s.replicationDerive(t.Context(), i, repo, &entry, obj); failure != "upstream_archive_invalid" {
		t.Fatal("identity mismatch", failure)
	}
}
