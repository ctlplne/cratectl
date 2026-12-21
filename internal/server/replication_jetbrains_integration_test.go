//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/xml"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func TestJetBrainsPluginReplicationPull(t *testing.T) { jetBrainsReplication(t, false) }
func TestJetBrainsPluginReplicationPush(t *testing.T) { jetBrainsReplication(t, true) }

func jetBrainsReplication(t *testing.T, push bool) {
	p, done := newReplicationPairOn(t, "idea-replica", true, true)
	defer done()
	p.pushMode = push
	const repo = "plugins"
	const base = "/jetbrains/plugins/"
	p.replicaRepositories(repo, store.JetBrainsFormat)
	files := map[string][]byte{}
	for _, v := range []string{"1.9", "1.10"} {
		files["plugins/dev.base/"+v+".jar"] = jetBrainsFixture(t, "dev.base", v, "241", "", "", false)
		files["plugins/dev.editor/"+v+".zip"] = jetBrainsFixture(t, "dev.editor", v, "241", "", "dev.base", true)
	}
	for path, b := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", base+path, b); w.Code != 201 {
			t.Fatal("publish", path, w.Code)
		}
	}
	if got := p.sync(repo); got["copied"] != 4 {
		t.Fatal("first pass", got)
	}
	if got := p.sync(repo); got["unchanged"] != 4 {
		t.Fatal("duplicate pass", got)
	}
	check := func(version string) {
		t.Helper()
		var updates jetBrainsIndex
		raw := jetBrainsRead(t, p.caFile, p.replicaReader, p.rbase+base+"updatePlugins.xml?build=IC-252.25000")
		if err := xml.Unmarshal(raw, &updates); err != nil || len(updates.Plugins) != 2 {
			t.Fatal("replica gallery", len(updates.Plugins), err)
		}
		for n, v := range updates.Plugins {
			id := []string{"dev.base", "dev.editor"}[n]
			want := []string{"1.10", version}[n]
			path := "plugins/" + id + "/" + want + []string{".jar", ".zip"}[n]
			if v.ID != id || v.Version != want || v.Range.Since != "241" || v.URL != p.rbase+base+path+"?sha256="+crypt.Digest(files[path]) {
				t.Fatal("replica entry", v.ID, v.Version)
			}
			if !bytes.Equal(jetBrainsRead(t, p.caFile, p.replicaReader, v.URL), files[path]) {
				t.Fatal("replica bytes", path)
			}
		}
	}
	check("1.10")
	const app = "plugins/dev.editor/1.10.zip"
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", base+app, files[app]); w.Code != 405 {
		t.Fatal("local publication", w.Code)
	}
	p.deny(repo, app, crypt.Digest(files[app]))
	if got := p.sync(repo); got["withdrawn"] != 1 {
		t.Fatal("withdrawal", got)
	}
	check("1.9")
	if w := galleryRequest(p.rs, p.replicaReader, "GET", base+app, nil); w.Code != 404 {
		t.Fatal("withdrawn download", w.Code)
	}
	galleryDecide(t, p.s, p.source, repo, app, files[app], "allowed")
	if got := p.sync(repo); got["restored"] != 1 {
		t.Fatal("restore", got)
	}
	check("1.10")
}

func TestJetBrainsReplicaRebuildsTheDescriptor(t *testing.T) {
	s, _, _, i := schemaServer(t)
	raw := jetBrainsFixture(t, "dev.example", "1", "241.2", "241.*", "", false)
	obj, err := s.Blobs.Put(t.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	repo := store.Repository{Name: "replica", Format: store.JetBrainsFormat, Mode: "hosted"}
	entry := store.ReplicationEntry{
		Path: "plugins/dev.example/1.jar", Digest: obj.Digest, Size: obj.Size, MediaType: "application/java-archive",
		Metadata: []byte(`{"jetbrains_validated":true,"id":"dev.example","version":"1","extension":".jar","since_build":"100"}`),
	}
	if !store.ValidReplicationEntry(repo, entry) {
		t.Fatal("well-formed feed metadata rejected before fetch")
	}
	if failure := s.replicationDerive(t.Context(), i, repo, &entry, obj); failure != "" {
		t.Fatal(failure)
	}
	p, err := store.ValidateJetBrainsArtifact(store.Artifact{Path: entry.Path, Digest: entry.Digest, Size: entry.Size, MediaType: entry.MediaType, Metadata: entry.Metadata})
	if err != nil || p.Since != "241.2" || p.Until != "241.*" {
		t.Fatal("trusted feed build range", p, err)
	}
	entry.Path = "plugins/dev.example/2.jar"
	if store.ValidReplicationEntry(repo, entry) {
		t.Fatal("feed coordinate disagrees with its metadata")
	}
	if failure := s.replicationDerive(t.Context(), i, repo, &entry, obj); failure != "upstream_archive_invalid" {
		t.Fatal("descriptor mismatch", failure)
	}
}
