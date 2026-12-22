//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func TestAgentPluginReplicationPull(t *testing.T) { agentPluginReplication(t, false) }
func TestAgentPluginReplicationPush(t *testing.T) { agentPluginReplication(t, true) }

func verifyAgentMarket(t *testing.T, ca, reader, base, version string, files map[string][]byte) {
	t.Helper()
	items := readMarket(t, galleryRead(t, ca, reader, base+"claude-marketplace.json"), 2)
	for n, entry := range items {
		want := files[entry.Path()]
		if entry.Name != []string{"base", "notes"}[n] || entry.Version != []string{"1.10.0", version}[n] || want == nil || entry.Source.URL != base+entry.Path()+"?sha256="+crypt.Digest(want) || !bytes.Equal(galleryRead(t, ca, reader, entry.Source.URL), want) {
			t.Fatal("unexpected version or bytes", n, entry)
		}
	}
}
func agentPluginReplication(t *testing.T, push bool) {
	p, done := newReplicationPairOn(t, "agent-replica", true, true)
	defer done()
	p.pushMode = push
	const repo = "plugins"
	const base = "/artifactory/" + repo + "/"
	p.replicaRepositories(repo, store.AgentPluginsFormat)
	files, _ := pluginFixtures(t)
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
		verifyAgentMarket(t, p.caFile, p.replicaReader, p.rbase+base, version, files)
	}
	check("1.10.0")
	const app = "notes/1.10.0/notes-1.10.0.zip"
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", base+app, files[app]); w.Code != 405 {
		t.Fatal("replica publication", w.Code)
	}
	digest := crypt.Digest(files[app])
	p.deny(repo, app, digest)
	pass("withdrawn", 1)
	check("1.9.0")
	if w := galleryRequest(p.rs, p.replicaReader, "GET", base+app+"?sha256="+digest, nil); w.Code != 404 {
		t.Fatal("withdrawn download", w.Code)
	}
	galleryDecide(t, p.s, p.source, repo, app, files[app], "allowed")
	pass("restored", 1)
	check("1.10.0")
}

func TestAgentPluginReplicaRebuildsDescriptor(t *testing.T) {
	s, _, _, i := schemaServer(t)
	raw := pluginArchive(t, "notes", "1.2.3", "in the ZIP")
	obj, err := s.Blobs.Put(t.Context(), i.Tenant, bytes.NewReader(raw), "", int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	repo := store.Repository{Name: "replica", Format: store.AgentPluginsFormat, Mode: "hosted"}
	entry := store.ReplicationEntry{Path: "notes/1.2.3/notes-1.2.3.zip", Digest: obj.Digest, Size: obj.Size, MediaType: store.AgentPluginMedia,
		Metadata: []byte(`{"agent_plugin_validated":true,"name":"notes","version":"1.2.3","manifests":{"claude":{"description":"from feed"}}}`)}
	if !store.ValidReplicationEntry(repo, entry) {
		t.Fatal("well-formed feed metadata rejected before fetch")
	}
	if failure := s.replicationDerive(t.Context(), i, repo, &entry, obj); failure != "" {
		t.Fatal(failure)
	}
	p, err := store.ValidateAgentPlugin(store.Artifact{Path: entry.Path, Digest: entry.Digest, Size: entry.Size, MediaType: entry.MediaType, Metadata: entry.Metadata})
	if err != nil || p.Manifests["claude"].Description != "in the ZIP" {
		t.Fatal("trusted feed metadata", p, err)
	}
	entry.Path = "notes/2.0.0/notes-2.0.0.zip"
	if store.ValidReplicationEntry(repo, entry) {
		t.Fatal("accepted inconsistent entry")
	}
	if failure := s.replicationDerive(t.Context(), i, repo, &entry, obj); failure != "upstream_archive_invalid" {
		t.Fatal("identity mismatch", failure)
	}
}
