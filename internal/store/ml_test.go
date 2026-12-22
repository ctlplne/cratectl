// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/mlrepo"
	"ctlplne.dev/cratectl/internal/ngc"
)

// A feed entry must be exactly what a publication stores, so a source cannot
// place a manifest under another model or an object under another digest.
func TestMLReplicationEntriesKeepTheirCoordinates(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	m := mlrepo.Manifest{Kind: "dataset", Name: "team/rows", Version: "1", Created: "2026-12-22T06:41:10", Datasets: []mlrepo.File{{Path: "a.csv", Size: 4, Checksums: mlrepo.Checksums{SHA256: sha}}}}
	data, err := mlrepo.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	hosted := Repository{Format: MLFormat, Mode: "hosted"}
	manifest := ReplicationEntry{Path: m.Entity().ManifestPath(), State: "present", Digest: crypt.Digest(data), Size: int64(len(data)), MediaType: MLManifestMedia, Metadata: data}
	object := ReplicationEntry{Path: "datasets/team/rows/objects/" + sha, State: "present", Digest: sha, Size: 4, MediaType: MLObjectMedia, Metadata: []byte(`{}`)}
	if !ValidReplicationEntry(hosted, manifest) || !ValidReplicationEntry(hosted, object) {
		t.Fatal("valid entries refused")
	}
	for name, change := range map[string]func(*ReplicationEntry){
		"another model":   func(e *ReplicationEntry) { e.Path = "datasets/team/other/1/dataset-manifest.json" },
		"another version": func(e *ReplicationEntry) { e.Path = "datasets/team/rows/2/dataset-manifest.json" },
		"other bytes":     func(e *ReplicationEntry) { e.Digest = sha },
		"other metadata":  func(e *ReplicationEntry) { e.Metadata = []byte(strings.Replace(string(data), "a.csv", "b.csv", 1)) },
		"as an object":    func(e *ReplicationEntry) { e.MediaType = MLObjectMedia },
	} {
		e := manifest
		change(&e)
		if ValidReplicationEntry(hosted, e) {
			t.Error("manifest accepted", name)
		}
	}
	for name, path := range map[string]string{"another digest": "datasets/team/rows/objects/" + strings.Repeat("cd", 32), "reserved name": "datasets/tmp/objects/" + sha, "a served path": "datasets/team/rows/1/files/a.csv"} {
		e := object
		e.Path = path
		if ValidReplicationEntry(hosted, e) {
			t.Error("object accepted", name)
		}
	}
}

// Hosted and proxied NVIDIA NIM entries keep their own forms, so an upstream
// listing never becomes a published version and neither can move.
func TestNGCEntriesKeepTheirCoordinates(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	model := ngc.Model{Org: "nim", Team: "meta", Name: "llama", Version: "1"}
	artifact := func(remote bool, f ngc.File) Artifact {
		data, err := ngc.Encode(ngc.Manifest{Model: model, Remote: remote, Files: []ngc.File{f}})
		if err != nil {
			t.Fatal(err)
		}
		return Artifact{Path: model.ManifestPath(), Digest: crypt.Digest(data), Size: int64(len(data)), MediaType: NGCManifestMedia, Metadata: data}
	}
	hosted, remote := artifact(false, ngc.File{Path: "a", Size: 4, SHA256: sha}), artifact(true, ngc.File{Path: "a"})
	object := Artifact{Path: model.ObjectPath(sha), Digest: sha, Size: 4, MediaType: NGCObjectMedia}
	file := Artifact{Path: model.FilePath("a"), Digest: sha, Size: 4, MediaType: NGCObjectMedia}
	for name, c := range map[string]struct {
		a             Artifact
		hosted, proxy bool
	}{"published version": {hosted, true, false}, "upstream listing": {remote, false, true}, "object": {object, true, false}, "cached file": {file, false, true}} {
		if (ValidateNGCArtifact(c.a, false) == nil) != c.hosted || (ValidateNGCArtifact(c.a, true) == nil) != c.proxy {
			t.Error("wrong repository kind", name)
		}
		if err := ValidateNGCArtifact(Artifact{Path: strings.Replace(c.a.Path, "llama", "other", 1) + "x", Digest: c.a.Digest, Size: c.a.Size, MediaType: NGCManifestMedia, Metadata: c.a.Metadata}, c.proxy); err == nil {
			t.Error("accepted at another path", name)
		}
	}
	object.Digest = strings.Repeat("cd", 32)
	if ValidateNGCArtifact(object, false) == nil {
		t.Error("an object under another digest")
	}
}
