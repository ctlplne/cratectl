// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/mlrepo"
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
