// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestOCIReleaseTagsAndPaths(t *testing.T) {
	for version, want := range map[string]string{"1.0.0": "1.0.0", "2.0.0+build.7": "2.0.0_build.7", "v3-rc.1": "v3-rc.1"} {
		if got := ociReleaseTag(version); got != want {
			t.Fatal(version, got)
		}
	}
	if image, ref, ok := ociManifestPath("team/app/manifests/sha256:abc"); !ok || image != "team/app" || ref != "sha256:abc" {
		t.Fatal(image, ref, ok)
	}
	for _, bad := range []string{"manifests/1.0", "app/blobs/sha256:abc", "App/manifests/1.0"} {
		if _, _, ok := ociManifestPath(bad); ok {
			t.Fatal("accepted", bad)
		}
	}
}

func TestOCIGraphOrdersChildrenFirst(t *testing.T) {
	manifest := func(path string, refs ...string) Artifact {
		raw, _ := json.Marshal(OCIManifestMetadata{Validated: true, References: refs})
		return Artifact{Path: path, MediaType: "application/vnd.oci.image.index.v1+json", Metadata: raw}
	}
	blob := func(path string) Artifact { return Artifact{Path: path, MediaType: "application/octet-stream"} }
	checked := map[string]Artifact{
		"app/manifests/sha256:index": manifest("app/manifests/sha256:index", "app/manifests/sha256:amd64", "app/manifests/sha256:arm64"),
		"app/manifests/sha256:amd64": manifest("app/manifests/sha256:amd64", "app/blobs/sha256:config", "app/blobs/sha256:layer"),
		"app/manifests/sha256:arm64": manifest("app/manifests/sha256:arm64", "app/blobs/sha256:config", "app/blobs/sha256:arm"),
		"app/blobs/sha256:config":    blob("app/blobs/sha256:config"),
		"app/blobs/sha256:layer":     blob("app/blobs/sha256:layer"),
		"app/blobs/sha256:arm":       blob("app/blobs/sha256:arm"),
	}
	graph, err := ociGraph("app/manifests/sha256:index", checked)
	if err != nil || len(graph) != 6 || graph[5].Path != "app/manifests/sha256:index" {
		t.Fatal(err, graph)
	}
	at := map[string]int{}
	for n, a := range graph {
		at[a.Path] = n
	}
	for parent, children := range map[string][]string{
		"app/manifests/sha256:amd64": {"app/blobs/sha256:config", "app/blobs/sha256:layer"},
		"app/manifests/sha256:arm64": {"app/blobs/sha256:config", "app/blobs/sha256:arm"},
		"app/manifests/sha256:index": {"app/manifests/sha256:amd64", "app/manifests/sha256:arm64"},
	} {
		for _, child := range children {
			if at[child] >= at[parent] {
				t.Fatal(child, "after", parent, graph)
			}
		}
	}
	// A graph member the read did not check fails closed.
	delete(checked, "app/blobs/sha256:arm")
	if _, err := ociGraph("app/manifests/sha256:index", checked); !errors.Is(err, ErrDenied) {
		t.Fatal("incomplete graph", err)
	}
	checked["app/blobs/sha256:arm"] = blob("app/blobs/sha256:arm")
	unvalidated := checked["app/manifests/sha256:arm64"]
	unvalidated.Metadata = json.RawMessage(`{"oci_references": []}`)
	checked["app/manifests/sha256:arm64"] = unvalidated
	if _, err := ociGraph("app/manifests/sha256:index", checked); !errors.Is(err, ErrOCIUnvalidated) {
		t.Fatal("unvalidated manifest", err)
	}
}
