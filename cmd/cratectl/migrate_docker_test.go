// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDockerAssetsClassifyNexusLayouts(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	for _, c := range []struct {
		path, image, ref string
		blob, ok         bool
	}{
		{"v2/-/blobs/" + digest, "", "", true, true},
		{"v2/apps/busybox/manifests/1.37.0", "apps/busybox", "1.37.0", false, true},
		{"v2/apps/busybox/manifests/" + digest, "apps/busybox", digest, false, true},
		{"v2/notes/manifests/latest", "notes", "latest", false, true},
		{"v2/Apps/manifests/1.0", "", "", false, false},
		{"v2/apps/../manifests/1.0", "", "", false, false},
		{"v2/apps/manifests/sha256:short", "", "", false, false},
		{"v1/repositories/apps/tags/1.0", "", "", false, false},
		{"v2/-/blobs/sha512:" + strings.Repeat("ab", 64), "", "", false, false},
	} {
		image, ref, blob, ok := dockerAsset(c.path)
		if image != c.image || ref != c.ref || blob != c.blob || ok != c.ok {
			t.Errorf("%s: got %q %q %v %v", c.path, image, ref, blob, ok)
		}
	}
}

// A tag the target already points elsewhere is a conflict that records the
// target's digest; a manifest by digest is compared with the inventory.
func TestDockerActionsCompareTagsAndDigests(t *testing.T) {
	same, other := strings.Repeat("aa", 32), strings.Repeat("bb", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/oci-apps/apps/notes/manifests/1.0":
			w.Header().Set("Docker-Content-Digest", "sha256:"+same)
		case "/v2/oci-apps/apps/notes/manifests/latest":
			w.Header().Set("Docker-Content-Digest", "sha256:"+other)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	target := agentClient{client: server.Client(), base: server.URL, token: "t"}
	existing := map[string]string{"apps/notes/manifests/sha256:" + same: same}
	for _, c := range []struct{ path, sha, action, present string }{
		{"v2/apps/notes/manifests/1.0", same, "skip", ""},
		{"v2/apps/notes/manifests/latest", same, "conflict", other},
		{"v2/apps/notes/manifests/2.0", same, "copy", ""},
		{"v2/apps/notes/manifests/sha256:" + same, same, "skip", ""},
		{"v2/apps/notes/manifests/sha256:" + other, other, "copy", ""},
		{"v2/apps/notes/manifests/sha256:" + other, same, "unsupported", ""},
		{"v2/-/blobs/sha256:" + other, other, "referenced", ""},
	} {
		a := migrationAction{Target: "oci-apps", Path: c.path, SHA256: c.sha}
		if got := dockerAction(context.Background(), target, &a, existing); got != c.action || a.Present != c.present {
			t.Errorf("%s: %s present %q", c.path, got, a.Present)
		}
	}
}
