//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/vsix"
)

func vsixMirror(t *testing.T, p *replicationPair, repo string, review bool) {
	t.Helper()
	const origin = "/vscode/private/"
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "origin-reader", "reader")
	galleryGrant(t, p.s, p.source, "private", "origin-reader", true, false)
	p.rs.UpstreamCredentials[p.replica.Tenant+"/gallery"] = UpstreamCredential{Value: reader, AllowedURL: p.base + origin}
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: repo, Access: "restricted", Mode: "proxy", Format: store.VSIXFormat, RequireReview: review, Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + origin, Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "gallery"},
		Cache:    store.CacheSettings{FreshSeconds: 120, NegativeSeconds: 60, StaleSeconds: 600}}})
}

func TestVSIXPrivateGalleryProxy(t *testing.T) {
	p, done := newReplicationPairOn(t, "vsix-mirror", true, true)
	defer done()
	const origin = "/vscode/private/"
	const mirror = "/vscode/remote/"
	const query = mirror + vsix.QueryPath
	const newest = "extensions/cratectl.helpers/1.10.0.vsix"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "private", Format: store.VSIXFormat, Access: "restricted"})
	vsixMirror(t, p, "remote", false)
	files, manifests, _ := vsixFixtures(t)
	for path, b := range files {
		if w := galleryRequest(p.s, p.sourceOwner, "PUT", origin+path, b); w.Code != 201 {
			t.Fatal("origin", path, w.Code)
		}
	}
	var queries, filesRead, conditional, bad atomic.Int32
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer "+p.rs.UpstreamCredentials[p.replica.Tenant+"/gallery"].Value || r.URL.RawQuery != "" {
			bad.Add(1)
			w.WriteHeader(403)
			return true
		}
		switch {
		case r.Method == "POST" && r.URL.Path == origin+vsix.QueryPath:
			queries.Add(1)
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, origin+"assets/") && strings.HasSuffix(r.URL.Path, "/"+vsix.ArchiveAsset):
			filesRead.Add(1)
			if r.Header.Get("If-None-Match") != "" {
				conditional.Add(1)
			}
		default:
			bad.Add(1)
			w.WriteHeader(400)
			return true
		}
		return false
	}
	p.intercept.Store(&watch)
	read := func(code int, path string, body []byte) []byte {
		t.Helper()
		method := "GET"
		if body != nil {
			method = "POST"
		}
		w := galleryRequest(p.rs, p.replicaReader, method, path, body)
		if w.Code != code {
			t.Fatal(path, w.Code, "want", code)
		}
		return w.Body.Bytes()
	}
	q := []byte(extensionQuery)
	read(403, query, q)
	if queries.Load() != 0 {
		t.Fatal("ungranted catalog read")
	}
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", true, false)
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", mirror+newest, files[newest]); w.Code != 405 {
		t.Fatal("proxy accepted publication", w.Code)
	}
	check := func(version string, count int) string {
		t.Helper()
		raw := read(200, query, q)
		if bytes.Contains(raw, []byte(p.base)) {
			t.Fatal("upstream URL in query")
		}
		versions := parseGallery(t, raw, 1)[0].Versions
		if len(versions) != count || versions[0].Version != version {
			t.Fatal("unexpected versions", len(versions))
		}
		return strings.TrimPrefix(versions[0].AssetURI, p.rbase) + "/"
	}
	root := check("1.10.0", 2)
	if filesRead.Load() != 0 {
		t.Fatal("eager fetch")
	}
	read(409, strings.Replace(root, crypt.Digest(files[newest]), strings.Repeat("0", 64), 1)+vsix.ArchiveAsset, nil)
	if filesRead.Load() != 0 {
		t.Fatal("wrong pin filled")
	}
	for _, name := range []string{"helpers", "base"} {
		verifyVSIXLatest(t, p.caFile, p.replicaReader, p.rbase+mirror, name, "1.10.0", files, manifests)
	}
	if !bytes.Equal(read(200, root+vsix.ArchiveAsset+"?redirect=true&install=true", nil), files[newest]) || conditional.Load() == 0 || bad.Load() != 0 {
		t.Fatal("bytes, credential or conditional refresh", conditional.Load(), bad.Load())
	}
	galleryDecide(t, p.rs, p.replica, "remote", newest, files[newest], "denied")
	check("1.9.0", 1)
	read(403, root+vsix.ManifestAsset, nil)
	read(403, root+vsix.ArchiveAsset, nil)
	galleryDecide(t, p.rs, p.replica, "remote", newest, files[newest], "allowed")
	p.deny("private", newest, crypt.Digest(files[newest]))
	read(404, root+vsix.ArchiveAsset, nil)
	check("1.9.0", 1)
	galleryDecide(t, p.s, p.source, "private", newest, files[newest], "allowed")
	check("1.10.0", 2)
	galleryGrant(t, p.rs, p.replica, "remote", "replica-consumer", false, false)
	before := queries.Load()
	read(403, root+vsix.ArchiveAsset, nil)
	if before != queries.Load() {
		t.Fatal("revoked caller reached origin")
	}
}
