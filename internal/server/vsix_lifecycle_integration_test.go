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

func TestVSIXRepositoryLifecycle(t *testing.T) {
	const tenant, repo = "vsix-life", "extensions"
	const base = "/vscode/" + repo + "/"
	f := newReclaimProcesses(t, tenant)
	files, manifests, old := vsixFixtures(t)
	exerciseHostedLifecycle(f, tenant, store.VSIXFormat, repo, files, old, old[:1], func(stage string, visible bool, reader string) {
		t.Helper()
		var search struct{ Items []store.Artifact }
		code, raw := f.request("GET", "/api/v1/search?format="+store.VSIXFormat+"&package=cratectl.helpers&version=1.9.0", "", nil)
		if code != 0 || json.Unmarshal(raw, &search) != nil || len(search.Items) != map[bool]int{true: 1, false: 0}[visible] || visible && (search.Items[0].Path != old[1] || search.Items[0].Digest != crypt.Digest(files[old[1]])) {
			t.Fatal(stage, "CLI search", code, len(search.Items))
		}
		code, raw = f.hosted("POST", base+vsix.QueryPath, []byte(extensionQuery))
		if code != 200 {
			t.Fatal(stage, "native discovery", code)
		}
		versions := parseGallery(t, raw, 1)[0].Versions
		if len(versions) != map[bool]int{true: 2, false: 1}[visible] || versions[0].Version != "1.10.0" || visible && versions[1].Version != "1.9.0" {
			t.Fatal(stage, "advertised versions")
		}
		for _, path := range old {
			c, _ := vsix.ParsePath(path)
			verifyVSIXLatest(t, f.ca, reader, f.url()+base, c.ID[len("cratectl."):], "1.10.0", files, manifests)
			root := base + "assets/" + c.ID + "/" + c.Version + "/" + crypt.Digest(files[path]) + "/"
			for asset, want := range map[string][]byte{vsix.ArchiveAsset: files[path], vsix.ManifestAsset: manifests[path]} {
				code, body := f.hosted("GET", root+asset, nil)
				if visible && (code != 200 || !bytes.Equal(body, want)) || !visible && code != 404 {
					t.Fatal(stage, c, asset, code)
				}
			}
		}
	})
}

func TestVSIXReleasePromotion(t *testing.T) {
	f, done := newReleaseFixtureWith(t, "vsix-stage", store.VSIXFormat, "builds", "approved", true)
	defer done()
	files, _, old := vsixFixtures(t)
	publish := func(repo, path string, data []byte) {
		t.Helper()
		if w := galleryRequest(f.p.s, f.builder, "PUT", "/vscode/"+repo+"/"+path, data); w.Code != 201 {
			t.Fatal("publish", repo, path, w.Code)
		}
	}
	for path, data := range files {
		publish("builds", path, data)
	}
	if len(f.release("extension-set", "1", old...).Manifest) != 2 {
		t.Fatal("release members")
	}
	const base = "/vscode/approved/"
	check := func(expected int) {
		t.Helper()
		w := galleryRequest(f.p.s, f.reader, "POST", base+vsix.QueryPath, []byte(extensionQuery))
		if w.Code != 200 {
			t.Fatal("query", w.Code)
		}
		rows := parseGallery(t, w.Body.Bytes(), expected)
		if expected != 0 && (len(rows[0].Versions) != 1 || rows[0].Versions[0].Version != "1.9.0") {
			t.Fatal("promoted versions")
		}
	}
	check(0)
	f.promote("extension-set", "1")
	check(1)
	for _, path := range old {
		if w := galleryRequest(f.p.s, f.reader, "GET", base+path, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), files[path]) {
			t.Fatal("stage bytes", path, w.Code)
		}
	}
	const dep = "extensions/cratectl.base/1.10.0.vsix"
	const app = "extensions/cratectl.helpers/1.10.0.vsix"
	conflict, _ := localVSIX(t, "helpers", "1.10.0", "different build")
	publish("approved", app, conflict)
	f.release("extension-set", "2", dep, app)
	const release = "/api/v1/releases/extension-set/2"
	if code, _ := f.call(f.qa, "POST", release+"/approvals", `{"stage":"prod","decision":"approve","reason":"checked"}`); code != 200 {
		t.Fatal("approval", code)
	}
	if code, _ := f.call(f.builder, "POST", release+"/promote", `{"stage":"prod"}`); code != 409 {
		t.Fatal("promoted conflicting VSIX", code)
	}
	if w := galleryRequest(f.p.s, f.reader, "GET", base+dep, nil); w.Code != 404 {
		t.Fatal("partial promotion", w.Code)
	}
	if w := galleryRequest(f.p.s, f.reader, "GET", base+app, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), conflict) {
		t.Fatal("replaced existing version", w.Code)
	}
}
