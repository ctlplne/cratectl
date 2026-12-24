//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func TestAgentPluginRepositoryLifecycle(t *testing.T) {
	const tenant, repo = "plugins-life", "plugins"
	const base = "/artifactory/" + repo + "/"
	f := newReclaimProcesses(t, tenant)
	files, old := pluginFixtures(t)
	exerciseHostedLifecycle(f, tenant, store.AgentPluginsFormat, repo, files, old, old[:1], func(stage string, visible bool, reader string) {
		t.Helper()
		var search struct{ Items []store.Artifact }
		code, raw := f.request("GET", "/api/v1/search?format="+store.AgentPluginsFormat+"&package=notes&version=1.9.0", "", nil)
		if code != 0 || json.Unmarshal(raw, &search) != nil || len(search.Items) != map[bool]int{true: 1, false: 0}[visible] || visible && (search.Items[0].Path != old[1] || search.Items[0].Digest != crypt.Digest(files[old[1]])) {
			t.Fatal(stage, "CLI search", code, len(search.Items))
		}
		verifyAgentMarket(t, f.ca, reader, f.url()+base, "1.10.0", files)
		for _, name := range []string{"base", "notes"} {
			code, raw = f.hosted("GET", "/artifactory/api/storage/"+repo+"/"+name, nil)
			var folder pluginFolder
			if code != 200 || json.Unmarshal(raw, &folder) != nil || len(folder.Children) != map[bool]int{true: 2, false: 1}[visible] || !bytes.Contains(raw, []byte("/1.10.0")) || bytes.Contains(raw, []byte("/1.9.0")) != visible {
				t.Fatal(stage, "version folders", name, code)
			}
		}
		for _, path := range old {
			code, data := f.hosted("GET", base+path+"?sha256="+crypt.Digest(files[path]), nil)
			if visible && (code != 200 || !bytes.Equal(data, files[path])) || !visible && code != 404 {
				t.Fatal(stage, path, code)
			}
		}
	})
}

func TestAgentPluginReleasePromotion(t *testing.T) {
	f, done := newReleaseFixtureWith(t, "plugin-stage", store.AgentPluginsFormat, "builds", "approved", true)
	defer done()
	files, old := pluginFixtures(t)
	publish := func(repo, path string, data []byte) {
		t.Helper()
		if w := galleryRequest(f.p.s, f.builder, "PUT", "/artifactory/"+repo+"/"+path, data); w.Code != 201 {
			t.Fatal("publish", repo, path, w.Code)
		}
	}
	for path, data := range files {
		publish("builds", path, data)
	}
	if len(f.release("plugin-set", "1", old...).Manifest) != 2 {
		t.Fatal("release members")
	}
	const base = "/artifactory/approved/"
	check := func(expected int) {
		t.Helper()
		w := galleryRequest(f.p.s, f.reader, "GET", base+"marketplace.json", nil)
		if w.Code != 200 {
			t.Fatal("query", w.Code)
		}
		for _, item := range readMarket(t, w.Body.Bytes(), expected) {
			if item.Version != "1.9.0" {
				t.Fatal("promoted wrong version")
			}
		}
	}
	check(0)
	f.promote("plugin-set", "1")
	check(2)
	for _, path := range old {
		if w := galleryRequest(f.p.s, f.reader, "GET", base+path, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), files[path]) {
			t.Fatal("stage bytes", path, w.Code)
		}
	}
	const dep = "base/1.10.0/base-1.10.0.zip"
	const app = "notes/1.10.0/notes-1.10.0.zip"
	conflict := pluginArchive(t, "notes", "1.10.0", "different build")
	publish("approved", app, conflict)
	f.release("plugin-set", "2", dep, app)
	const release = "/api/v1/releases/plugin-set/2"
	if code, _ := f.call(f.qa, "POST", release+"/approvals", `{"stage":"prod","decision":"approve","reason":"checked"}`); code != 200 {
		t.Fatal("approval", code)
	}
	if code, _ := f.call(f.builder, "POST", release+"/promote", `{"stage":"prod"}`); code != 409 {
		t.Fatal("promoted conflicting AgentPlugin", code)
	}
	if w := galleryRequest(f.p.s, f.reader, "GET", base+dep, nil); w.Code != 404 {
		t.Fatal("partial promotion", w.Code)
	}
	if w := galleryRequest(f.p.s, f.reader, "GET", base+app, nil); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), conflict) {
		t.Fatal("replaced existing version", w.Code)
	}
}
