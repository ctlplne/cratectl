//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/agentplugins"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

func pluginArchive(t *testing.T, name, version, description string) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	m, err := json.Marshal(map[string]string{"name": name, "version": version, "description": description})
	if err != nil {
		t.Fatal(err)
	}
	f, err := z.Create(".claude-plugin/plugin.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(m); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readMarket(t *testing.T, data []byte, expected int) []marketplacePlugin {
	t.Helper()
	var m pluginMarket
	if err := json.Unmarshal(data, &m); err != nil || m.Name == "" || m.Owner.Name == "" || m.Plugins == nil || len(m.Plugins) != expected {
		t.Fatal("marketplace", err, len(m.Plugins), expected)
	}
	return m.Plugins
}

func TestAgentPluginPublicationAndVisibility(t *testing.T) {
	s, d, _, admin := schemaServer(t)
	s.PublicURL = "https://registry.example"
	repo := store.Repository{Name: "team", Format: store.AgentPluginsFormat, Access: "restricted", RequireReview: true}
	mavenRepositories(t, s, admin, repo)
	const base = "/artifactory/team/"
	const index = base + "marketplace.json"
	const alias = "/artifactory/api/agentplugins/team/claude-marketplace.json"
	const folder = "/artifactory/api/storage/team/notes"
	const path = "notes/1.10.0/notes-1.10.0.zip"
	const prior = "notes/1.9.0/notes-1.9.0.zip"
	const upload = base + path
	lookup := []byte(`items.find({"repo":"team","path":"notes/1.10.0","name":"notes-1.10.0.zip"}).include("repo", "path", "name", "sha256")`)
	raw := pluginArchive(t, "notes", "1.10.0", "current")
	other := pluginArchive(t, "notes", "1.10.0", "foreign")
	old := pluginArchive(t, "notes", "1.9.0", "prior")
	digest := crypt.Digest(raw)
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "consumer", "reader")
	writer := galleryToken(t, d.OwnerDSN, admin.Tenant, "publisher", "writer")
	second := galleryToken(t, d.OwnerDSN, "plugin-other", "administrator", "admin")
	foreign, err := s.DB.Authenticate(t.Context(), second)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, foreign, repo)
	check := func(want int, token, method, url string, body []byte, h ...string) *httptest.ResponseRecorder {
		t.Helper()
		w := galleryRequest(s, token, method, url, body, h...)
		if w.Code != want {
			t.Fatal(method, url, w.Code, "want", want)
		}
		return w
	}
	for _, url := range []string{index, alias, folder, upload, pluginVersionEndpoint} {
		check(401, "", "GET", url, nil)
	}
	check(401, "", "POST", pluginQueryEndpoint, lookup)
	check(403, reader, "POST", pluginQueryEndpoint, lookup)
	check(403, reader, "GET", alias, nil)
	check(403, writer, "PUT", upload, raw)
	galleryGrant(t, s, admin, "team", "consumer", true, false)
	galleryGrant(t, s, admin, "team", "publisher", true, true)
	check(403, reader, "PUT", upload, raw)
	check(400, writer, "PUT", upload, old)
	check(400, writer, "PUT", upload, []byte("invalid"))
	check(400, writer, "PUT", upload, raw, "Idempotency-Key", "short")
	check(400, writer, "PUT", upload, raw, "X-Checksum-Sha256", crypt.Digest(other))
	for range 2 {
		w := check(201, writer, "PUT", upload, raw, "Idempotency-Key", "publish-notes", "X-Checksum-Sha256", digest)
		if w.Header().Get("X-Checksum-Sha256") != digest {
			t.Fatal("upload digest")
		}
	}
	check(409, writer, "PUT", upload, other, "Idempotency-Key", "publish-notes")
	check(409, writer, "PUT", upload, other)
	check(201, second, "PUT", upload, other)
	galleryDecide(t, s, foreign, "team", path, other, "allowed")
	if !bytes.Equal(check(200, second, "GET", upload, nil).Body.Bytes(), other) {
		t.Fatal("tenant isolation")
	}
	readMarket(t, check(200, reader, "GET", index, nil).Body.Bytes(), 0)
	check(403, reader, "GET", upload, nil)
	check(404, reader, "GET", folder, nil)
	check(403, reader, "GET", folder+"/1.10.0", nil)
	check(403, reader, "POST", pluginQueryEndpoint, lookup)
	check(201, writer, "PUT", base+prior, old)
	galleryDecide(t, s, admin, "team", prior, old, "allowed")
	galleryDecide(t, s, admin, "team", path, raw, "allowed")
	s.PublicURL = "http://registry.example"
	check(503, reader, "GET", index, nil)
	s.PublicURL = "https://registry.example"
	w := check(200, reader, "GET", index, nil)
	if !bytes.Equal(check(200, reader, "GET", alias, nil).Body.Bytes(), w.Body.Bytes()) {
		t.Fatal("different alias")
	}
	item := readMarket(t, w.Body.Bytes(), 1)[0]
	file := upload + "?sha256=" + digest
	if item.Version != "1.10.0" || item.Source.Type != "url" || item.Source.URL != s.PublicURL+file || item.Description != "current" {
		t.Fatal("binding", item)
	}
	if !bytes.Equal(check(200, reader, "GET", file, nil).Body.Bytes(), raw) || !bytes.Equal(check(206, reader, "GET", file, nil, "Range", "bytes=1-9").Body.Bytes(), raw[1:10]) {
		t.Fatal("download bytes")
	}
	check(409, reader, "GET", upload+"?sha256="+crypt.Digest(other), nil)
	check(404, reader, "GET", file+"&extra=1", nil)
	check(404, reader, "GET", "/artifactory/api/agentplugins/team/"+path, nil)
	readMarket(t, check(200, reader, "GET", base+"codex-marketplace.json", nil).Body.Bytes(), 0)
	if !strings.Contains(check(200, reader, "POST", pluginQueryEndpoint, lookup).Body.String(), digest) {
		t.Fatal("query digest")
	}
	check(400, reader, "POST", pluginQueryEndpoint, []byte("items.find({})"))
	check(400, reader, "POST", pluginQueryEndpoint, bytes.Repeat([]byte{'x'}, 2049))
	tag := w.Header().Get("ETag")
	check(304, reader, "GET", index, nil, "If-None-Match", tag)
	limit, budget := s.NativeVersionLimit, s.NativeMetadataBytes
	s.NativeVersionLimit = 1
	check(503, reader, "GET", index, nil)
	s.NativeVersionLimit, s.NativeMetadataBytes = limit, 16
	check(503, reader, "GET", folder, nil)
	s.NativeMetadataBytes = budget
	galleryDecide(t, s, admin, "team", path, raw, "denied")
	check(403, reader, "GET", file, nil)
	check(403, reader, "POST", pluginQueryEndpoint, lookup)
	if readMarket(t, check(200, reader, "GET", index, nil, "If-None-Match", tag).Body.Bytes(), 1)[0].Version != "1.9.0" {
		t.Fatal("hidden version")
	}
	if strings.Contains(check(200, reader, "GET", folder, nil).Body.String(), "1.10.0") {
		t.Fatal("hidden folder child")
	}
	if err := store.Revoke(t.Context(), d.OwnerDSN, reader); err != nil {
		t.Fatal(err)
	}
	check(401, reader, "GET", alias, nil)
	check(401, reader, "GET", base+prior, nil)
	check(401, reader, "POST", pluginQueryEndpoint, lookup)
}

// The addresses behind the client's search and list commands show each reader
// the newest release that it may download, in the repositories that it may read.
func TestAgentPluginSearchFollowsPolicyAndGrants(t *testing.T) {
	s, d, owner, admin := schemaServer(t)
	s.PublicURL = "https://registry.example"
	mavenRepositories(t, s, admin,
		store.Repository{Name: "team", Format: store.AgentPluginsFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "shared", Format: store.AgentPluginsFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "agent-plugins-notes", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "every", Format: store.AgentPluginsFormat, Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{"team", "shared"}}})
	for _, file := range [][3]string{{"team", "notes", "1.9.0"}, {"team", "notes", "1.10.0"}, {"team", "base", "1.0.0"}, {"shared", "notes", "3.0.0"}, {"shared", "field-notes", "0.1.0"}} {
		c := agentplugins.Coordinate{Name: file[1], Version: file[2]}
		if w := galleryRequest(s, owner, "PUT", "/artifactory/"+file[0]+"/"+c.Path(), pluginArchive(t, c.Name, c.Version, "about "+c.Name+" "+c.Version)); w.Code != 201 {
			t.Fatal(file, w.Code, w.Body.String())
		}
	}
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "searcher", "reader")
	stranger := galleryToken(t, d.OwnerDSN, admin.Tenant, "stranger", "reader")
	foreign := galleryToken(t, d.OwnerDSN, "plugin-other", "administrator", "admin")
	galleryGrant(t, s, admin, "team", "searcher", true, false)
	galleryGrant(t, s, admin, "every", "searcher", true, false)
	const storage = "/artifactory/api/storage/"
	search := func(token, query string) string {
		t.Helper()
		w := galleryRequest(s, token, "GET", pluginSearchEndpoint+"?"+query, nil)
		if w.Code != 200 {
			t.Fatal(query, w.Code, w.Body.String())
		}
		var found struct{ Results []struct{ URI string } }
		if err := json.Unmarshal(w.Body.Bytes(), &found); err != nil || found.Results == nil {
			t.Fatal(query, err, w.Body.String())
		}
		names := []string{}
		for _, r := range found.Results {
			path, ok := strings.CutPrefix(r.URI, s.PublicURL+storage)
			if !ok {
				t.Fatal(r.URI)
			}
			names = append(names, path)
		}
		return strings.Join(names, " ")
	}
	const newest, older, shared = "team/notes/1.10.0/notes-1.10.0.zip", "team/notes/1.9.0/notes-1.9.0.zip", "shared/notes/3.0.0/notes-3.0.0.zip"
	for query, want := range map[string]string{
		"agentplugins.name=%2Anotes%2A&repos=team":                         newest,
		"agentplugins.name=notes&repos=shared,team":                        shared + " " + newest,
		"agentplugins.name=%2Anotes%2A":                                    "every/field-notes/0.1.0/field-notes-0.1.0.zip every/notes/1.10.0/notes-1.10.0.zip shared/field-notes/0.1.0/field-notes-0.1.0.zip " + shared + " " + newest,
		"agentplugins.name=%2A&repos=team":                                 "team/base/1.0.0/base-1.0.0.zip " + newest,
		"agentplugins.name=n%3Ftes&repos=team":                             "",
		"agentplugins.name=%5Bn%5Dotes&repos=team":                         "",
		"agentplugins.name=note&repos=team":                                "",
		"agentplugins.name=" + strings.Repeat("%2A", 130) + "x&repos=team": "",
	} {
		if len(query) > 300 {
			if w := galleryRequest(s, reader, "GET", pluginSearchEndpoint+"?"+query, nil); w.Code != 400 {
				t.Error("a long pattern", w.Code)
			}
			continue
		}
		if got := search(reader, query); got != want {
			t.Errorf("%s: got %s, want %s", query, got, want)
		}
	}
	// Without a grant a repository is neither searched nor listed.
	if got := search(stranger, "agentplugins.name=%2Anotes%2A"); got != "shared/field-notes/0.1.0/field-notes-0.1.0.zip "+shared {
		t.Error("a stranger found", got)
	}
	if got := search(foreign, "agentplugins.name=%2A"); got != "" {
		t.Error("another tenant found", got)
	}
	for query, want := range map[string]int{"agentplugins.name=notes&repos=team": 403, "agentplugins.name=notes&repos=agent-plugins-notes": 404, "agentplugins.name=notes&repos=absent": 404,
		"": 400, "agentplugins.name=": 400, "agentplugins.name=a&agentplugins.name=b": 400, "agentplugins.name=a&extra=1": 400, "agentplugins.version=1": 400, "agentplugins.name=a&repos=../x": 400,
		"agentplugins.name=a&repos=" + strings.Repeat("shared,", 50) + "shared": 400} {
		if w := galleryRequest(s, stranger, "GET", pluginSearchEndpoint+"?"+query, nil); w.Code != want {
			t.Error(query, w.Code, "want", want)
		}
	}
	folder := func(token string, want int, repo string) string {
		t.Helper()
		w := galleryRequest(s, token, "GET", storage+repo, nil)
		if w.Code != want {
			t.Fatal("list", repo, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if got := folder(reader, 200, "team"); !strings.Contains(got, `{"uri":"/base","folder":true},{"uri":"/notes","folder":true}`) {
		t.Error("the plugins of a repository", got)
	}
	folder(stranger, 403, "team")
	properties := func(token, path string, want int) string {
		t.Helper()
		w := galleryRequest(s, token, "GET", storage+path+"?properties", nil)
		if w.Code != want {
			t.Fatal("properties", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if got := properties(reader, newest, 200); !strings.Contains(got, `"agentplugins.description":["about notes 1.10.0"]`) || !strings.Contains(got, `"agentplugins.version":["1.10.0"]`) {
		t.Error("the properties of a release", got)
	}
	properties(stranger, newest, 403)
	properties(reader, "team/notes/9.0.0/notes-9.0.0.zip", 404)

	galleryDecide(t, s, admin, "team", strings.TrimPrefix(newest, "team/"), pluginArchive(t, "notes", "1.10.0", "about notes 1.10.0"), "denied")
	if got := search(reader, "agentplugins.name=notes&repos=team"); got != older {
		t.Error("after a denial", got)
	}
	properties(reader, newest, 404)
	budget := s.NativeMetadataBytes
	s.NativeMetadataBytes = 16
	if w := galleryRequest(s, reader, "GET", pluginSearchEndpoint+"?agentplugins.name=notes", nil); w.Code != 503 {
		t.Error("a search over its budget", w.Code)
	}
	s.NativeMetadataBytes = budget
	for n := range pluginSearchRepositories {
		mavenRepositories(t, s, admin, store.Repository{Name: fmt.Sprint("many-", n), Format: store.AgentPluginsFormat, Mode: "hosted", Access: "tenant"})
	}
	if w := galleryRequest(s, reader, "GET", pluginSearchEndpoint+"?agentplugins.name=notes", nil); w.Code != 503 {
		t.Error("a search over too many repositories", w.Code)
	}
	if got := search(reader, "agentplugins.name=notes&repos=shared"); got != shared {
		t.Error("a search in a named repository beside many", got)
	}
}

func pluginFixtures(t *testing.T) (map[string][]byte, []string) {
	t.Helper()
	files := map[string][]byte{}
	var old []string
	for _, v := range []string{"1.9.0", "1.10.0"} {
		for _, name := range []string{"base", "notes"} {
			c := agentplugins.Coordinate{Name: name, Version: v}
			files[c.Path()] = pluginArchive(t, name, v, name+" "+v)
			if v == "1.9.0" {
				old = append(old, c.Path())
			}
		}
	}
	return files, old
}

func TestAgentPluginConcurrentPublication(t *testing.T) {
	s, _, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	mavenRepositories(t, s, admin, store.Repository{Name: "editors", Format: store.AgentPluginsFormat})
	const base = "/artifactory/editors/"
	const path = "notes/1.2.0/notes-1.2.0.zip"
	first := pluginArchive(t, "notes", "1.2.0", "first")
	second := pluginArchive(t, "notes", "1.2.0", "second")
	type result struct {
		data   []byte
		status int
	}
	done := make(chan result, 6)
	start := make(chan struct{})
	for n := range 6 {
		data := [][]byte{first, second}[n%2]
		go func() {
			<-start
			w := galleryRequest(s, token, "PUT", base+path, data, "Idempotency-Key", "notes-1.2.0")
			done <- result{data, w.Code}
		}()
	}
	close(start)
	var responses []result
	for range 6 {
		responses = append(responses, <-done)
	}
	current := galleryRequest(s, token, "GET", base+path, nil)
	if current.Code != 200 {
		t.Fatal("download", current.Code)
	}
	winners := 0
	for _, r := range responses {
		if bytes.Equal(r.data, current.Body.Bytes()) {
			if r.status != 201 {
				t.Fatal("publication replay", r.status)
			}
			winners++
		} else if r.status != 409 {
			t.Fatal("conflicting publication", r.status)
		}
	}
	events, err := s.DB.Events(t.Context(), admin, 0)
	count := 0
	for _, e := range events {
		if strings.Contains(e.Payload, "agent.plugin.published") {
			count++
		}
	}
	if winners != 3 || err != nil || count != 1 {
		t.Fatal("successful publications and events", winners, count, err)
	}
	query := galleryRequest(s, token, "GET", base+"marketplace.json", nil)
	item := readMarket(t, query.Body.Bytes(), 1)[0]
	if !strings.HasSuffix(item.Source.URL, "?sha256="+crypt.Digest(current.Body.Bytes())) {
		t.Fatal("advertised wrong digest")
	}
}

func TestAgentPluginGroupOwnerAndPins(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	members := []string{"first", "second"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "first", Format: store.AgentPluginsFormat, Access: "restricted"},
		store.Repository{Name: "second", Format: store.AgentPluginsFormat, Access: "restricted"},
		store.Repository{Name: "team", Mode: "group", Format: store.AgentPluginsFormat, Access: "restricted", RequireReview: true, Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "pinned", Mode: "group", Format: store.AgentPluginsFormat, Access: "restricted", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"notes/": "second"}}})
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "consumer", "reader")
	for _, name := range []string{"team", "first", "pinned"} {
		galleryGrant(t, s, admin, name, "consumer", true, false)
	}
	const path = "notes/1.2.0/notes-1.2.0.zip"
	get := func(want int, method, url string, body []byte) []byte {
		t.Helper()
		w := galleryRequest(s, reader, method, url, body)
		if w.Code != want {
			t.Fatal(url, w.Code, "want", want)
		}
		return w.Body.Bytes()
	}
	publish := func(name string, raw []byte) {
		t.Helper()
		if w := galleryRequest(s, token, "PUT", "/artifactory/"+name+"/"+path, raw); w.Code != 201 {
			t.Fatal("upload", w.Code)
		}
	}
	first := pluginArchive(t, "notes", "1.2.0", "first source")
	second := pluginArchive(t, "notes", "1.2.0", "second source")
	publish("second", second)
	const query = "/artifactory/team/" + "marketplace.json"

	get(403, "GET", query, nil)
	galleryGrant(t, s, admin, "second", "consumer", true, false)
	readMarket(t, get(200, "GET", query, nil), 0)
	galleryDecide(t, s, admin, "second", path, second, "allowed")
	selectFile := func(query string) string {
		t.Helper()
		item := readMarket(t, get(200, "GET", query, nil), 1)[0]
		return strings.TrimPrefix(item.Source.URL, s.PublicURL)
	}
	old := selectFile(query)
	if !bytes.Equal(get(200, "GET", old, nil), second) {
		t.Fatal("second owner")
	}
	publish("first", first)
	readMarket(t, get(200, "GET", query, nil), 0)
	get(403, "GET", old, nil)
	galleryDecide(t, s, admin, "first", path, first, "allowed")
	get(409, "GET", old, nil)
	current := selectFile(query)
	if !bytes.Equal(get(200, "GET", current, nil), first) {
		t.Fatal("wrong new owner")
	}
	galleryDecide(t, s, admin, "first", path, first, "denied")
	get(403, "GET", current, nil)
	readMarket(t, get(200, "GET", query, nil), 0)
	pinned := selectFile("/artifactory/pinned/" + "marketplace.json")
	if !bytes.Equal(get(200, "GET", pinned, nil), second) {
		t.Fatal("wrong pinned owner")
	}
	galleryGrant(t, s, admin, "second", "consumer", false, false)
	get(403, "GET", pinned, nil)
}
