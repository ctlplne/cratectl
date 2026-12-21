//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

func galleryRequest(s *Server, token, method, path string, data []byte, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for n := 0; n < len(headers); n += 2 {
		r.Header.Set(headers[n], headers[n+1])
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func galleryGrant(t *testing.T, s *Server, admin store.Identity, repo, actor string, read, write bool) {
	t.Helper()
	ctx := t.Context()
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_grants(tenant,repository,actor,can_read,can_write) VALUES($1,$2,$3,$4,$5) ON CONFLICT(tenant,repository,actor) DO UPDATE SET can_read=$4,can_write=$5`, admin.Tenant, repo, actor, read, write)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func galleryToken(t *testing.T, dsn, tenant, actor, role string) string {
	t.Helper()
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(t.Context(), dsn, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return token
}

func galleryDecide(t *testing.T, s *Server, admin store.Identity, repo, path string, data []byte, decision string) {
	t.Helper()
	ctx := t.Context()
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, path, crypt.Digest(data), decision)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestJetBrainsPublicationAndDiscovery(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	repo := store.Repository{Name: "private", Format: "jetbrains", Access: "restricted", RequireReview: true}
	mavenRepositories(t, s, admin, repo)
	const base = "/jetbrains/private/"
	const index = base + "updatePlugins.xml"
	const path = "plugins/dev.app/2.jar"
	const upload = base + path
	data := jetBrainsFixture(t, "dev.app", "2", "241", "241.*", "", false)
	changed := jetBrainsFixture(t, "dev.app", "2", "243", "", "", false)
	bundle := jetBrainsFixture(t, "dev.app", "2", "241", "241.*", "", true)
	digest := crypt.Digest(data)
	pinned := upload + "?sha256=" + digest
	writer := galleryToken(t, d.OwnerDSN, admin.Tenant, "publisher", "writer")
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "gateway", "reader")
	other := galleryToken(t, d.OwnerDSN, "plugins-other", "operator", "admin")
	otherAdmin, err := s.DB.Authenticate(t.Context(), other)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, otherAdmin, repo)
	check := func(want int, credential, method, uri string, body []byte, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		w := galleryRequest(s, credential, method, uri, body, headers...)
		if w.Code != want {
			t.Fatal(method, uri, "status", w.Code, "want", want)
		}
		return w
	}
	check(403, writer, "PUT", upload, data)
	galleryGrant(t, s, admin, "private", "publisher", true, true)
	check(400, writer, "PUT", upload, []byte("malformed"))
	check(400, writer, "PUT", base+"plugins/dev.app/1.jar", data)
	check(400, writer, "PUT", upload, data, "Idempotency-Key", "short")
	check(400, writer, "PUT", pinned, data)
	for n := 0; n < 2; n++ {
		if check(201, writer, "PUT", upload, data, "Idempotency-Key", "publish-one").Header().Get("X-Checksum-Sha256") != digest {
			t.Fatal("receipt digest")
		}
	}
	events, err := s.DB.Events(t.Context(), admin, 0)
	published := 0
	for _, event := range events {
		if strings.Contains(event.Payload, "jetbrains.plugin.published") {
			published++
		}
	}
	if err != nil || published != 1 {
		t.Fatal("publication event count", published, err)
	}
	check(409, writer, "PUT", upload, changed, "Idempotency-Key", "publish-one")
	check(409, writer, "PUT", upload, changed)
	check(409, writer, "PUT", base+"plugins/dev.app/2.zip", bundle)
	galleryGrant(t, s, admin, "private", "publisher", true, false)
	check(403, writer, "PUT", upload, data, "Idempotency-Key", "publish-one")
	check(403, reader, "GET", index, nil)
	galleryGrant(t, s, admin, "private", "gateway", true, false)
	check(403, reader, "PUT", upload, data)
	check(404, reader, "GET", index, nil)
	check(403, reader, "GET", pinned, nil)
	identity, err := s.DB.Authenticate(t.Context(), reader)
	if err != nil {
		t.Fatal(err)
	}
	search := func(want int) {
		t.Helper()
		rows, next, err := s.DB.SearchPackages(t.Context(), identity, "dev.app", "2", "jetbrains", "", "", "", 5)
		if err != nil || len(rows) != want || next != "" || want == 1 && (rows[0].Path != path || rows[0].Digest != digest) {
			t.Fatal("search", len(rows), next, err)
		}
	}
	search(0)
	galleryDecide(t, s, admin, "private", path, data, "allowed")
	search(1)
	for _, uri := range []string{index, pinned} {
		check(401, "", "GET", uri, nil, "X-Forwarded-User", "operator", "X-Real-IP", "127.0.0.1")
		check(404, other, "GET", uri, nil)
		w := check(200, reader, "GET", uri, nil, "X-Forwarded-Host", "rewrite.invalid")
		if uri == pinned && w.Header().Get("Content-Disposition") != `attachment; filename="dev.app-2.jar"` {
			t.Fatal("missing native installer filename")
		}
		if w.Header().Get("Cache-Control") != "private, no-cache" || w.Header().Get("ETag") == "" {
			t.Fatal("private cache policy", uri)
		}
		check(304, reader, "GET", uri, nil, "If-None-Match", w.Header().Get("ETag"))
		if check(200, reader, "HEAD", uri, nil).Body.Len() != 0 {
			t.Fatal("HEAD body", uri)
		}
		if uri == index && (!strings.Contains(w.Body.String(), s.PublicURL+pinned) || strings.Contains(w.Body.String(), reader)) {
			t.Fatal("wrong authority or disclosed credential")
		}
	}
	if !bytes.Equal(check(206, reader, "GET", pinned, nil, "Range", "bytes=11-33").Body.Bytes(), data[11:34]) {
		t.Fatal("partial JAR")
	}
	check(416, reader, "GET", pinned, nil, "Range", "bytes=1000000-")
	check(409, reader, "GET", upload+"?sha256="+crypt.Digest(changed), nil)
	check(400, reader, "GET", pinned+"&sha256="+digest, nil)
	check(404, reader, "GET", index+"?build=240", nil)
	for _, q := range []string{"build=241&build=242", "build=IU-", "build=241.*", "build=", "build=%FF"} {
		check(400, reader, "GET", index+"?"+q, nil)
	}
	check(405, token, "PUT", index, data)
	budget := s.NativeMetadataBytes
	s.NativeMetadataBytes = 32
	check(503, reader, "GET", index, nil)
	s.NativeMetadataBytes = budget
	galleryDecide(t, s, admin, "private", path, data, "denied")
	search(0)
	check(404, reader, "GET", index, nil)
	check(403, reader, "GET", pinned, nil)
	check(201, other, "PUT", upload, changed)
	galleryDecide(t, s, otherAdmin, "private", path, changed, "allowed")
	if !bytes.Equal(check(200, other, "GET", upload, nil).Body.Bytes(), changed) {
		t.Fatal("tenant collision")
	}
	check(403, reader, "GET", upload, nil)
	galleryDecide(t, s, admin, "private", path, data, "allowed")
	if err := store.Revoke(t.Context(), d.OwnerDSN, reader); err != nil {
		t.Fatal(err)
	}
	check(401, reader, "GET", index, nil)
	check(401, reader, "GET", pinned, nil)
}

func TestJetBrainsGroupOwnershipAndReview(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	members := []string{"first", "second"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "first", Format: "jetbrains", Access: "restricted"},
		store.Repository{Name: "second", Format: "jetbrains", Access: "restricted"},
		store.Repository{Name: "shared", Format: "jetbrains", Access: "restricted", Mode: "group", RequireReview: true, Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "pinned", Format: "jetbrains", Mode: "group", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"dev.app/": "second"}}})
	const path = "plugins/dev.app/1.jar"
	const base = "/jetbrains/shared/"
	const index = base + "updatePlugins.xml"
	low := jetBrainsFixture(t, "dev.app", "1", "242", "", "", false)
	high := jetBrainsFixture(t, "dev.app", "1", "241", "241.*", "", false)
	newer := jetBrainsFixture(t, "dev.app", "2", "243", "", "", false)
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "gateway", "reader")
	publish := func(repo, p string, b []byte) {
		t.Helper()
		if w := galleryRequest(s, token, "PUT", "/jetbrains/"+repo+"/"+p, b); w.Code != 201 {
			t.Fatal(repo, p, w.Code)
		}
	}
	get := func(status int, uri string) *httptest.ResponseRecorder {
		t.Helper()
		w := galleryRequest(s, reader, "GET", uri, nil)
		if w.Code != status {
			t.Fatal(uri, w.Code, status)
		}
		return w
	}
	url := func(path string, data []byte) string { return base + path + "?sha256=" + crypt.Digest(data) }
	publish("second", path, low)
	for _, name := range []string{"shared", "second"} {
		galleryGrant(t, s, admin, name, "gateway", true, false)
	}
	get(403, index)
	galleryGrant(t, s, admin, "first", "gateway", true, false)
	get(404, index)
	get(403, url(path, low))
	galleryDecide(t, s, admin, "second", path, low, "allowed")
	if !strings.Contains(get(200, index).Body.String(), s.PublicURL+url(path, low)) {
		t.Fatal("lower source URL")
	}
	if !bytes.Equal(get(200, url(path, low)).Body.Bytes(), low) {
		t.Fatal("lower source bytes")
	}
	get(400, base+path)
	group, err := s.DB.Repository(t.Context(), admin, "shared")
	if err != nil {
		t.Fatal(err)
	}
	a, source, err := s.DB.JetBrainsArtifact(t.Context(), admin, group, path)
	if err != nil {
		t.Fatal(err)
	}
	held := resolvedArtifact{artifact: a, source: source, groups: []string{"shared"}, groupRevisions: map[string]int64{"shared": group.SourceRevision}}
	publish("first", path, high)
	if _, err := s.guardResolved(t.Context(), admin, held); err == nil {
		t.Fatal("stale group selection survived")
	}
	get(404, index)
	get(403, url(path, low))
	galleryDecide(t, s, admin, "first", path, high, "allowed")
	get(409, url(path, low))
	get(404, index+"?build=242")
	if !bytes.Equal(get(200, url(path, high)).Body.Bytes(), high) {
		t.Fatal("higher source bytes")
	}
	const next = "plugins/dev.app/2.jar"
	publish("second", next, newer)
	galleryDecide(t, s, admin, "second", next, newer, "allowed")
	get(404, url(next, newer))
	if !strings.Contains(get(200, index).Body.String(), s.PublicURL+url(path, high)) {
		t.Fatal("higher source lost")
	}
	if !strings.Contains(get(200, "/jetbrains/pinned/updatePlugins.xml").Body.String(), "/jetbrains/pinned/"+next+"?sha256="+crypt.Digest(newer)) {
		t.Fatal("namespace override")
	}
	s.NativeVersionLimit = 2
	get(503, index)
	s.NativeVersionLimit = 3
	get(200, index)
	galleryDecide(t, s, admin, "first", path, high, "denied")
	get(404, index)
	get(403, url(path, high))
	get(404, url(next, newer))
	galleryGrant(t, s, admin, "first", "gateway", false, false)
	get(403, index)
	get(403, url(path, high))
}

func TestJetBrainsConcurrentPublication(t *testing.T) {
	s, _, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	mavenRepositories(t, s, admin, store.Repository{Name: "plugins", Format: "jetbrains"})
	const base = "/jetbrains/plugins/plugins/dev.race/2"
	jar := jetBrainsFixture(t, "dev.race", "2", "241", "", "", false)
	zip := jetBrainsFixture(t, "dev.race", "2", "241", "", "", true)
	start := make(chan struct{})
	type result struct {
		ext  string
		code int
	}
	done := make(chan result, 2)
	for ext, b := range map[string][]byte{".jar": jar, ".zip": zip} {
		go func() {
			<-start
			w := galleryRequest(s, token, "PUT", base+ext, b)
			done <- result{ext, w.Code}
		}()
	}
	close(start)
	winner, other := <-done, <-done
	if winner.code != 201 {
		winner, other = other, winner
	}
	if winner.code != 201 || other.code != 409 {
		t.Fatal(winner, other)
	}
	if w := galleryRequest(s, token, "GET", base+other.ext, nil); w.Code != 404 {
		t.Fatal("conflicting bytes visible", w.Code)
	}
	if w := galleryRequest(s, token, "GET", "/jetbrains/plugins/updatePlugins.xml", nil); w.Code != 200 || !strings.Contains(w.Body.String(), base+winner.ext+"?sha256=") {
		t.Fatal("wrong winner", w.Code)
	}
}

func TestJetBrainsReleasePromotion(t *testing.T) {
	f, done := newReleaseFixtureWith(t, "gallery-stage", "jetbrains", "builds", "approved", true)
	defer done()
	const dep = "plugins/dev.base/1.jar"
	const app = "plugins/dev.app/1.zip"
	files := map[string][]byte{
		dep: jetBrainsFixture(t, "dev.base", "1", "241", "", "", false),
		app: jetBrainsFixture(t, "dev.app", "1", "241", "", "dev.base", true),
	}
	publish := func(repo, path string, b []byte) {
		t.Helper()
		if w := galleryRequest(f.p.s, f.builder, "PUT", "/jetbrains/"+repo+"/"+path, b); w.Code != 201 {
			t.Fatal(path, w.Code)
		}
	}
	for path, data := range files {
		publish("builds", path, data)
	}
	if len(f.release("plugin-set", "1", dep, app).Manifest) != 2 {
		t.Fatal("release entries")
	}
	const index = "/jetbrains/approved/updatePlugins.xml"
	if w := galleryRequest(f.p.s, f.reader, "GET", index, nil); w.Code != 404 {
		t.Fatal("unpromoted stage", w.Code)
	}
	f.promote("plugin-set", "1")
	gallery := galleryRequest(f.p.s, f.reader, "GET", index, nil)
	for path, data := range files {
		uri := "/jetbrains/approved/" + path + "?sha256=" + crypt.Digest(data)
		w := galleryRequest(f.p.s, f.reader, "GET", uri, nil)
		if gallery.Code != 200 || !strings.Contains(gallery.Body.String(), uri) || w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
			t.Fatal("stage bytes", path, gallery.Code, w.Code)
		}
	}
	const newer = "plugins/dev.app/2.jar"
	publish("builds", newer, jetBrainsFixture(t, "dev.app", "2", "242", "", "", false))
	publish("approved", "plugins/dev.app/2.zip", jetBrainsFixture(t, "dev.app", "2", "242", "", "", true))
	f.release("plugin-set", "2", newer)
	const release = "/api/v1/releases/plugin-set/2"
	if code, _ := f.call(f.qa, "POST", release+"/approvals", `{"stage":"prod","decision":"approve","reason":"checked"}`); code != 200 {
		t.Fatal("approval", code)
	}
	if code, _ := f.call(f.builder, "POST", release+"/promote", `{"stage":"prod"}`); code != 409 {
		t.Fatal("promoted conflicting archive", code)
	}
	if w := galleryRequest(f.p.s, f.reader, "GET", "/jetbrains/approved/"+newer, nil); w.Code != 404 {
		t.Fatal("duplicate version", w.Code)
	}
}
