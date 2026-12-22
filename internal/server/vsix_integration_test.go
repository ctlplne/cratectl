//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vsix"
)

// Inert package for policy and concurrency cases. The separate vsce
// integration suite builds real snippet packages using the unmodified CLI.
func localVSIX(t *testing.T, name, version, description string) ([]byte, []byte) {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	manifest, err := json.Marshal(map[string]any{"publisher": "cratectl", "name": name, "version": version, "description": description, "engines": map[string]any{"vscode": "^1.80.0"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range [][2]string{
		{"extension/package.json", string(manifest)},
		{"[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="json" ContentType="application/json"/><Default Extension="vsixmanifest" ContentType="text/xml"/></Types>`},
		{"extension.vsixmanifest", `<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011">
  <Metadata><Identity Publisher="cratectl" Id="` + name + `" Version="` + version + `"/>
  <Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.80.0"/></Properties></Metadata>
  <Installation><InstallationTarget Id="Microsoft.VisualStudio.Code"/></Installation>
  <Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json"/></Assets>
  </PackageManifest>`},
	} {
		w, err := z.Create(item[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(item[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes(), manifest
}

const extensionQuery = `{"filters":[{"criteria":[{"filterType":7,"value":"cratectl.helpers"},{"filterType":8,"value":"Microsoft.VisualStudio.Code"},{"filterType":12,"value":"4096"}],"pageNumber":1,"pageSize":50,"sortBy":0,"sortOrder":0}],"assetTypes":[],"flags":147}`

func parseGallery(t *testing.T, data []byte, count int) []vsix.GalleryExtension {
	t.Helper()
	var page struct {
		Results []struct {
			Extensions     []vsix.GalleryExtension
			ResultMetadata []struct {
				MetadataType  string
				MetadataItems []struct {
					Name  string
					Count int
				}
			}
		}
	}
	if err := json.Unmarshal(data, &page); err != nil || len(page.Results) != 1 {
		t.Fatal("gallery response", err)
	}
	result := page.Results[0]
	if len(result.ResultMetadata) != 1 || result.ResultMetadata[0].MetadataType != "ResultCount" || len(result.ResultMetadata[0].MetadataItems) != 1 ||
		result.ResultMetadata[0].MetadataItems[0].Name != "TotalCount" || result.ResultMetadata[0].MetadataItems[0].Count != count || len(result.Extensions) != count {
		t.Fatal("unexpected result or extension count", len(result.Extensions), count)
	}
	return result.Extensions
}

func TestVSIXPublicationAndVisibility(t *testing.T) {
	s, d, _, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	repo := store.Repository{Name: "team", Format: store.VSIXFormat, Access: "restricted", RequireReview: true}
	mavenRepositories(t, s, admin, repo)
	const base = "/vscode/team/"
	const query = base + vsix.QueryPath
	const path = "extensions/cratectl.helpers/1.10.0.vsix"
	const upload = base + path
	raw, manifest := localVSIX(t, "helpers", "1.10.0", "approved")
	other, _ := localVSIX(t, "helpers", "1.10.0", "another tenant")
	old, _ := localVSIX(t, "helpers", "1.9.0", "older")
	digest := crypt.Digest(raw)
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "gallery-reader", "reader")
	writer := galleryToken(t, d.OwnerDSN, admin.Tenant, "publisher", "writer")
	second := galleryToken(t, d.OwnerDSN, "gallery-other", "administrator", "admin")
	foreign, err := s.DB.Authenticate(t.Context(), second)
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, s, foreign, repo)
	check := func(want int, token, method, url string, body []byte, h ...string) *httptest.ResponseRecorder {
		t.Helper()
		w := galleryRequest(s, token, method, url, body, h...)
		if w.Code != want {
			t.Fatal(method, url, w.Code, "expected", want)
		}
		return w
	}
	q := []byte(extensionQuery)
	check(401, "", "POST", query, q)
	check(403, reader, "POST", query, q)
	check(403, writer, "PUT", upload, raw)
	galleryGrant(t, s, admin, "team", "publisher", true, true)
	galleryGrant(t, s, admin, "team", "gallery-reader", true, false)
	check(403, reader, "PUT", upload, raw)
	check(403, reader, "POST", upload, q)
	check(400, reader, "POST", query, []byte("{}"))
	check(400, writer, "PUT", upload, old)
	check(400, writer, "PUT", upload, []byte("not an archive"))
	check(400, writer, "PUT", upload, raw, "Idempotency-Key", "short")
	for range 2 {
		w := check(201, writer, "PUT", upload, raw, "Idempotency-Key", "publish-helpers")
		if w.Header().Get("X-Checksum-Sha256") != digest {
			t.Fatal("wrong upload digest")
		}
	}
	check(409, writer, "PUT", upload, other, "Idempotency-Key", "publish-helpers")
	check(409, writer, "PUT", upload, other)
	events, err := s.DB.Events(t.Context(), admin, 0)
	n := 0
	for _, e := range events {
		if strings.Contains(e.Payload, "vsix.extension.published") {
			n++
		}
	}
	if err != nil || n != 1 {
		t.Fatal("publication count", n, err)
	}
	check(201, second, "PUT", upload, other)
	galleryDecide(t, s, foreign, "team", path, other, "allowed")
	if !bytes.Equal(check(200, second, "GET", upload, nil).Body.Bytes(), other) {
		t.Fatal("wrong tenant")
	}
	check(403, reader, "GET", upload, nil)
	parseGallery(t, check(200, reader, "POST", query, q).Body.Bytes(), 0)
	galleryDecide(t, s, admin, "team", path, raw, "allowed")
	const prior = "extensions/cratectl.helpers/1.9.0.vsix"
	check(201, writer, "PUT", base+prior, old)
	galleryDecide(t, s, admin, "team", prior, old, "allowed")
	w := check(200, reader, "POST", query, q)
	ext := parseGallery(t, w.Body.Bytes(), 1)[0]
	if ext.Name != "helpers" || ext.Publisher.Name != "cratectl" || len(ext.Versions) != 2 || ext.Versions[0].Version != "1.10.0" || ext.Versions[1].Version != "1.9.0" || w.Header().Get("Cache-Control") != "private, no-cache" {
		t.Fatal("gallery ordering or visibility")
	}
	v := ext.Versions[0]
	root := base + "assets/cratectl.helpers/1.10.0/" + digest
	if v.Fallback != s.PublicURL+root || v.AssetURI != v.Fallback || len(v.Files) != 2 || v.Files[0].Source != v.Fallback+"/"+vsix.ArchiveAsset {
		t.Fatal("unexpected download origin")
	}
	file := root + "/" + vsix.ArchiveAsset + "?redirect=true"
	meta := root + "/" + vsix.ManifestAsset
	if !bytes.Equal(check(200, reader, "GET", file, nil).Body.Bytes(), raw) || !bytes.Equal(check(200, reader, "GET", meta, nil).Body.Bytes(), manifest) {
		t.Fatal("wrong bytes")
	}
	check(409, second, "GET", file, nil)
	check(409, reader, "GET", strings.Replace(meta, digest, crypt.Digest(other), 1), nil)
	for _, operation := range []string{"?install=true", "?update=true", "?redirect=true&install=true", "?redirect=true&update=true"} {
		result := check(200, reader, "GET", root+"/"+vsix.ArchiveAsset+operation, nil)
		if !bytes.Equal(result.Body.Bytes(), raw) {
			t.Fatal("download intent changed bytes")
		}
	}
	for _, bad := range []string{"&install=false", "&update=true&install=true", "&install=true&install=true", "&extra=1"} {
		check(404, reader, "GET", file+bad, nil)
	}
	latest := base + vsix.GalleryPath + "cratectl/helpers/latest"
	var summary vsix.GalleryExtension
	if err := json.Unmarshal(check(200, reader, "GET", latest, nil).Body.Bytes(), &summary); err != nil || len(summary.Versions) != 1 || summary.Versions[0].Version != "1.10.0" {
		t.Fatal("latest version", err)
	}
	check(404, reader, "GET", base+vsix.GalleryPath+"other/helpers/latest", nil)
	check(404, reader, "GET", meta+"?redirect=true", nil)
	check(206, reader, "GET", file, nil, "Range", "bytes=1-8")
	tag := check(200, reader, "HEAD", meta, nil).Header().Get("ETag")
	check(304, reader, "GET", meta, nil, "If-None-Match", tag)
	versionLimit, budget := s.NativeVersionLimit, s.NativeMetadataBytes
	s.NativeVersionLimit = 1
	check(503, reader, "POST", query, q)
	s.NativeVersionLimit, s.NativeMetadataBytes = versionLimit, 16
	check(503, reader, "POST", query, q)
	s.NativeMetadataBytes = budget
	galleryDecide(t, s, admin, "team", path, raw, "denied")
	check(403, reader, "GET", file, nil)
	check(403, reader, "GET", meta, nil, "If-None-Match", tag)
	if list := parseGallery(t, check(200, reader, "POST", query, q).Body.Bytes(), 1); len(list[0].Versions) != 1 || list[0].Versions[0].Version != "1.9.0" {
		t.Fatal("denied release still advertised")
	}
	if err := store.Revoke(t.Context(), d.OwnerDSN, reader); err != nil {
		t.Fatal(err)
	}
	check(401, reader, "POST", query, q)
	check(401, reader, "GET", base+prior, nil)
}

func TestVSIXConcurrentPublication(t *testing.T) {
	s, _, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	mavenRepositories(t, s, admin, store.Repository{Name: "editors", Format: store.VSIXFormat})
	const base = "/vscode/editors/"
	const path = "extensions/cratectl.helpers/1.2.0.vsix"
	first, _ := localVSIX(t, "helpers", "1.2.0", "first")
	second, _ := localVSIX(t, "helpers", "1.2.0", "second")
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
			w := galleryRequest(s, token, "PUT", base+path, data, "Idempotency-Key", "helpers-1.2.0")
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
		if strings.Contains(e.Payload, "vsix.extension.published") {
			count++
		}
	}
	if winners != 3 || err != nil || count != 1 {
		t.Fatal("successful publications and events", winners, count, err)
	}
	query := galleryRequest(s, token, "POST", base+vsix.QueryPath, []byte(extensionQuery))
	versions := parseGallery(t, query.Body.Bytes(), 1)[0].Versions
	if len(versions) != 1 || !strings.HasSuffix(versions[0].Fallback, "/"+crypt.Digest(current.Body.Bytes())) {
		t.Fatal("advertised wrong digest")
	}
}

func TestVSIXGroupOwnerAndPins(t *testing.T) {
	s, d, token, admin := schemaServer(t)
	s.PublicURL = "https://gallery.example"
	members := []string{"first", "second"}
	mavenRepositories(t, s, admin,
		store.Repository{Name: "first", Format: store.VSIXFormat, Access: "restricted"},
		store.Repository{Name: "second", Format: store.VSIXFormat, Access: "restricted"},
		store.Repository{Name: "team", Mode: "group", Format: store.VSIXFormat, Access: "restricted", RequireReview: true, Settings: store.RepositorySettings{Members: members}},
		store.Repository{Name: "pinned", Mode: "group", Format: store.VSIXFormat, Access: "restricted", Settings: store.RepositorySettings{Members: members, NamespaceOwners: map[string]string{"cratectl.helpers/": "second"}}})
	reader := galleryToken(t, d.OwnerDSN, admin.Tenant, "consumer", "reader")
	for _, name := range []string{"team", "first", "pinned"} {
		galleryGrant(t, s, admin, name, "consumer", true, false)
	}
	const path = "extensions/cratectl.helpers/1.2.0.vsix"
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
		if w := galleryRequest(s, token, "PUT", "/vscode/"+name+"/"+path, raw); w.Code != 201 {
			t.Fatal("upload", w.Code)
		}
	}
	first, _ := localVSIX(t, "helpers", "1.2.0", "first source")
	second, _ := localVSIX(t, "helpers", "1.2.0", "second source")
	publish("second", second)
	const query = "/vscode/team/" + vsix.QueryPath
	q := []byte(extensionQuery)
	get(403, "POST", query, q)
	galleryGrant(t, s, admin, "second", "consumer", true, false)
	parseGallery(t, get(200, "POST", query, q), 0)
	galleryDecide(t, s, admin, "second", path, second, "allowed")
	selectFile := func(query string) string {
		t.Helper()
		item := parseGallery(t, get(200, "POST", query, q), 1)[0]
		if len(item.Versions) != 1 {
			t.Fatal("selected releases")
		}
		return strings.TrimPrefix(item.Versions[0].Fallback, s.PublicURL) + "/" + vsix.ArchiveAsset
	}
	old := selectFile(query)
	if !bytes.Equal(get(200, "GET", old, nil), second) {
		t.Fatal("second owner")
	}
	publish("first", first)
	parseGallery(t, get(200, "POST", query, q), 0)
	get(403, "GET", old, nil)
	galleryDecide(t, s, admin, "first", path, first, "allowed")
	get(409, "GET", old, nil)
	current := selectFile(query)
	if !bytes.Equal(get(200, "GET", current, nil), first) {
		t.Fatal("wrong new owner")
	}
	galleryDecide(t, s, admin, "first", path, first, "denied")
	get(403, "GET", current, nil)
	parseGallery(t, get(200, "POST", query, q), 0)
	pinned := selectFile("/vscode/pinned/" + vsix.QueryPath)
	if !bytes.Equal(get(200, "GET", pinned, nil), second) {
		t.Fatal("wrong pinned owner")
	}
	galleryGrant(t, s, admin, "second", "consumer", false, false)
	get(403, "GET", pinned, nil)
}
