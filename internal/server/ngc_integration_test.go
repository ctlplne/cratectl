//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/ngc"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// nimClient makes the requests NVIDIA documents for a model download, with
// stock curl: exchange the key, list the version's files page by page, and
// fetch every signed URL without the key. It is not a NIM container, which
// needs an NVIDIA account and licence.
type nimClient struct {
	t        *testing.T
	base, ca string
}

func (c nimClient) curl(header, address string) (int, []byte) {
	c.t.Helper()
	dir := c.t.TempDir()
	out := filepath.Join(dir, "body")
	args := []string{"--disable", "--silent", "--show-error", "--globoff", "--noproxy", "*", "--max-time", "60", "--output", out, "--write-out", "%{http_code}"}
	if c.ca != "" {
		args = append(args, "--cacert", c.ca)
	}
	if header != "" {
		file := filepath.Join(dir, "header")
		if err := os.WriteFile(file, []byte(header+"\n"), 0600); err != nil {
			c.t.Fatal(err)
		}
		args = append(args, "--header", "@"+file)
	}
	ctx, cancel := context.WithTimeout(c.t.Context(), 90*time.Second)
	defer cancel()
	code, err := exec.CommandContext(ctx, "curl", append(args, address)...).Output()
	if err != nil {
		c.t.Fatal("curl", err)
	}
	status, _ := strconv.Atoi(string(code))
	body, _ := os.ReadFile(out)
	return status, body
}

// list returns the version's listing entries, or the failing status.
func (c nimClient) list(key, repo, model string, size int) (map[string]string, map[string]*string, int) {
	c.t.Helper()
	endpoint := c.base + "/nvidia/" + repo
	code, raw := c.curl("Authorization: Basic "+base64.StdEncoding.EncodeToString([]byte("$oauthtoken:"+key)), endpoint+"/token?service=ngc")
	var token struct{ Token string }
	if code != 200 {
		return nil, nil, code
	}
	if json.Unmarshal(raw, &token) != nil || token.Token == "" {
		c.t.Fatal("token exchange")
	}
	links, sums := map[string]string{}, map[string]*string{}
	for page := 0; ; page++ {
		code, raw := c.curl("Authorization: Bearer "+token.Token, fmt.Sprintf("%s/v2/%s/files?page-size=%d&page-number=%d", endpoint, model, size, page))
		if code != 200 {
			return nil, nil, code
		}
		l, _, err := ngc.ParseListing(raw)
		if err != nil {
			c.t.Fatal("listing", err, string(raw))
		}
		for i, p := range l.Paths {
			links[p], sums[p] = l.URLs[i], l.SHA256[i]
		}
		if page+1 >= l.Pagination.TotalPages {
			return links, sums, 200
		}
	}
}

// expect downloads a version and checks its exact files, or, when files is
// nil, that the client could not get all of it.
func (c nimClient) expect(why, key, repo, model string, files map[string]string) {
	c.t.Helper()
	links, _, code := c.list(key, repo, model, 2)
	got := map[string]string{}
	for p, link := range links {
		status, body := c.curl("", link)
		if status != 200 {
			code = status
			continue
		}
		got[p] = string(body)
	}
	if files == nil {
		if code == 200 {
			c.t.Fatal(why, "the whole version was served")
		}
		return
	}
	if code != 200 || !maps.Equal(got, files) {
		c.t.Fatal(why, code, slices.Sorted(maps.Keys(got)))
	}
}

func nimFiles(tag string) map[string]string {
	return map[string]string{"config.json": `{"tag":"` + tag + `"}`, "model/part one.safetensors": "weights " + tag, "checksums.blake3": "sums " + tag}
}

func nimEscape(p string) string { return (&url.URL{Path: p}).EscapedPath() }

func nimManifest(files map[string]string) []byte {
	list := []map[string]any{}
	for _, p := range slices.Sorted(maps.Keys(files)) {
		list = append(list, map[string]any{"path": p, "size": len(files[p]), "sha256": crypt.Digest([]byte(files[p]))})
	}
	raw, _ := json.Marshal(map[string]any{"files": list})
	return raw
}

// nimPublish uploads and commits a version; model is
// org/ORG[/team/TEAM]/models/NAME.
func nimPublish(t *testing.T, s *Server, token, repo, model, version string, files map[string]string) {
	t.Helper()
	base := "/nvidia/" + repo + "/v2/" + model + "/versions/" + version
	for p, body := range files {
		if w := galleryRequest(s, token, "PUT", base+"/files/"+nimEscape(p), []byte(body)); w.Code != 201 || !strings.Contains(w.Body.String(), crypt.Digest([]byte(body))) {
			t.Fatal("upload", p, w.Code, w.Body.String())
		}
	}
	if w := galleryRequest(s, token, "PUT", base, nimManifest(files)); w.Code != 201 {
		t.Fatal("commit", model, version, w.Code, w.Body.String())
	}
}

const nimLlama = "org/nim/team/meta/models/llama"

// A hosted repository publishes a version at once and answers NVIDIA's
// download listing. A link works without the key, and only while the caller's
// credential, grant and policy still allow the version.
func TestNVIDIARepositoryAnswersTheNGCDownloadListing(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "nim-neighbor")
	defer done()
	p.s.PublicURL = p.base
	const repo = "nim-team"
	restricted := store.Repository{Name: repo, Format: store.NGCFormat, Mode: "hosted", Access: "restricted"}
	mavenRepositories(t, p.s, p.source, restricted)
	mavenRepositories(t, p.s, p.replica, restricted)
	c := nimClient{t, p.base, p.caFile}
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "nim-writer", "writer")
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "nim-reader", "reader")
	galleryGrant(t, p.s, p.source, repo, "nim-writer", true, true)
	one, two := nimFiles("one"), nimFiles("two")
	nimPublish(t, p.s, writer, repo, nimLlama, "1.0", one)
	nimPublish(t, p.s, writer, repo, nimLlama, "1.1", two)
	nimPublish(t, p.s, writer, repo, "org/nim/models/llama", "1.0", two)

	c.expect("without a grant", reader, repo, nimLlama+"/1.0", nil)
	galleryGrant(t, p.s, p.source, repo, "nim-reader", true, false)
	c.expect("a team's model", reader, repo, nimLlama+"/1.0", one)
	c.expect("the organization's model of the same name", reader, repo, "org/nim/models/llama/1.0", two)
	links, sums, _ := c.list(reader, repo, nimLlama+"/1.0", 5000)
	for name, body := range one {
		sum, _ := hex.DecodeString(crypt.Digest([]byte(body)))
		if sums[name] == nil || *sums[name] != base64.StdEncoding.EncodeToString(sum) {
			t.Fatal("listed checksum", name)
		}
	}

	request := func(code int, token, method, path, body string, headers ...string) string {
		t.Helper()
		w := galleryRequest(p.s, token, method, path, []byte(body), headers...)
		if w.Code != code {
			t.Fatal(method, path, w.Code, code, w.Body.String())
		}
		return w.Body.String()
	}
	at := "/nvidia/" + repo + "/v2/" + nimLlama
	if got := request(200, reader, "GET", at+"/1.0/files?path=config.json", ""); strings.Count(got, "/_grant/") != 1 || !strings.Contains(got, `"totalResults":1`) {
		t.Fatal("one file's listing", got)
	}
	if got := request(200, reader, "GET", at+"/1.0/files?page-number=9", ""); !strings.Contains(got, `"urls":[]`) {
		t.Fatal("a page past the end", got)
	}
	for _, query := range []string{"page-size=0", "page-size=5001", "page-number=-1", "path=a&path=b", "other=1"} {
		request(400, reader, "GET", at+"/1.0/files?"+query, "")
	}
	request(404, reader, "GET", at+"/1.0/files?path=absent", "")
	request(404, reader, "GET", at+"/3.0/files", "")
	if got := request(200, reader, "GET", at+"/versions/1.0/files/"+nimEscape("model/part one.safetensors"), ""); got != one["model/part one.safetensors"] {
		t.Fatal("one file by path", got)
	}

	// A version appears whole, never changes, and names only bytes uploaded
	// to its own model.
	request(403, reader, "PUT", at+"/versions/2.0/files/a", "bytes")
	request(409, writer, "PUT", at+"/versions/1.0", string(nimManifest(two)))
	const hidden = "unreleased weights"
	request(201, writer, "PUT", "/nvidia/"+repo+"/v2/org/nim/models/llama/versions/2.0/files/w.bin", hidden)
	request(422, writer, "PUT", at+"/versions/2.0", string(nimManifest(map[string]string{"w.bin": hidden})))
	request(404, reader, "GET", "/nvidia/"+repo+"/v2/org/nim/models/llama/2.0/files", "")
	request(404, reader, "GET", "/nvidia/"+repo+"/v2/org/nim/models/llama/objects/"+crypt.Digest([]byte(hidden)), "")
	request(400, writer, "PUT", at+"/versions/2.0/files/..%2fw.bin", hidden)
	request(400, writer, "PUT", at+"/versions/2.0", `{"files":[]}`)

	// The same coordinates in another tenant are its own.
	neighbor := nimFiles("neighbor")
	nimPublish(t, p.s, p.replicaAdmin, repo, nimLlama, "1.0", neighbor)
	c.expect("the other tenant", p.replicaAdmin, repo, nimLlama+"/1.0", neighbor)
	c.expect("this tenant beside it", reader, repo, nimLlama+"/1.0", one)

	// A denied file withholds its version, also from links already given out.
	config := one["config.json"]
	object := nimLlama + "/objects/" + crypt.Digest([]byte(config))
	follow := func(why string, want int) {
		t.Helper()
		if code, _ := c.curl("", links["checksums.blake3"]); code != want {
			t.Fatal(why, code, want)
		}
	}
	follow("a link", 200)
	galleryDecide(t, p.s, p.source, repo, object, []byte(config), "denied")
	follow("a link after a denial", 403)
	c.expect("a version with a denied file", reader, repo, nimLlama+"/1.0", nil)
	c.expect("another version", reader, repo, nimLlama+"/1.1", two)
	galleryDecide(t, p.s, p.source, repo, object, []byte(config), "allowed")
	follow("a link after the denial ends", 200)
	altered := links["checksums.blake3"]
	altered = altered[:len(altered)-3] + "AAA"
	if code, _ := c.curl("", altered); code != 404 {
		t.Fatal("an altered link", code)
	}

	if found := request(200, reader, "GET", "/api/v1/search?format=nvidia&package=nim/meta/llama&version=1.0", ""); !strings.Contains(found, nimLlama+"/versions/1.0/manifest.json") || strings.Contains(found, "org/nim/models/") {
		t.Fatal("search", found)
	}
	items, progress := retainNewest(t, p.s, p.ownerDSN, p.sourceOwner, p.source, repo, 1)
	first := nimLlama + "/versions/1.0/manifest.json"
	if progress["retired"] != int64(1) || items[first].Status != "eligible" || items["org/nim/models/llama/versions/1.0/manifest.json"].Status != "newest" {
		t.Fatal("retention", progress, items)
	}
	c.expect("a retired version", reader, repo, nimLlama+"/1.0", nil)
	restoreRetired(t, p.s, p.sourceOwner, repo, items[first])
	c.expect("a restored version", reader, repo, nimLlama+"/1.0", one)
	galleryGrant(t, p.s, p.source, repo, "nim-reader", false, false)
	if code, _ := c.curl("", links["checksums.blake3"]); code == 200 {
		t.Fatal("a link outlived its grant")
	}
	galleryGrant(t, p.s, p.source, repo, "nim-reader", true, false)
	follow("a link with its grant again", 200)
	if err := store.Revoke(t.Context(), p.ownerDSN, reader); err != nil {
		t.Fatal(err)
	}
	if code, _ := c.curl("", links["checksums.blake3"]); code == 200 {
		t.Fatal("a link outlived its credential")
	}
	c.expect("a revoked credential", reader, repo, nimLlama+"/1.0", nil)
}

// A group serves each model from the first member that ever published it. A
// denial or a missing grant there never releases another member's copy.
func TestNVIDIAGroupFailsClosed(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "nim-group-other")
	defer done()
	p.s.PublicURL = p.base
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "nim-first", Format: store.NGCFormat, Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "nim-second", Format: store.NGCFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "nim-all", Format: store.NGCFormat, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"nim-first", "nim-second"}}})
	c := nimClient{t, p.base, p.caFile}
	one, two := nimFiles("first"), nimFiles("second")
	nimPublish(t, p.s, p.sourceOwner, "nim-first", nimLlama, "1.0", one)
	const mistral = "org/nim/team/mistralai/models/mistral"
	for _, model := range []string{nimLlama, mistral} {
		nimPublish(t, p.s, p.sourceOwner, "nim-second", model, "1.0", two)
		nimPublish(t, p.s, p.sourceOwner, "nim-second", model, "2.0", two)
	}
	reader := provisionReader(t, p, "nim-group-reader")
	galleryGrant(t, p.s, p.source, "nim-first", "nim-group-reader", true, false)
	c.expect("the owner's model", reader, "nim-all", nimLlama+"/1.0", one)
	c.expect("another member's model", reader, "nim-all", mistral+"/2.0", two)
	c.expect("a version only the second member has", reader, "nim-all", nimLlama+"/2.0", nil)
	if w := galleryRequest(p.s, p.sourceOwner, "PUT", "/nvidia/nim-all/v2/"+nimLlama+"/versions/3.0/files/a", []byte("a")); w.Code != 405 {
		t.Fatal("a group accepted an upload", w.Code)
	}
	config := one["config.json"]
	object := nimLlama + "/objects/" + crypt.Digest([]byte(config))
	galleryDecide(t, p.s, p.source, "nim-first", object, []byte(config), "denied")
	c.expect("denied at the owner", reader, "nim-all", nimLlama+"/1.0", nil)
	galleryDecide(t, p.s, p.source, "nim-first", object, []byte(config), "allowed")
	c.expect("after the denial", reader, "nim-all", nimLlama+"/1.0", one)
	galleryGrant(t, p.s, p.source, "nim-first", "nim-group-reader", false, false)
	c.expect("without a grant at the owner", reader, "nim-all", nimLlama+"/1.0", nil)
}

// ngcOrigin answers as NGC's public API was observed to on 22 December 2026:
// parallel arrays in pages, null checksums for some files, and signed URLs on
// another host that take no credential.
type ngcOrigin struct {
	api, files *httptest.Server
	models     map[string]map[string]string
	bare       string
	mode       atomic.Int32 // 1 outage, 2 altered bytes, 3 a page that ends early
	leaks      atomic.Int32
	key        string
}

func newNGCOrigin(t *testing.T, key string, models map[string]map[string]string) *ngcOrigin {
	o := &ngcOrigin{models: models, key: key, bare: "model/part one.safetensors"}
	const signature = "ssec-algo=AES256&Expires=1&Signature=abc~_&Key-Pair-Id=K"
	o.files = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			o.leaks.Add(1)
		}
		model, file, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/files/")
		body, found := o.models[model][file]
		if !ok || !found || r.URL.RawQuery != signature {
			w.WriteHeader(403)
			return
		}
		if o.mode.Load() == 2 {
			body = strings.ToUpper(body)
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(o.files.Close)
	o.api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o.mode.Load() == 1 {
			w.WriteHeader(503)
			return
		}
		want, prefix := "Bearer "+key, "/v2/"
		if key == "" {
			want, prefix = "", "/v2/models/"
		}
		if r.Header.Get("Authorization") != want {
			o.leaks.Add(1)
		}
		model, ok := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, prefix), "/files")
		files, found := o.models[model]
		if !ok || !found || !strings.HasPrefix(r.URL.Path, prefix) {
			w.WriteHeader(404)
			fmt.Fprint(w, `{"requestStatus":{"statusCode":"NOT_FOUND"}}`)
			return
		}
		names := slices.Sorted(maps.Keys(files))
		if only := r.URL.Query().Get("path"); only != "" {
			names = []string{only}
		}
		total := len(names)
		// Two files a page, whatever size was asked for.
		page, _ := strconv.Atoi(r.URL.Query().Get("page-number"))
		names = names[min(page*2, total):min(page*2+2, total)]
		if o.mode.Load() == 3 && page > 0 {
			names = nil
		}
		out := map[string]any{"urls": []string{}, "filepath": names, "sha256_base64": []any{}, "requestStatus": map[string]any{"statusCode": "SUCCESS", "requestId": "r"},
			"paginationInfo": map[string]any{"index": page, "size": 2, "totalResults": total, "totalPages": (total + 1) / 2}}
		urls, sums := []string{}, []any{}
		for _, name := range names {
			sum, _ := hex.DecodeString(crypt.Digest([]byte(files[name])))
			urls = append(urls, o.files.URL+"/"+model+"/files/"+nimEscape(name)+"?"+signature)
			if name == o.bare {
				sums = append(sums, nil)
			} else {
				sums = append(sums, base64.StdEncoding.EncodeToString(sum))
			}
		}
		out["urls"], out["sha256_base64"] = urls, sums
		w.Header().Set("Cache-Control", "max-age=1")
		json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(o.api.Close)
	return o
}

func (o *ngcOrigin) settings(networks []string, credential string) store.RepositorySettings {
	return store.RepositorySettings{Upstream: &upstream.Config{URL: o.api.URL + "/", Networks: networks, CredentialRef: credential},
		DownloadSources: []upstream.Config{{URL: o.files.URL + "/", Networks: networks, AllowSignedQuery: true}},
		Cache:           store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1}}
}

// A proxy of a controlled NGC reads its paged listing and its signed URLs on
// another host, keeps the key from both that host and the caller, refuses
// altered bytes and cut-off listings, serves an outage from cache and applies
// its own decisions.
func TestNVIDIAProxyOfAControlledNGC(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "nim-proxy-other")
	defer done()
	p.s.PublicURL = p.base
	one, two := nimFiles("one"), nimFiles("two")
	const key = "nvapi-controlled-key-0000000000000000"
	private := newNGCOrigin(t, key, map[string]map[string]string{nimLlama + "/1.0": one, nimLlama + "/2.0": two})
	public := newNGCOrigin(t, "", map[string]map[string]string{"org/nvidia/team/nemo/titanet/1.19.0": one}) // the guest path names no type
	p.s.UpstreamCredentials[p.source.Tenant+"/ngc"] = UpstreamCredential{AllowedURL: private.api.URL + "/", Value: key}
	proxy := func(name string, review bool, settings store.RepositorySettings) {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: store.NGCFormat, Mode: "proxy", Access: "tenant", RequireReview: review, Settings: settings})
	}
	networks := p.s.PrivateUpstreamNetworks
	proxy("ngc", false, private.settings(networks, "ngc"))
	proxy("ngc-public", false, public.settings(networks, ""))
	proxy("ngc-reviewed", true, private.settings(networks, "ngc"))
	undeclared := private.settings(networks, "ngc")
	undeclared.DownloadSources = nil
	proxy("ngc-one-host", false, undeclared)
	c := nimClient{t, p.base, p.caFile}
	reader := provisionReader(t, p, "ngc-reader")

	// Each refusal must have its own recorded cause. A failure is kept for two
	// seconds before the upstream is asked again.
	refused := func(repo, path, want string) {
		t.Helper()
		if got, err := p.s.DB.Retrieval(t.Context(), p.source, repo, path); err != nil || got.LastError != want {
			t.Fatal("recorded cause", path, got.LastError, want, err)
		}
	}
	version := nimLlama + "/versions/1.0/"
	private.mode.Store(3)
	c.expect("a listing that ends early", reader, "ngc", nimLlama+"/1.0", nil)
	refused("ngc", version+"manifest.json", "upstream_metadata_invalid")
	private.mode.Store(2)
	time.Sleep(2300 * time.Millisecond)
	links, sums, code := c.list(reader, "ngc", nimLlama+"/1.0", 100)
	if code != 200 || len(links) != 3 || sums[private.bare] != nil || sums["config.json"] == nil {
		t.Fatal("listing", code, sums)
	}
	for name, link := range links {
		if strings.Contains(link, "Signature") || !strings.HasPrefix(link, p.base+"/nvidia/_grant/") {
			t.Fatal("an upstream link reached the caller", name)
		}
	}
	if code, body := c.curl("", links["config.json"]); code == 200 {
		t.Fatal("altered bytes were served", string(body))
	}
	refused("ngc", version+"files/config.json", "upstream_integrity_failure")
	private.mode.Store(0)
	time.Sleep(2300 * time.Millisecond)
	c.expect("through the proxy", reader, "ngc", nimLlama+"/1.0", one)
	c.expect("a public model without a key", reader, "ngc-public", "org/nvidia/team/nemo/models/titanet/1.19.0", one)
	c.expect("a host that is not a download source", reader, "ngc-one-host", nimLlama+"/1.0", nil)
	refused("ngc-one-host", version+"files/config.json", "upstream_authority_failure")
	c.expect("an absent model", reader, "ngc", nimLlama+"/9.9", nil)

	private.mode.Store(1)
	time.Sleep(1200 * time.Millisecond)
	c.expect("during an outage", reader, "ngc", nimLlama+"/1.0", one)
	c.expect("an uncached version during an outage", reader, "ngc", nimLlama+"/2.0", nil)
	private.mode.Store(0)
	config := version + "files/config.json"
	galleryDecide(t, p.s, p.source, "ngc", config, []byte(one["config.json"]), "denied")
	c.expect("a local denial", reader, "ngc", nimLlama+"/1.0", nil)
	galleryDecide(t, p.s, p.source, "ngc", config, []byte(one["config.json"]), "allowed")
	c.expect("after the denial", reader, "ngc", nimLlama+"/1.0", one)
	c.expect("before review", reader, "ngc-reviewed", nimLlama+"/1.0", nil)
	if w := galleryRequest(p.s, p.sourceOwner, "PUT", "/nvidia/ngc/v2/"+nimLlama+"/versions/3.0/files/a", []byte("a")); w.Code != 405 {
		t.Fatal("a proxy accepted an upload", w.Code)
	}
	if n := private.leaks.Load() + public.leaks.Load(); n != 0 {
		t.Fatal("a credential went to the wrong host", n)
	}
}

// Two installations: a replica that follows a denial and its reversal, and a
// proxy that reads the source's listing and its sealed links.
func TestNVIDIAReplicationAndProxyAcrossInstallations(t *testing.T) {
	p, done := newReplicationPairOn(t, "nim-far", false, true)
	defer done()
	p.s.PublicURL, p.rs.PublicURL = p.base, p.rbase
	const repo = "nim-shared"
	p.repositories(repo, store.NGCFormat)
	c := nimClient{t, p.rbase, ""}
	one, two := nimFiles("one"), nimFiles("two")
	nimPublish(t, p.s, p.sourceOwner, repo, nimLlama, "1.0", one)
	if got := p.replicate(repo); got["copied"] != 4 {
		t.Fatal("first pass", got)
	}
	c.expect("from the replica", p.replicaReader, repo, nimLlama+"/1.0", one)
	if w := galleryRequest(p.rs, p.replicaAdmin, "PUT", "/nvidia/"+repo+"/v2/"+nimLlama+"/versions/3.0/files/a", []byte("a")); w.Code != 405 {
		t.Fatal("the replica accepted an upload", w.Code)
	}
	config := one["config.json"]
	object := nimLlama + "/objects/" + crypt.Digest([]byte(config))
	galleryDecide(t, p.s, p.source, repo, object, []byte(config), "denied")
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	c.expect("withdrawn at the source", p.replicaReader, repo, nimLlama+"/1.0", nil)
	galleryDecide(t, p.s, p.source, repo, object, []byte(config), "allowed")
	if got := p.replicate(repo); got["restored"] != 1 {
		t.Fatal("restoring pass", got)
	}
	c.expect("restored at the source", p.replicaReader, repo, nimLlama+"/1.0", one)

	nimPublish(t, p.s, p.sourceOwner, repo, nimLlama, "2.0", two)
	feed := galleryToken(t, p.ownerDSN, p.source.Tenant, "nim-origin-reader", "reader")
	origin := p.base + "/nvidia/" + repo + "/"
	p.rs.UpstreamCredentials[p.replica.Tenant+"/nim-origin"] = UpstreamCredential{AllowedURL: origin, Value: feed}
	networks := p.rs.PrivateUpstreamNetworks
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: "nim-mirror", Format: store.NGCFormat, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream:        &upstream.Config{URL: origin, Networks: networks, CredentialRef: "nim-origin"},
		DownloadSources: []upstream.Config{{URL: p.base + "/nvidia/_grant/", Networks: networks}},
		Cache:           store.CacheSettings{FreshSeconds: 60, StaleSeconds: 3600, NegativeSeconds: 1}}})
	c.expect("through the proxy", p.replicaReader, "nim-mirror", nimLlama+"/2.0", two)
	c.expect("the proxy's cache", p.replicaReader, "nim-mirror", nimLlama+"/2.0", two)
}

// A real cratectld process: a file cut off midway is not stored, so its
// manifest is refused; a killed and restarted daemon serves the published
// versions with their exact bytes.
func TestNVIDIASurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	const tenant, repo = "nim-process", "nim"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-nim")
	if code, out := f.request("POST", "/api/v1/repositories", "nim-process-repository", map[string]any{"name": repo, "format": store.NGCFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the repository", string(out))
	}
	reader := processReader(t, f, tenant, "nim-reader")
	base := "/nvidia/" + repo + "/v2/" + nimLlama + "/versions/"
	put := func(path string, body []byte) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "PUT", reclaimPublicURL+path, strings.NewReader(string(body)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+f.admin)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	publish := func(version string, files map[string]string, skip string) int {
		t.Helper()
		for name, body := range files {
			if name == skip {
				interruptUpload(t, f, base+version+"/files/"+nimEscape(name), []byte(body))
			} else if code := put(base+version+"/files/"+nimEscape(name), []byte(body)); code != 201 {
				t.Fatal("upload", name, code)
			}
		}
		return put(base+version, nimManifest(files))
	}
	c := nimClient{t, reclaimPublicURL, ""}
	one, two := nimFiles("one"), nimFiles("two")
	if code := publish("1.0", one, ""); code != 201 {
		t.Fatal("publish 1.0", code)
	}
	if code := publish("2.0", two, "config.json"); code != 422 {
		t.Fatal("a manifest named an interrupted upload", code)
	}
	c.expect("the refused version", reader, repo, nimLlama+"/2.0", nil)
	if code := publish("2.0", two, ""); code != 201 {
		t.Fatal("publish 2.0", code)
	}
	links, _, _ := c.list(reader, repo, nimLlama+"/1.0", 100)
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-nim-restarted")
	c.expect("after the restart", reader, repo, nimLlama+"/2.0", two)
	c.expect("the earlier version", reader, repo, nimLlama+"/1.0", one)
	if code, body := c.curl("", links["config.json"]); code != 200 || string(body) != one["config.json"] {
		t.Fatal("a link from before the restart", code)
	}
	if code := publish("1.0", two, ""); code != 409 {
		t.Fatal("a published version changed after the restart", code)
	}
}

// Promotion copies a version's manifest and every file it names.
func TestReleasesPromoteNVIDIAVersions(t *testing.T) {
	const builds, prod = "nim-builds", "nim-prod"
	f, done := newReleaseFixtureWith(t, "nim-releases", store.NGCFormat, builds, prod, true)
	defer done()
	f.p.s.PublicURL = f.p.base
	c := nimClient{t, f.p.base, f.p.caFile}
	one := nimFiles("one")
	nimPublish(t, f.p.s, f.builder, builds, nimLlama, "1.0", one)
	nimPublish(t, f.p.s, f.builder, builds, nimLlama, "1.1", nimFiles("two"))
	c.expect("before promotion", f.reader, prod, nimLlama+"/1.0", nil)
	created := f.release("llama", "1.0.0", ngc.Model{Org: "nim", Team: "meta", Name: "llama", Version: "1.0"}.ManifestPath())
	if len(created.Manifest) != 4 {
		t.Fatal("release manifest", created.Manifest)
	}
	f.promote("llama", "1.0.0")
	c.expect("after promotion", f.reader, prod, nimLlama+"/1.0", one)
	c.expect("a build that was not promoted", f.reader, prod, nimLlama+"/1.1", nil)
}

// The NVIDIA NIM template, copied from the console in stock Chromium, works
// as written once its placeholders are filled. Its docker run is not run,
// because a NIM image needs an NVIDIA account and licence; the variables it
// passes are used to list and download the published version instead.
func TestClientConfigurationNVIDIATemplatePublishesAndLists(t *testing.T) {
	p, done := newReplicationPairWithIdentity(t, "nim-template-other")
	defer done()
	p.s.PublicURL = p.base
	const repo = "nim-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.NGCFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "template-writer", "writer")
	var copied struct {
		Templates map[string]string
		Errors    []string
		Page      string
	}
	if err := json.Unmarshal(runBrowserScript(t, clientTemplatesBrowserScript, p.base, p.sourceOwner, repo), &copied); err != nil {
		t.Fatal(err)
	}
	template := copied.Templates[repo]
	if len(copied.Errors) != 0 || strings.Contains(copied.Page, p.sourceOwner) || strings.Contains(template, p.sourceOwner) || strings.Contains(template, reader) {
		t.Fatal("copied template", template, copied.Errors)
	}
	t.Logf("%s template:\n%s", repo, template)
	settings, rest, ok := strings.Cut(template, "docker run ")
	_, publish, ok2 := strings.Cut(rest, "\n")
	if !ok || !ok2 || !strings.HasPrefix(rest, "--rm -e NGC_API_KEY -e NGC_API_ENDPOINT -e NGC_AUTH_ENDPOINT -e NGC_API_SCHEME NIM_IMAGE") {
		t.Fatal("the template lost a section", template)
	}
	home := t.TempDir()
	const body = "inert weights\n"
	header := filepath.Join(home, "writer.header")
	if os.WriteFile(header, []byte("Authorization: Bearer "+writer+"\n"), 0600) != nil {
		t.Fatal("writer header")
	}
	if err := os.WriteFile(filepath.Join(home, "model.bin"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	script := settings + publish + "\nprintf '%s %s %s' \"$NGC_API_SCHEME\" \"$NGC_API_ENDPOINT\" \"$NGC_AUTH_ENDPOINT\" > endpoints\n"
	for placeholder, value := range map[string]string{"READER_TOKEN": reader, "/private/path/writer.header": header, "MODEL_FILE": "model.bin", "SIZE": strconv.Itoa(len(body)), "SHA256": crypt.Digest([]byte(body)),
		"/ORG/": "/nim/", "/TEAM/": "/meta/", "/models/MODEL/": "/models/llama/", "/VERSION\"": "/1.0\""} {
		if !strings.Contains(script, placeholder) {
			t.Fatal("the template has no placeholder", placeholder, template)
		}
		script = strings.ReplaceAll(script, placeholder, value)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-euc", script)
	cmd.Dir = home
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "CURL_CA_BUNDLE=" + p.caFile, "NO_PROXY=*", "no_proxy=*"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("template", err, strings.NewReplacer(reader, "[redacted]", writer, "[redacted]").Replace(string(out)))
	}
	host := strings.TrimPrefix(p.base, "https://") + "/nvidia/" + repo
	if got := string(mustRead(t, filepath.Join(home, "endpoints"))); got != "https "+host+" "+host {
		t.Fatal("endpoints", got)
	}
	nimClient{t, p.base, p.caFile}.expect("the published version", reader, repo, nimLlama+"/1.0", map[string]string{"model.bin": body})
}
