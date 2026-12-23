//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock ORAS with only selected images of a restricted repository: it pulls,
// lists, attaches and pushes inside the selection and nothing outside it,
// also through a group, and loses it when the selector is revoked. A selected
// writer can neither publish a layer of an image it was not given nor use
// another image's upload.
func TestSelectorsScopeOCIImagesWithStockORAS(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWithIdentity(t, "oci-selectors-other")
	defer done()
	p.s.PublicURL = p.base
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "oci-vault", Format: "oci", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "oci-all", Format: "oci", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"oci-vault"}}})
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "image-reader", "reader")
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "image-writer", "writer")
	host := strings.TrimPrefix(p.base, "https://")
	run := func(token string, args ...string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		for name, body := range map[string]string{"content.txt": args[len(args)-1], "sbom.json": `{"spdxVersion":"SPDX-2.3"}`} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, oras, append(args[:len(args)-1:len(args)-1], "--ca-file", p.caFile, "--username", "token", "--password", token)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "DOCKER_CONFIG=" + filepath.Join(dir, "docker"), "NO_PROXY=*", "no_proxy=*"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	push := func(token, image string) (string, error) {
		t.Helper()
		return run(token, "push", host+"/oci-vault/"+image, "content.txt:text/plain", "content of "+image)
	}
	for _, image := range []string{"acme/web:1.0.0", "acmeish/web:1.0.0", "secret:1.0.0"} {
		if out, err := push(p.sourceOwner, image); err != nil {
			t.Fatal("push", image, err, out)
		}
	}
	pull := func(why, token, repo, image string, want bool) {
		t.Helper()
		dir := t.TempDir()
		out, err := run(token, "pull", host+"/"+repo+"/"+image, "--output", dir, "")
		if (err == nil) != want {
			t.Fatal(why, image, err, out)
		}
		if want && string(mustRead(t, filepath.Join(dir, "content.txt"))) != "content of "+image {
			t.Fatal(why, image, "wrong bytes")
		}
	}
	selectors := func(actor string, list ...store.PathSelector) {
		t.Helper()
		if err := p.s.DB.SetPathGrants(t.Context(), p.source, "oci-vault", actor, list); err != nil {
			t.Fatal(err)
		}
	}
	request := func(token, method, path, media string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", media)
		w := httptest.NewRecorder()
		p.s.ServeHTTP(w, r)
		return w
	}

	pull("before a selector", reader, "oci-vault", "acme/web:1.0.0", false)
	selectors("image-reader", store.PathSelector{Selector: "acme/"})
	pull("inside the selection", reader, "oci-vault", "acme/web:1.0.0", true)
	pull("through a group", reader, "oci-all", "acme/web:1.0.0", true)
	for _, image := range []string{"acmeish/web:1.0.0", "secret:1.0.0"} {
		pull("outside the selection", reader, "oci-vault", image, false)
		pull("outside the selection through a group", reader, "oci-all", image, false)
	}
	secret := []byte("content of secret:1.0.0")
	layer := "sha256:" + crypt.Digest(secret)
	for _, path := range []string{"secret/manifests/1.0.0", "secret/blobs/" + layer, "secret/tags/list", "secret/referrers/" + layer, "acme/web/blobs/" + layer, "acme/web/../../secret/tags/list", "acme/..%2fsecret/tags/list"} {
		for _, repo := range []string{"oci-vault", "oci-all"} {
			if w := request(reader, "GET", "/v2/"+repo+"/"+path, "", nil); w.Code == http.StatusOK {
				t.Fatal("a selected reader read outside its selection", repo, path)
			}
		}
	}
	if out, err := run(reader, "repo", "tags", host+"/oci-vault/acme/web", ""); err != nil || !strings.Contains(out, "1.0.0") {
		t.Fatal("tags inside the selection", err, out)
	}
	if w := request(reader, "GET", "/v2/_catalog", "", nil); strings.Contains(w.Body.String(), "oci-vault") {
		t.Fatal("the catalog shows a selected image", w.Body.String())
	}
	if w := galleryRequest(p.s, reader, "GET", "/api/v1/search?q=web", nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "oci-vault") {
		t.Fatal("search shows a selected image", w.Code, w.Body.String())
	}
	if out, err := push(reader, "acme/web:2.0.0"); err == nil {
		t.Fatal("a reader pushed", out)
	}

	if out, err := push(writer, "acme/tools:1.0.0"); err == nil {
		t.Fatal("pushed without a selector", out)
	}
	selectors("image-writer", store.PathSelector{Selector: "acme/tools/", Write: true}, store.PathSelector{Selector: "acme/"})
	if out, err := push(writer, "acme/tools:1.0.0"); err != nil {
		t.Fatal("push inside a writable selection", err, out)
	}
	if out, err := run(writer, "attach", "--artifact-type", "application/vnd.cratectl.sbom", host+"/oci-vault/acme/tools:1.0.0", "sbom.json:application/json", ""); err != nil {
		t.Fatal("attach inside a writable selection", err, out)
	}
	if out, err := run(reader, "discover", host+"/oci-vault/acme/tools:1.0.0", ""); err != nil || !strings.Contains(out, "application/vnd.cratectl.sbom") {
		t.Fatal("referrers inside the selection", err, out)
	}
	for _, image := range []string{"acme/web:2.0.0", "acme/toolsmith:1.0.0", "secret:2.0.0"} {
		if out, err := push(writer, image); err == nil {
			t.Fatal("pushed outside the writable selection", image, out)
		}
	}
	if out, err := run(writer, "tag", host+"/oci-vault/acme/web:1.0.0", "stable", ""); err == nil {
		t.Fatal("tagged a read-only image", out)
	}
	// The secret image's layer cannot be reached by naming its digest.
	config := []byte("{}")
	begin := request(writer, "POST", "/v2/oci-vault/acme/tools/blobs/uploads/", "", nil)
	session := begin.Header().Get("Location")
	session = session[strings.Index(session, "/v2/"):]
	if begin.Code != http.StatusAccepted {
		t.Fatal("begin an upload", begin.Code, begin.Body.String())
	}
	if w := request(writer, "PUT", session+"?digest=sha256:"+crypt.Digest(config), "application/octet-stream", config); w.Code != http.StatusCreated {
		t.Fatal("upload a configuration", w.Code, w.Body.String())
	}
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": testOCIImage, "config": map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": "sha256:" + crypt.Digest(config), "size": len(config)},
		"layers": []any{map[string]any{"mediaType": "text/plain", "digest": layer, "size": len(secret)}}})
	if err != nil {
		t.Fatal(err)
	}
	if w := request(writer, "PUT", "/v2/oci-vault/acme/tools/manifests/stolen", testOCIImage, manifest); w.Code < 400 {
		t.Fatal("published another image's layer", w.Code)
	}
	if w := request(writer, "GET", "/v2/oci-vault/acme/tools/blobs/"+layer, "", nil); w.Code == http.StatusOK {
		t.Fatal("read another image's layer")
	}
	foreign := request(p.sourceOwner, "POST", "/v2/oci-vault/secret/blobs/uploads/", "", nil).Header().Get("Location")
	foreign = foreign[strings.LastIndex(foreign, "/")+1:]
	if w := request(writer, "PUT", "/v2/oci-vault/acme/tools/blobs/uploads/"+foreign+"?digest=sha256:"+crypt.Digest(config), "application/octet-stream", config); w.Code < 400 {
		t.Fatal("used another image's upload", w.Code)
	}
	pull("another actor's image", reader, "oci-all", "acme/tools:1.0.0", true)

	selectors("image-reader", store.PathSelector{Selector: `csel:format == "oci" and path =~ "/acme/web/.*"`})
	pull("an expression", reader, "oci-vault", "acme/web:1.0.0", true)
	pull("outside the expression", reader, "oci-vault", "acme/tools:1.0.0", false)
	selectors("image-reader")
	pull("after revocation", reader, "oci-vault", "acme/web:1.0.0", false)
}
