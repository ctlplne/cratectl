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
	"ctlplne.dev/cratectl/internal/testnet"
	"ctlplne.dev/cratectl/internal/upstream"
)

// conanSignPlugin is a publisher's Conan package signing plugin: it signs
// the pkgsign-manifest.json Conan writes (the SHA-256 of every artifact) with
// the publisher's ECDSA key through openssl, and verifies that signature with
// the publisher's public key on download. cratectl only stores and serves the
// signature files, as metadata of each revision.
const conanSignPlugin = `import os
import subprocess
from conan.errors import ConanException

def sign(ref, artifacts_folder, signature_folder, **kwargs):
    manifest = os.path.join(signature_folder, "pkgsign-manifest.json")
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", os.environ["CRATECTL_SIGN_KEY"], "-out", manifest + ".sig", manifest], check=True)
    return [{"method": "openssl-dgst-sha256", "provider": "acme", "sign_artifacts": {"manifest": "pkgsign-manifest.json", "signature": "pkgsign-manifest.json.sig"}}]

def verify(ref, artifacts_folder, signature_folder, files, **kwargs):
    manifest = os.path.join(signature_folder, "pkgsign-manifest.json")
    checked = subprocess.run(["openssl", "dgst", "-sha256", "-verify", os.environ["CRATECTL_SIGN_PUB"], "-signature", manifest + ".sig", manifest], capture_output=True)
    if checked.returncode != 0:
        raise ConanException("the publisher's signature of %s does not verify" % ref)
`

// TestConanMetadataAndSignaturesWithStockClient uploads a recipe and package
// with metadata files and the signature files of a publisher's signing
// plugin with stock Conan 2, then consumes them: revisions list their
// metadata, an install verifies the publisher's signatures and fails under
// another key, --metadata downloads the logs, metadata never changes once
// stored, and a proxy carries metadata and signatures from its remote.
func TestConanMetadataAndSignaturesWithStockClient(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Fatal("stock openssl is required for the publisher's signing plugin", err)
	}
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	const hosted, proxy = "conan-signed", "conan-signed-proxy"
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, admin.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader, credential := provision("conan-signed-reader"), provision("conan-signed-origin")
	// The proxy's remote is the hosted repository behind an origin path that
	// answers without cratectl's private no-store caching.
	const originBase = "/origin/"
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rest, ok := strings.CutPrefix(r.URL.Path, originBase)
		if !ok {
			s.ServeHTTP(w, r)
			return
		}
		forwarded := r.Clone(r.Context())
		forwarded.URL.Path = "/conan/" + hosted + "/" + rest
		forwarded.RequestURI = ""
		recorded := httptest.NewRecorder()
		s.ServeHTTP(recorded, forwarded)
		for k, v := range recorded.Header() {
			if k != "Cache-Control" && k != "Pragma" && k != "Expires" {
				w.Header()[k] = v
			}
		}
		w.WriteHeader(recorded.Code)
		_, _ = w.Write(recorded.Body.Bytes())
	})}}
	s.PublicURL = "http://" + listener.Addr().String()
	server.Start()
	defer server.Close()
	config := upstream.Config{URL: server.URL + originBase, Networks: s.PrivateUpstreamNetworks, CredentialRef: "conan-signed-origin"}
	s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = UpstreamCredential{Value: credential, AllowedURL: config.URL}
	mavenRepositories(t, s, admin, store.Repository{Name: hosted, Format: store.ConanFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: proxy, Format: store.ConanFormat, Mode: "proxy", Access: "tenant",
			Settings: store.RepositorySettings{Upstream: &config, Cache: store.CacheSettings{FreshSeconds: 1, StaleSeconds: 600, NegativeSeconds: 1}}})

	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil || os.WriteFile(path, []byte(body), 0600) != nil {
			t.Fatal("write", path, err)
		}
	}
	// The publisher's key and public key, and another publisher's public key,
	// in the PEM forms openssl dgst reads.
	keys := func(name string) (string, string) {
		t.Helper()
		fixture, err := crypt.NewCodeSigningFixture(name)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(private, "keys", name)
		write(filepath.Join(dir, "key.der"), string(fixture.KeyPKCS8))
		write(filepath.Join(dir, "leaf.der"), string(fixture.LeafDER))
		for _, args := range [][]string{{"pkey", "-inform", "DER", "-in", filepath.Join(dir, "key.der"), "-out", filepath.Join(dir, "key.pem")},
			{"x509", "-inform", "DER", "-in", filepath.Join(dir, "leaf.der"), "-pubkey", "-noout", "-out", filepath.Join(dir, "pub.pem")}} {
			if out, err := exec.Command(openssl, args...).CombinedOutput(); err != nil {
				t.Fatal("openssl", args, err, string(out))
			}
		}
		return filepath.Join(dir, "key.pem"), filepath.Join(dir, "pub.pem")
	}
	acmeKey, acmePub := keys("acme")
	_, roguePub := keys("rogue")

	type client struct{ home, token, pub string }
	newClient := func(name, token, pub string) client {
		t.Helper()
		c := client{home: filepath.Join(private, name), token: token, pub: pub}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		write(filepath.Join(c.home, "extensions", "plugins", "sign", "sign.py"), conanSignPlugin)
		return c
	}
	run := func(c client, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":" + filepath.Dir(openssl) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + c.home, "NO_PROXY=*", "no_proxy=*",
			"NO_COLOR=1", "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + c.token, "CRATECTL_SIGN_KEY=" + acmeKey, "CRATECTL_SIGN_PUB=" + c.pub}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(c client, dir string, args ...string) string {
		t.Helper()
		out, err := run(c, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	remote := func(c client, name string) {
		t.Helper()
		must(c, private, "remote", "add", name, server.URL+"/conan/"+name)
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
	}
	publisher := newClient("publisher", owner, acmePub)
	remote(publisher, hosted)
	t.Log("stock", strings.TrimSpace(must(publisher, private, "--version")))

	// The recipe writes a recipe metadata log when exported and a package
	// metadata log when packaged; the publisher signs both revisions.
	recipe := filepath.Join(private, "recipe")
	write(filepath.Join(recipe, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Signed(ConanFile):
    name = "signed"
    version = "1.0"

    def export(self):
        save(self, os.path.join(self.recipe_metadata_folder, "logs", "export.log"), "exported by acme\n")

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "signed.txt"), "signed payload\n")
        save(self, os.path.join(self.package_metadata_folder, "logs", "build.log"), "built by acme\n")
`)
	must(publisher, recipe, "create", ".")
	// Conan 2.35 signs only on request, before the upload.
	if out := must(publisher, recipe, "cache", "sign", "signed/1.0:*"); strings.Contains(out, "error") {
		t.Fatal("conan cache sign", out)
	}
	must(publisher, recipe, "upload", "signed/1.0", "-r", hosted, "-c")

	// The stored revisions list their metadata and signature files.
	get := func(name, path string) *httptest.ResponseRecorder {
		t.Helper()
		return nugetHTTP(t, s, reader, http.MethodGet, "/conan/"+name+"/v2/conans/signed/1.0/_/_/"+path, nil, "")
	}
	var latest struct {
		Revision string `json:"revision"`
	}
	if w := get(hosted, "latest"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &latest) != nil || latest.Revision == "" {
		t.Fatal("latest recipe revision", w.Code, w.Body.String())
	}
	files := func(name, path string) map[string]any {
		t.Helper()
		var listing struct {
			Files map[string]any `json:"files"`
		}
		if w := get(name, path); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
			t.Fatal("revision files", name, path, w.Code, w.Body.String())
		}
		return listing.Files
	}
	recipeFiles := files(hosted, "revisions/"+latest.Revision+"/files")
	for _, name := range []string{"conanfile.py", "conanmanifest.txt", "metadata/logs/export.log", "metadata/sign/pkgsign-manifest.json", "metadata/sign/pkgsign-manifest.json.sig", "metadata/sign/pkgsign-signatures.json"} {
		if _, ok := recipeFiles[name]; !ok {
			t.Fatal("the recipe revision does not list", name, recipeFiles)
		}
	}
	if w := get(hosted, "revisions/"+latest.Revision+"/files/metadata/logs/export.log"); w.Code != 200 || w.Body.String() != "exported by acme\n" {
		t.Fatal("recipe metadata file", w.Code, w.Body.String())
	}

	// A consumer verifying the publisher's signatures installs; one trusting
	// another publisher's key cannot.
	consumer := newClient("consumer", reader, acmePub)
	remote(consumer, hosted)
	if out := must(consumer, private, "install", "--requires=signed/1.0", "-r", hosted); !strings.Contains(out, "[Package sign] Checksum verified") {
		t.Fatal("install did not verify the publisher's signatures", out)
	}
	rogue := newClient("rogue", reader, roguePub)
	remote(rogue, hosted)
	if out, err := run(rogue, private, "install", "--requires=signed/1.0", "-r", hosted); err == nil || !strings.Contains(out, "does not verify") {
		t.Fatal("a signature under another key was accepted", err, out)
	}
	// --metadata downloads the logs.
	logs := newClient("logs", reader, acmePub)
	remote(logs, hosted)
	must(logs, private, "download", "signed/1.0", "-r", hosted, "--metadata=logs/*")
	folder := strings.TrimSpace(must(logs, private, "cache", "path", "signed/1.0#"+latest.Revision, "--folder=metadata"))
	if got, err := os.ReadFile(filepath.Join(folder, "logs", "export.log")); err != nil || string(got) != "exported by acme\n" {
		t.Fatal("downloaded recipe metadata", err, string(got))
	}
	// Stored metadata never changes: an upload of other bytes is refused.
	published := strings.TrimSpace(must(publisher, private, "cache", "path", "signed/1.0#"+latest.Revision, "--folder=metadata"))
	write(filepath.Join(published, "logs", "export.log"), "rewritten\n")
	if out, err := run(publisher, private, "upload", "signed/1.0", "-r", hosted, "--metadata=logs/*", "-c"); err == nil {
		t.Fatal("changed metadata replaced the stored file", out)
	}
	if w := get(hosted, "revisions/"+latest.Revision+"/files/metadata/logs/export.log"); w.Code != 200 || w.Body.String() != "exported by acme\n" {
		t.Fatal("stored metadata changed", w.Code, w.Body.String())
	}

	// A proxy carries its remote's metadata and signature files: a verifying
	// consumer installs through it and downloads the logs.
	proxied := newClient("proxied", reader, acmePub)
	remote(proxied, proxy)
	if out := must(proxied, private, "install", "--requires=signed/1.0", "-r", proxy); !strings.Contains(out, "[Package sign] Checksum verified") {
		t.Fatal("install through the proxy did not verify the publisher's signatures", out)
	}
	if _, ok := files(proxy, "revisions/"+latest.Revision+"/files")["metadata/sign/pkgsign-manifest.json.sig"]; !ok {
		t.Fatal("the proxy does not list the remote's signature")
	}
	proxiedLogs := newClient("proxied-logs", reader, acmePub)
	remote(proxiedLogs, proxy)
	must(proxiedLogs, private, "download", "signed/1.0", "-r", proxy, "--metadata=logs/*")
	folder = strings.TrimSpace(must(proxiedLogs, private, "cache", "path", "signed/1.0#"+latest.Revision, "--folder=metadata"))
	if got, err := os.ReadFile(filepath.Join(folder, "logs", "export.log")); err != nil || string(got) != "exported by acme\n" {
		t.Fatal("recipe metadata through the proxy", err, string(got))
	}
}
