//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// Stock pip and twine with only selected projects of a restricted repository:
// they install and upload inside the selection and nothing outside it, also
// through a group, and lose it when the selector is revoked. An upload names
// its project only in its form, so a selected writer's upload is judged by
// what the form and the archive say.
func TestSelectorsScopePyPIProjectsWithStockPipAndTwine(t *testing.T) {
	root, _ := filepath.Abs("../..")
	client := func(name string) string {
		t.Helper()
		if found, err := exec.LookPath(name); err == nil {
			return found
		}
		path := filepath.Join(root, ".cache/cratectl-clients-venv/bin", name)
		if _, err := os.Stat(path); err != nil {
			t.Fatal("stock", name, "is required; integration never silently skips", err)
		}
		return path
	}
	pip, twine := client("pip"), client("twine")
	p, done := newReplicationPairWithIdentity(t, "pypi-selectors-other")
	defer done()
	p.s.PublicURL = p.base
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "py-vault", Format: "pypi", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "py-all", Format: "pypi", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"py-vault"}}})
	reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "project-reader", "reader")
	writer := galleryToken(t, p.ownerDSN, p.source.Tenant, "project-writer", "writer")
	private := t.TempDir()
	run := func(token, program string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Dir = private
		cmd.Env = []string{"PATH=" + filepath.Dir(program) + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_CONFIG_FILE=/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1", "PIP_RETRIES=0", "PIP_CERT=" + p.caFile,
			"TWINE_CERT=" + p.caFile, "TWINE_USERNAME=token", "TWINE_PASSWORD=" + token, "TWINE_NON_INTERACTIVE=1"}
		out, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(out), token, "[redacted]"), err
	}
	upload := func(token, name, version string) (string, error) {
		t.Helper()
		file, data := pythonWheel(t, name, version, "", "value = '"+name+" "+version+"'\n")
		path := filepath.Join(t.TempDir(), file)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return run(token, twine, "upload", "--repository-url", p.base+"/pypi/py-vault/", path)
	}
	download := func(why, token, repo, name string, want bool) {
		t.Helper()
		dest := t.TempDir()
		out, err := run(token, pip, "download", "--no-cache-dir", "--no-deps", "--only-binary", ":all:", "--dest", dest,
			"--index-url", strings.Replace(p.base, "://", "://token:"+token+"@", 1)+"/pypi/"+repo+"/simple/", name+"==1.0.0")
		if (err == nil) != want {
			t.Fatal(why, name, err, out)
		}
		file, data := pythonWheel(t, name, "1.0.0", "", "value = '"+name+" 1.0.0'\n")
		if want && !bytes.Equal(mustRead(t, filepath.Join(dest, file)), data) {
			t.Fatal(why, name, "wrong bytes")
		}
	}
	for _, name := range []string{"acme_words", "acme_wordsmith", "secret"} {
		if out, err := upload(p.sourceOwner, name, "1.0.0"); err != nil {
			t.Fatal("upload", name, err, out)
		}
	}
	selectors := func(actor string, list ...store.PathSelector) {
		t.Helper()
		if err := p.s.DB.SetPathGrants(t.Context(), p.source, "py-vault", actor, list); err != nil {
			t.Fatal(err)
		}
	}
	get := func(token, path string) *httptest.ResponseRecorder {
		t.Helper()
		return galleryRequest(p.s, token, "GET", path, nil)
	}

	download("before a selector", reader, "py-vault", "acme_words", false)
	selectors("project-reader", store.PathSelector{Selector: "acme-words/"})
	download("inside the selection", reader, "py-vault", "acme_words", true)
	download("through a group", reader, "py-all", "acme_words", true)
	for _, name := range []string{"acme_wordsmith", "secret"} {
		download("outside the selection", reader, "py-vault", name, false)
		download("outside the selection through a group", reader, "py-all", name, false)
	}
	secret, _ := pythonWheel(t, "secret", "1.0.0", "", "value = 'secret 1.0.0'\n")
	for _, path := range []string{"", "simple/", "simple", "simple/secret/", "simple/Secret/", "simple/acme-words/../secret/", "files/" + secret, "files/" + secret + ".metadata", "search?q=words"} {
		for _, repo := range []string{"py-vault", "py-all"} {
			w := get(reader, "/pypi/"+repo+"/"+path)
			if body := w.Body.String(); w.Code == http.StatusOK && (repo == "py-vault" || strings.Contains(body, "secret") || strings.Contains(body, "words")) {
				t.Fatal("a selected reader read outside its selection", repo, path, body)
			}
		}
	}
	if w := get(reader, "/api/v1/search?q=words"); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "py-vault") {
		t.Fatal("search shows a selected project", w.Code, w.Body.String())
	}

	if out, err := upload(writer, "acme_tools", "1.0.0"); err == nil {
		t.Fatal("uploaded without a selector", out)
	}
	selectors("project-writer", store.PathSelector{Selector: "acme-words/"})
	if out, err := upload(writer, "acme_words", "2.0.0"); err == nil {
		t.Fatal("uploaded to a project it may only read", out)
	}
	selectors("project-writer", store.PathSelector{Selector: "acme-tools/", Write: true}, store.PathSelector{Selector: "acme-words/"})
	if out, err := upload(writer, "acme_tools", "1.0.0"); err != nil {
		t.Fatal("upload inside a writable selection", err, out)
	}
	for _, name := range []string{"acme_words", "acme_toolsmith", "secret"} {
		if out, err := upload(writer, name, "2.0.0"); err == nil {
			t.Fatal("uploaded outside the writable selection", name, out)
		}
	}
	// A form that names a writable project does not carry another one's file,
	// and the unnamed request opens nothing but the upload.
	file, data := pythonWheel(t, "secret", "2.0.0", "", "value = 'forged'\n")
	var form bytes.Buffer
	body := multipart.NewWriter(&form)
	for field, value := range map[string]string{":action": "file_upload", "name": "acme-tools", "version": "2.0.0"} {
		if err := body.WriteField(field, value); err != nil {
			t.Fatal(err)
		}
	}
	part, err := body.CreateFormFile("content", file)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write(data)
	_ = body.Close()
	r := httptest.NewRequest("POST", "/pypi/py-vault/", &form)
	r.Header.Set("Authorization", "Bearer "+writer)
	r.Header.Set("Content-Type", body.FormDataContentType())
	forged := httptest.NewRecorder()
	p.s.ServeHTTP(forged, r)
	if forged.Code < 400 {
		t.Fatal("a form carried another project's file", forged.Code)
	}
	if w := get(p.sourceOwner, "/pypi/py-vault/simple/secret/"); strings.Contains(w.Body.String(), "2.0.0") {
		t.Fatal("the forged file was published")
	}
	if w := get(writer, "/pypi/py-vault/"); w.Code == http.StatusOK {
		t.Fatal("the unnamed path is readable")
	}
	selectors("project-reader", store.PathSelector{Selector: `csel:format == "pypi" and path =~ "/acme-tools/.*"`})
	download("an expression", reader, "py-all", "acme_tools", true)
	download("outside the expression", reader, "py-vault", "acme_words", false)
	selectors("project-reader")
	download("after revocation", reader, "py-vault", "acme_tools", false)
}
