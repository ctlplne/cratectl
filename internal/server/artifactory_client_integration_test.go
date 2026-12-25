//go:build integration && jf_agent

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Two CI jobs use the stock JFrog CLI for their files and their build
// information. The first uploads a library and records its build. The second
// downloads the library, uploads an application made with it, adds what Git and
// the environment say, and records its build. The dependency graph then answers
// which builds a library reaches, and a variable that looks like a credential is
// not kept. A build that names a file nobody uploaded is refused, as is another
// build under a number that is taken, while the same one sent again is not.
// Grants, tenants and denials hold for uploads, downloads and builds.
func TestJFBuildInformationOfTwoJobs(t *testing.T) {
	git := stockTool(t, "git")
	p, done := newReplicationPairWithIdentity(t, "jf-builds")
	defer done()
	var mu sync.Mutex
	deploys, last := map[string]int{}, []byte(nil)
	watch := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == "CONNECT" || r.Host != "127.0.0.1:38443" {
			w.WriteHeader(403)
			return true
		}
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPut {
			deploys[r.Header.Get("X-Checksum-Deploy")]++
		}
		if r.URL.Path == artifactoryBuildEndpoint {
			var body bytes.Buffer
			if _, err := body.ReadFrom(http.MaxBytesReader(w, r.Body, 1<<20)); err != nil {
				w.WriteHeader(413)
				return true
			}
			last = body.Bytes()
			r.Body = http.NoBody
			r = r.Clone(r.Context())
			p.s.ServeHTTP(w, withBody(r, last))
			return true
		}
		return false
	}
	p.intercept.Store(&watch)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "libs", Format: "generic", Mode: "hosted", Access: "restricted"})
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "libs", Format: "generic", Mode: "hosted", Access: "tenant"})
	writer, reader := galleryToken(t, p.ownerDSN, p.source.Tenant, "ci", "writer"), galleryToken(t, p.ownerDSN, p.source.Tenant, "ci-reader", "reader")
	stranger := galleryToken(t, p.ownerDSN, p.source.Tenant, "ci-stranger", "writer")
	galleryGrant(t, p.s, p.source, "libs", "ci", true, true)
	galleryGrant(t, p.s, p.source, "libs", "ci-reader", true, false)

	archive := func(name, text string) []byte {
		t.Helper()
		var out bytes.Buffer
		z := zip.NewWriter(&out)
		// Large enough for the client to ask first whether the server has it.
		for file, body := range map[string]string{name + ".txt": text} {
			w, err := z.CreateHeader(&zip.FileHeader{Name: file, Method: zip.Store})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(strings.Repeat(body+"\n", 2000))); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		return out.Bytes()
	}
	library, application := archive("lib", "the words of the library"), archive("app", "the application with its library")

	// job is one CI job: a fresh home and a checkout.
	type job struct {
		*jfPluginClient
		number string
	}
	begin := func(token, number string) job {
		t.Helper()
		c := newJFPluginClient(t, p.base, p.caFile, token)
		c.env = append(c.env, "DATABASE_PASSWORD=not-for-the-record", "CI_JOB_NAME=package", "JFROG_CLI_BUILD_URL=https://ci.example/jobs/"+number)
		return job{c, number}
	}
	must := func(j job, args ...string) {
		t.Helper()
		if out, err := j.attempt("", args...); err != nil {
			t.Fatal("jf", args, err, out)
		}
	}
	const server = "--server-id=cratectl-plugins"
	first := begin(writer, "1")
	lifecycleFile(t, first.home, "lib.zip", library)
	must(first, "rt", "upload", "lib.zip", "libs/lib/1.0/", "--build-name=lib", "--build-number=1", server)
	must(first, "rt", "build-publish", "lib", "1", server)

	second := begin(writer, "7")
	must(second, "rt", "download", "libs/lib/1.0/lib.zip", "deps/", "--flat=true", "--fail-no-op", "--build-name=app", "--build-number=7", server)
	if got := mustRead(t, filepath.Join(second.home, "deps", "lib.zip")); !bytes.Equal(got, library) {
		t.Fatal("the downloaded library", len(got))
	}
	checkout := filepath.Join(second.home, "checkout")
	for _, args := range [][]string{{"init", "-q", "-b", "main", checkout}, {"-C", checkout, "remote", "add", "origin", "https://robot:hidden-word@git.example/app.git"},
		{"-C", checkout, "-c", "user.name=ci", "-c", "user.email=ci@example.com", "commit", "-q", "--allow-empty", "-m", "Release"}} {
		cmd := exec.Command(git, args...)
		cmd.Env = append(second.env, "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("git", err, string(out))
		}
	}
	lifecycleFile(t, second.home, "app.zip", application)
	must(second, "rt", "upload", "app.zip", "libs/app/1.0/", "--build-name=app", "--build-number=7", server)
	must(second, "rt", "build-add-git", "app", "7", checkout, server)
	must(second, "rt", "build-collect-env", "app", "7")
	must(second, "rt", "build-publish", "app", "7", "--env-exclude=NOTHING", server)
	mu.Lock()
	if deploys["true"] == 0 {
		t.Error("the client never asked whether the server has a file already")
	}
	published := bytes.Clone(last)
	mu.Unlock()
	if !bytes.Contains(published, []byte("not-for-the-record")) {
		t.Fatal("the client sent no credential that could be dropped")
	}

	get := func(token, path string, want int, value any) {
		t.Helper()
		w := mavenHTTP(t, p.s, token, "GET", path, "")
		if w.Code != want || want == 200 && json.Unmarshal(w.Body.Bytes(), value) != nil {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	var build store.Build
	get(reader, "/api/v1/builds?name=app&number=7", 200, &build)
	info := string(build.Info)
	if len(build.Entries) != 2 || build.DroppedProperties == 0 || strings.Contains(info, "not-for-the-record") || strings.Contains(info, "hidden-word") ||
		!strings.Contains(info, "git.example/app.git") || !strings.Contains(info, "CI_JOB_NAME") {
		t.Fatal("the recorded build", build.Entries, build.DroppedProperties, info)
	}
	for _, e := range build.Entries {
		want := map[string]string{"output": "app/1.0/app.zip " + crypt.Digest(application), "dependency": "lib/1.0/lib.zip " + crypt.Digest(library)}[e.Role]
		if e.Repository != "libs" || e.Path+" "+e.Digest != want {
			t.Fatal("a recorded file", e, "want", want)
		}
	}
	w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/graph?digest="+crypt.Digest(library)+"&depth=3", "")
	if text := w.Body.String(); w.Code != 200 || !strings.Contains(text, `"name":"lib","number":"1"`) || !strings.Contains(text, `"name":"app","number":"7"`) {
		t.Fatal("what the library reaches", w.Code, text)
	}
	var properties struct {
		Properties map[string]string `json:"properties"`
	}
	get(reader, "/api/v1/repositories/libs/properties?path="+url.QueryEscape("app/1.0/app.zip"), 200, &properties)
	if properties.Properties["build.name"] != "app" || properties.Properties["build.number"] != "7" {
		t.Fatal("the properties of the uploaded file", properties)
	}

	// The same build again, as after a lost answer, and another one under its number.
	put := func(token string, body []byte) int {
		return mavenHTTP(t, p.s, token, "PUT", artifactoryBuildEndpoint, string(body)).Code
	}
	// changed is what the client sent with some of its text replaced.
	changed := func(pairs ...string) []byte {
		t.Helper()
		body := string(published)
		for n := 0; n < len(pairs); n += 2 {
			if !strings.Contains(body, pairs[n]) {
				t.Fatal("the client did not send", pairs[n], body)
			}
			body = strings.ReplaceAll(body, pairs[n], pairs[n+1])
		}
		return []byte(body)
	}
	if code := put(writer, published); code != 204 {
		t.Fatal("the same build again", code)
	}
	if code := put(writer, changed(`"app.zip"`, `"application.zip"`)); code != 409 {
		t.Fatal("another build under a number that is taken", code)
	}
	if code := put(reader, published); code != 403 {
		t.Fatal("a reader recorded a build", code)
	}
	for what, text := range map[string]string{"output": crypt.Digest(application), "dependency": legacySum("sha1", string(library))} {
		if code := put(writer, changed(`"7"`, `"8"`, text, strings.Repeat("0", len(text)))); code != 409 {
			t.Fatal("a build with an unknown", what, code)
		}
	}

	// Who may do what.
	refused := begin(reader, "9")
	lifecycleFile(t, refused.home, "more.zip", library)
	if out, err := refused.attempt("", "rt", "upload", "more.zip", "libs/more/", server); err == nil || !strings.Contains(out, "403") {
		t.Fatal("a reader uploaded", err, out)
	}
	for who, token := range map[string]string{"a stranger": stranger, "another tenant": p.replicaReader} {
		c := begin(token, "10")
		if out, err := c.attempt("", "rt", "download", "libs/lib/1.0/lib.zip", "got/", "--flat=true", "--fail-no-op", server); err == nil {
			t.Fatal(who, "downloaded", out)
		}
	}
	p.deny("libs", "lib/1.0/lib.zip", crypt.Digest(library))
	if out, err := begin(reader, "11").attempt("", "rt", "download", "libs/lib/1.0/lib.zip", "got/", "--flat=true", "--fail-no-op", server); err == nil {
		t.Fatal("a denied file was downloaded", out)
	}
	if out, err := begin(reader, "12").attempt("", "rt", "download", "libs/app/1.0/app.zip", "got/", "--flat=true", "--fail-no-op", server); err != nil {
		t.Fatal("another file beside a denied one", err, out)
	}
}

// withBody gives a request a body that was read before.
func withBody(r *http.Request, body []byte) *http.Request {
	r.Body, r.ContentLength = http.NoBody, int64(len(body))
	if len(body) > 0 {
		r.Body = readCloser{bytes.NewReader(body)}
	}
	return r
}

type readCloser struct{ *bytes.Reader }

func (readCloser) Close() error { return nil }
