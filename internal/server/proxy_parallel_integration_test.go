//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testarchive"
	"ctlplne.dev/cratectl/internal/upstream"
)

// parallelFormat is a format whose proxy binds a download to what the source's
// index said about it.
type parallelFormat struct {
	name string
	// source is the address of a hosted repository as a proxy's source.
	source string
	// publish uploads the package number n and returns its bytes.
	publish func(repo string, n int) []byte
	// find asks a repository for the address of that package, as a client does.
	find func(repo string, n int) string
}

func uploadForm(t *testing.T, field, name string, body []byte, values ...[2]string) (string, string) {
	t.Helper()
	var out bytes.Buffer
	form := multipart.NewWriter(&out)
	for _, v := range values {
		if err := form.WriteField(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	part, err := form.CreateFormFile(field, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(body); err != nil || form.Close() != nil {
		t.Fatal("form", err)
	}
	return out.String(), form.FormDataContentType()
}

// Clients download the packages of a project side by side. A proxy that has none
// of them yet, a group with that proxy and a proxy that is asked for everything
// again serve each of them at the first request, also when the source forbids
// resting on an earlier answer, as cratectl itself does.
func TestProxiesServeManyPackagesAtTheFirstRequest(t *testing.T) {
	s, _, token, admin := schemaServer(t)
	origin := httptest.NewServer(s)
	t.Cleanup(origin.Close)
	s.PublicURL, s.PrivateUpstreamNetworks = origin.URL, []string{"127.0.0.1/32"}
	outer := t
	send := func(want int, method, path, body string, header ...string) string {
		t.Helper()
		w := mavenHTTP(t, s, token, method, strings.TrimPrefix(path, origin.URL), body, header...)
		if w.Code != want {
			t.Error(method, path, w.Code, "want", want, strings.TrimSpace(w.Body.String()[:min(w.Body.Len(), 400)]))
		}
		return w.Body.String()
	}
	found := func(repo, text, pattern string) string {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if m == nil {
			t.Error("nothing in the answer of", repo, "for", pattern, text[:min(len(text), 400)])
			return ""
		}
		return m[1]
	}
	var snapshots sync.Map
	word := func(n int) string { return "words" + string(rune('a'+n)) }
	formats := []parallelFormat{
		{"conda", "/conda/%s/", func(repo string, n int) []byte {
			path, body := condaModernFixture(t, []string{"noarch", "linux-64"}[n%2], word(n), "1.0.0", "h0_0", 0, word(n))
			send(201, "PUT", "/conda/"+repo+"/"+path, string(body))
			return body
		}, func(repo string, n int) string {
			// One channel address is good for the whole environment. A hosted
			// repository has just the one.
			if strings.HasPrefix(repo, "vault") {
				return "/conda/" + repo + "/" + []string{"noarch", "linux-64"}[n%2] + "/" + word(n) + "-1.0.0-h0_0.conda"
			}
			once, _ := snapshots.LoadOrStore(repo, sync.OnceValue(func() string {
				var snapshot struct{ Channel string }
				if err := json.Unmarshal([]byte(send(200, "GET", "/conda/"+repo+"/snapshot.json?subdir=linux-64", "")), &snapshot); err != nil {
					t.Error(err)
				}
				return snapshot.Channel
			}))
			return once.(func() string)() + []string{"noarch", "linux-64"}[n%2] + "/" + word(n) + "-1.0.0-h0_0.conda"
		}},
		{"cran", "/cran/%s/", func(repo string, n int) []byte {
			body := cranSource(t, word(n), "1.0", "", word(n))
			send(201, "PUT", "/cran/"+repo+"/src/contrib/"+word(n)+"_1.0.tar.gz", string(body))
			return body
		}, func(repo string, n int) string {
			index := send(200, "GET", "/cran/"+repo+"/src/contrib/PACKAGES", "")
			if strings.HasPrefix(repo, "vault") {
				return "/cran/" + repo + "/src/contrib/" + word(n) + "_1.0.tar.gz?" + crypt.Digest([]byte(index))
			}
			return "/cran/" + repo + "/src/contrib/" + found(repo, index, `(?s)Package: `+word(n)+`\n.*?Path: (\S+)`) + "/" + word(n) + "_1.0.tar.gz"
		}},
		{"composer", "/composer/%s/", func(repo string, n int) []byte {
			body := composerArchive(t, "cratectl/"+word(n), "1.0.0", "", word(n))
			send(201, "PUT", "/composer/"+repo+"/dist/cratectl/"+word(n)+"/1.0.0.zip", string(body))
			return body
		}, func(repo string, n int) string {
			return strings.ReplaceAll(found(repo, send(200, "GET", "/composer/"+repo+"/p2/cratectl/"+word(n)+".json", ""), `"url":"([^"]+)"`), `\/`, "/")
		}},
		{store.HelmFormat, "/helm/%s/", func(repo string, n int) []byte {
			body := testarchive.TarGz([2]string{word(n) + "/Chart.yaml", "apiVersion: v2\nname: " + word(n) + "\nversion: 1.0.0\n"}, [2]string{word(n) + "/templates/NOTES.txt", word(n)})
			send(201, "PUT", "/helm/"+repo+"/charts/"+word(n)+"-1.0.0.tgz", string(body))
			return body
		}, func(repo string, n int) string {
			return "/helm/" + repo + "/" + strings.TrimPrefix(found(repo, send(200, "GET", "/helm/"+repo+"/index.yaml", ""), `"([^"]*`+word(n)+`-1\.0\.0\.tgz)"`), origin.URL+"/helm/"+repo+"/")
		}},
		{store.PubFormat, "/pub/%s/", func(repo string, n int) []byte {
			body := testarchive.TarGz([2]string{"pubspec.yaml", "name: " + word(n) + "\nversion: 1.0.0\nenvironment:\n  sdk: ^3.0.0\n"}, [2]string{"lib/" + word(n) + ".dart", "// " + word(n) + "\n"})
			var upload struct {
				URL    string
				Fields map[string]string
			}
			if err := json.Unmarshal([]byte(send(200, "GET", "/pub/"+repo+"/api/packages/versions/new", "")), &upload); err != nil {
				t.Fatal(err)
			}
			values := [][2]string{}
			for key, value := range upload.Fields {
				values = append(values, [2]string{key, value})
			}
			form, kind := uploadForm(t, "file", "package.tar.gz", body, values...)
			w := mavenHTTP(t, s, token, "POST", strings.TrimPrefix(upload.URL, origin.URL), form, "Content-Type", kind)
			if w.Code/100 > 3 {
				t.Fatal("upload", w.Code, w.Body.String())
			}
			send(200, "GET", w.Header().Get("Location"), "")
			return body
		}, func(repo string, n int) string {
			return found(repo, send(200, "GET", "/pub/"+repo+"/api/packages/"+word(n), ""), `"archive_url":"([^"]+)"`)
		}},
		{store.RubyGemsFormat, "/rubygems/%s/", func(repo string, n int) []byte {
			spec := "--- !ruby/object:Gem::Specification\nname: " + word(n) + "\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\nplatform: ruby\nauthors:\n- Example\ndate: 2026-12-03 00:00:00.000000000 Z\ndependencies: []\nfiles:\n- lib/words.rb\nlicenses:\n- MIT\nrequire_paths:\n- lib\nrubygems_version: 3.0.3.1\nspecification_version: 4\nsummary: Words\n"
			metadata, data := testarchive.Gzip([]byte(spec)), testarchive.TarGz([2]string{"lib/words.rb", "# " + word(n) + "\n"})
			body := testarchive.Tar([2]string{"metadata.gz", string(metadata)}, [2]string{"data.tar.gz", string(data)},
				[2]string{"checksums.yaml.gz", string(testarchive.Gzip([]byte("---\nSHA256:\n  metadata.gz: " + crypt.Digest(metadata) + "\n  data.tar.gz: " + crypt.Digest(data) + "\n")))})
			send(200, "POST", "/rubygems/"+repo+"/api/v1/gems", string(body), "Content-Type", "application/octet-stream")
			return body
		}, func(repo string, n int) string {
			found(repo, send(200, "GET", "/rubygems/"+repo+"/info/"+word(n), ""), `(checksum:[0-9a-f]{64})`)
			return "/rubygems/" + repo + "/gems/" + word(n) + "-1.0.0.gem"
		}},
		{store.AnsibleFormat, "/ansible/%s/", func(repo string, n int) []byte {
			readme := "# " + word(n) + "\n"
			listed, _ := json.Marshal(map[string]any{"format": 1, "files": []map[string]any{{"name": ".", "ftype": "dir", "chksum_type": nil, "chksum_sha256": nil, "format": 1},
				{"name": "README.md", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": crypt.Digest([]byte(readme)), "format": 1}}})
			manifest, _ := json.Marshal(map[string]any{"format": 1, "collection_info": map[string]any{"namespace": "demo", "name": word(n), "version": "1.0.0", "dependencies": map[string]any{}},
				"file_manifest_file": map[string]any{"name": "FILES.json", "ftype": "file", "chksum_type": "sha256", "chksum_sha256": crypt.Digest(listed), "format": 1}})
			body := testarchive.TarGz([2]string{"MANIFEST.json", string(manifest)}, [2]string{"FILES.json", string(listed)}, [2]string{"README.md", readme})
			form, kind := uploadForm(t, "file", "demo-"+word(n)+"-1.0.0.tar.gz", body, [2]string{"sha256", crypt.Digest(body)})
			send(202, "POST", "/ansible/"+repo+"/v3/artifacts/collections/", form, "Content-Type", kind)
			return body
		}, func(repo string, n int) string {
			return found(repo, send(200, "GET", "/ansible/"+repo+"/v3/collections/demo/"+word(n)+"/versions/1.0.0/", ""), `"download_url":"([^"]+)"`)
		}},
		{"nuget", "/nuget/%s/flat/", func(repo string, n int) []byte {
			body := nugetPackage(t, word(n), "1.0.0", "", word(n))
			form, kind := nugetMultipart(t, body, 0)
			send(201, "PUT", "/nuget/"+repo+"/api/v2/package", string(form), "Content-Type", kind, "X-NuGet-ApiKey", token)
			return body
		}, func(repo string, n int) string {
			found(repo, send(200, "GET", "/nuget/"+repo+"/flat/"+word(n)+"/index.json", ""), `"(1\.0\.0)"`)
			return "/nuget/" + repo + "/flat/" + word(n) + "/1.0.0/" + word(n) + ".1.0.0.nupkg"
		}},
	}
	const packages = 8
	for n, f := range formats {
		outer.Run(f.name, func(sub *testing.T) {
			// The functions above report to the format that is being tested.
			t = sub
			defer func() { t = outer }()
			vault, mirror, member, group := fmt.Sprintf("vault-%d", n), fmt.Sprintf("mirror-%d", n), fmt.Sprintf("member-%d", n), fmt.Sprintf("all-%d", n)
			source := origin.URL + fmt.Sprintf(f.source, vault)
			s.UpstreamCredentials[admin.Tenant+"/"+vault] = UpstreamCredential{Value: token, AllowedURL: source}
			proxy := func(name string) store.Repository {
				return store.Repository{Name: name, Format: f.name, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
					Upstream: &upstream.Config{URL: source, Networks: s.PrivateUpstreamNetworks, CredentialRef: vault},
					Cache:    store.CacheSettings{FreshSeconds: 600, NegativeSeconds: 1, AllowNoStore: true, RequireChecksum: f.name == "conda" || f.name == "cran" || f.name == "composer"}}}
			}
			mavenRepositories(t, s, admin, store.Repository{Name: vault, Format: f.name, Mode: "hosted", Access: "restricted"}, proxy(mirror), proxy(member),
				store.Repository{Name: group, Format: f.name, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{member}}})
			digests := make([]string, packages)
			for n := range packages {
				digests[n] = crypt.Digest(f.publish(vault, n))
			}
			if t.Failed() {
				t.FailNow()
			}
			for _, round := range []string{mirror, group, mirror} {
				begin := make(chan struct{})
				var all sync.WaitGroup
				for n := range packages {
					all.Go(func() {
						<-begin
						address := strings.TrimPrefix(f.find(round, n), origin.URL)
						if !strings.HasPrefix(address, "/") {
							t.Error("no address for", round, word(n), address)
							return
						}
						w := mavenHTTP(t, s, token, "GET", address, "")
						if w.Code != 200 || crypt.Digest(w.Body.Bytes()) != digests[n] {
							t.Error(round, address, w.Code, w.Body.Len(), strings.TrimSpace(w.Body.String()[:min(w.Body.Len(), 300)]))
						}
					})
				}
				close(begin)
				all.Wait()
			}
			// An address is good as long as the source says the same.
			snapshots.Clear()
			for _, repo := range []string{vault, mirror, group} {
				first := f.find(repo, 0)
				for range 3 {
					snapshots.Clear()
					if again := f.find(repo, 0); again != first {
						t.Fatal("the same package has another address in", repo, first, again)
					}
				}
			}
		})
	}
}
