//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Build a real distribution with the stock JDK. Nothing loads plugin code.
func jetBrainsFixture(t *testing.T, id, version, since, until, dependency string, bundled bool) []byte {
	t.Helper()
	jar, err := exec.LookPath("jar")
	if err != nil {
		t.Fatal("JDK jar is required", err)
	}
	root := t.TempDir()
	write := func(name, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(target string, files ...string) {
		t.Helper()
		args := []string{"--create", "--file", target}
		if target == "plugin.zip" {
			args = append(args, "--no-manifest")
		}
		cmd := exec.CommandContext(t.Context(), jar, append(args, files...)...)
		cmd.Dir = root
		cmd.Env = []string{"HOME=" + root, "PATH=/usr/bin:/bin", "JAVA_HOME=" + filepath.Dir(filepath.Dir(jar))}
		if err := cmd.Run(); err != nil {
			t.Fatal("stock jar creation", err)
		}
	}
	attrs := ""
	if until != "" {
		attrs = ` until-build="` + until + `"`
	}
	depends := "<depends>com.intellij.modules.platform</depends>"
	if dependency != "" {
		depends += "<depends>" + dependency + "</depends>"
	}
	write("META-INF/plugin.xml", `<idea-plugin><id>`+id+`</id><name>Owned `+id+`</name><version>`+version+`</version><vendor>cratectl</vendor><description>A local gallery test resource</description><idea-version since-build="`+since+`"`+attrs+`/>`+depends+`</idea-plugin>`)
	write("resources/fixture.txt", id+" "+version+"\n")
	write("fixture/lib/plugin.jar", "")
	target := "fixture/lib/plugin.jar"
	run(target, "META-INF/plugin.xml", "resources/fixture.txt")
	if bundled {
		write("resources/library.txt", "bundled dependency")
		run("fixture/lib/library.jar", "resources/library.txt")
		target = "plugin.zip"
		run(target, "fixture/lib/plugin.jar", "fixture/lib/library.jar")
	}
	b, err := os.ReadFile(filepath.Join(root, target))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func galleryRead(t *testing.T, ca, reader, url string) []byte {
	t.Helper()
	home := t.TempDir()
	header := filepath.Join(home, "reader.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+reader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "curl", "--silent", "--fail", "--noproxy", "*", "--max-time", "10", "--cacert", ca, "--header", "@"+header, url)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	data, err := cmd.Output()
	if err != nil {
		t.Fatal("curl read", err)
	}
	return data
}

func TestJetBrainsPluginRepositoryLifecycle(t *testing.T) {
	const tenant, repo = "jetbrains-life", "private-plugins"
	const dep, app = "dev.cratectl.base", "dev.cratectl.editor"
	const base = "/jetbrains/" + repo + "/"
	f := newReclaimProcesses(t, tenant)
	files := map[string][]byte{}
	var old []string
	for _, release := range []struct{ version, since, until string }{{"1.9", "241.1", "241.*"}, {"1.10", "242", ""}} {
		for _, id := range []string{dep, app} {
			ext, dependency := ".jar", ""
			if id == app {
				ext, dependency = ".zip", dep
			}
			path := "plugins/" + id + "/" + release.version + ext
			files[path] = jetBrainsFixture(t, id, release.version, release.since, release.until, dependency, id == app)
			if release.version == "1.9" {
				old = append(old, path)
			}
		}
	}
	exerciseHostedLifecycle(f, tenant, "jetbrains", repo, files, old, old[:1], func(stage string, visible bool, reader string) {
		t.Helper()
		var search struct {
			Items []store.Artifact `json:"items"`
		}
		code, raw := f.request("GET", "/api/v1/search?format=jetbrains&package="+app+"&version=1.9", "", nil)
		if code != 0 || json.Unmarshal(raw, &search) != nil || len(search.Items) != map[bool]int{true: 1, false: 0}[visible] || visible && (search.Items[0].Path != old[1] || search.Items[0].Digest != crypt.Digest(files[old[1]])) {
			t.Fatal(stage, "CLI search", code, len(search.Items))
		}
		read := func(url string) []byte { return galleryRead(t, f.ca, reader, url) }
		for _, q := range []struct{ query, version, since, until string }{{"", "1.10", "242", ""}, {"?build=IU-241.100", "1.9", "241.1", "241.*"}, {"?build=242.1", "1.10", "242", ""}} {
			index := base + "updatePlugins.xml" + q.query
			if !visible && q.version == "1.9" {
				if code, _ := f.hosted("GET", index, nil); code != 404 {
					t.Fatal(stage, "withdrawn range advertised", code)
				}
				continue
			}
			var feed struct {
				XMLName xml.Name `xml:"plugins"`
				Plugins []struct {
					ID      string   `xml:"id,attr"`
					URL     string   `xml:"url,attr"`
					Version string   `xml:"version,attr"`
					Name    string   `xml:"name"`
					Depends []string `xml:"depends"`
					Range   struct {
						Since string `xml:"since-build,attr"`
						Until string `xml:"until-build,attr"`
					} `xml:"idea-version"`
				} `xml:"plugin"`
			}
			if err := xml.Unmarshal(read(f.url()+index), &feed); err != nil || len(feed.Plugins) != 2 {
				t.Fatal(stage, "gallery", len(feed.Plugins), err)
			}
			for n, p := range feed.Plugins {
				path := "plugins/" + p.ID + "/" + p.Version + []string{".jar", ".zip"}[n]
				want := files[path]
				if p.Name != "Owned "+p.ID || len(p.Depends) != n || n == 1 && p.Depends[0] != dep {
					t.Fatal("missing name or dependency", p.ID, p.Depends)
				}
				if p.ID != []string{dep, app}[n] || p.Version != q.version || p.Range.Since != q.since || p.Range.Until != q.until || p.URL != f.url()+base+path+"?sha256="+crypt.Digest(want) || !bytes.Equal(read(p.URL), want) {
					t.Fatal(stage, "wrong distribution or build range", p.ID, p.Version)
				}
			}
		}
	})
}
