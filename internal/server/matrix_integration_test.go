//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
)

// Native property capture: stock curl deploys a file with Artifactory-style
// matrix parameters, and stock Maven deploys a jar and its POM to a
// repository URL that carries them. Each artifact is stored at the path
// without the parameters and gets them as its properties, set in its
// publication transaction. A download naming properties is served only when
// the artifact has them, search finds the artifact by them, and a deploy
// with an invalid property key is refused and stores nothing.
func TestArtifactPropertiesFromMatrixParametersWithCurlAndMaven(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mvn := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn")
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		java = os.Getenv("JAVA_HOME")
	}
	if _, err := os.Stat(mvn); err != nil {
		t.Fatal("pinned stock Maven 3.10.0 is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "matrix-other")
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "files", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "libs", Format: "maven", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "matrix-reader")
	private := t.TempDir()
	calls := 0
	call := func(token, method, target, upload string) (int, string) {
		t.Helper()
		calls++
		header := filepath.Join(private, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--output", "-", "--write-out", "\n%{http_code}", "--header", "@" + header, "--request", method, "--globoff"}
		if upload != "" {
			file := filepath.Join(private, "u"+strconv.Itoa(calls))
			if err := os.WriteFile(file, []byte(upload), 0600); err != nil {
				t.Fatal(err)
			}
			args = append(args, "--upload-file", file)
		}
		var out bytes.Buffer
		cmd := exec.Command(curl, append(args, p.base+target)...)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", err)
		}
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n]
	}
	properties := func(repo, path string) map[string]string {
		t.Helper()
		code, out := call(reader, "GET", "/api/v1/repositories/"+repo+"/properties?path="+path, "")
		var got struct {
			Properties map[string]string `json:"properties"`
		}
		if code != 200 || json.Unmarshal([]byte(out), &got) != nil {
			t.Fatal("properties", repo, path, code, out)
		}
		return got.Properties
	}

	if code, out := call(p.sourceOwner, "PUT", "/r/files/app/1.0/app.tar;build.name=app;build.number=7;note=nightly%3Bfast", "app bytes\n"); code != 201 {
		t.Fatal("deploy with matrix parameters", code, out)
	}
	if got := properties("files", "app/1.0/app.tar"); len(got) != 3 || got["build.name"] != "app" || got["build.number"] != "7" || got["note"] != "nightly;fast" {
		t.Fatal("captured properties", got)
	}
	for target, want := range map[string]int{
		"/r/files/app/1.0/app.tar;build.number=7":               200,
		"/r/files;build.name=app/app/1.0/app.tar":               200,
		"/r/files/app/1.0/app.tar;build.number=8":               404,
		"/r/files/app/1.0/app.tar;build.name=app;release=final": 404,
		"/r/files/app/1.0/app.tar":                              200,
	} {
		if code, out := call(reader, "GET", target, ""); code != want || (want == 200 && out != "app bytes\n") {
			t.Fatal("download", target, code, out)
		}
	}
	if code, out := call(reader, "GET", "/api/v1/search?property=build.number=7", ""); code != 200 || !strings.Contains(out, "app/1.0/app.tar") {
		t.Fatal("search by a captured property", code, out)
	}
	// An invalid key is refused, and nothing is stored at the path.
	if code, out := call(p.sourceOwner, "PUT", "/r/files/app/2.0/app.tar;Bad%20Key=x", "other bytes\n"); code != 400 || !strings.Contains(out, "invalid_properties") {
		t.Fatal("deploy with an invalid property key", code, out)
	}
	if code, _ := call(reader, "GET", "/r/files/app/2.0/app.tar", ""); code != 404 {
		t.Fatal("a refused deploy stored bytes", code)
	}
	// Deploying the same bytes again replaces the properties.
	if code, out := call(p.sourceOwner, "PUT", "/r/files/app/1.0/app.tar;build.number=8", "app bytes\n"); code != 201 {
		t.Fatal("redeploy with other matrix parameters", code, out)
	}
	if got := properties("files", "app/1.0/app.tar"); len(got) != 1 || got["build.number"] != "8" {
		t.Fatal("replaced properties", got)
	}

	// Stock Maven deploys to a repository URL carrying matrix parameters.
	work := t.TempDir()
	settings := filepath.Join(work, "settings.xml")
	if err := os.WriteFile(settings, []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+p.sourceOwner+"</password></server></servers></settings>"), 0600); err != nil {
		t.Fatal(err)
	}
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.matrix</groupId><artifactId>lib</artifactId><version>1.0.0</version><packaging>jar</packaging></project>`
	if os.WriteFile(filepath.Join(work, "lib.pom"), []byte(pom), 0600) != nil || os.WriteFile(filepath.Join(work, "lib.jar"), bytes.Repeat([]byte("matrix lib bytes\n"), 200), 0600) != nil {
		t.Fatal("maven inputs")
	}
	plugins := filepath.Join(root, ".cache/cratectl-maven-replication-m2")
	var out bytes.Buffer
	cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local=" + plugins}, mavenCentralMirror(t, work)...),
		"org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-Dfile=lib.jar", "-DpomFile=lib.pom", "-DrepositoryId=cratectl",
		"-Durl="+p.base+"/r/libs;build.name=lib;build.number=3/")...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
	if err := cmd.Run(); err != nil {
		t.Fatal("mvn deploy-file with matrix parameters", err, out.String())
	}
	for _, path := range []string{"dev/cratectl/matrix/lib/1.0.0/lib-1.0.0.jar", "dev/cratectl/matrix/lib/1.0.0/lib-1.0.0.pom"} {
		if got := properties("libs", path); len(got) != 2 || got["build.name"] != "lib" || got["build.number"] != "3" {
			t.Fatal("properties of a Maven deploy", path, got)
		}
	}
	if code, _ := call(reader, "GET", "/r/libs/dev/cratectl/matrix/lib/1.0.0/lib-1.0.0.jar;build.number=3", ""); code != 200 {
		t.Fatal("a Maven artifact selected by its properties", code)
	}
}
