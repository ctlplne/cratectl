//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

const tychoParent = `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
<groupId>cratectl.p2</groupId><artifactId>PARENT</artifactId><version>1.0.0-SNAPSHOT</version><packaging>pom</packaging>
<properties><tycho.version>5.0.4</tycho.version><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>
<modules>MODULES</modules>REPOSITORIES
<build><plugins><plugin><groupId>org.eclipse.tycho</groupId><artifactId>tycho-maven-plugin</artifactId><version>${tycho.version}</version><extensions>true</extensions></plugin>
<plugin><groupId>org.eclipse.tycho</groupId><artifactId>target-platform-configuration</artifactId><version>${tycho.version}</version></plugin>
<plugin><groupId>org.eclipse.tycho</groupId><artifactId>tycho-p2-repository-plugin</artifactId><version>${tycho.version}</version><configuration><xzCompress>false</xzCompress></configuration></plugin></plugins></build></project>`

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(path), 0700)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func bundleFiles(parent, dir, id, extra, class, source string) map[string]string {
	return map[string]string{
		dir + "/pom.xml":              `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent><groupId>cratectl.p2</groupId><artifactId>` + parent + `</artifactId><version>1.0.0-SNAPSHOT</version></parent><artifactId>` + id + `</artifactId><packaging>eclipse-plugin</packaging></project>`,
		dir + "/META-INF/MANIFEST.MF": "Manifest-Version: 1.0\nBundle-ManifestVersion: 2\nBundle-Name: " + id + "\nBundle-SymbolicName: " + id + "\nBundle-Version: 1.0.0.qualifier\nBundle-RequiredExecutionEnvironment: JavaSE-21\n" + extra,
		dir + "/build.properties":     "source.. = src/\noutput.. = bin/\nbin.includes = META-INF/,.\n",
		dir + "/src/" + class:         source,
	}
}

// Hosted Eclipse p2 repositories with stock Maven and Tycho 5.0.4: a stock
// Tycho build produces a repository (without xz) whose files are published
// in order and checked against the artifacts index; a stock Tycho build of
// another bundle resolves and compiles against it through cratectl with
// credentials from settings.xml, and from its replica in another tenant.
// Publishing out of order, an index naming unverified xz files, a bundle
// under another name and a wrong credential are refused.
func TestP2RepositoriesWithStockTycho(t *testing.T) {
	root, _ := filepath.Abs("../..")
	mvn := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn")
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		java = javaHome(t, root)
	}
	if _, err := os.Stat(mvn); err != nil {
		t.Fatal("pinned stock Maven 3.10.0 is required; integration never silently skips", err)
	}
	local := filepath.Join(root, ".cache/cratectl-p2-m2")
	maven := func(want bool, dir string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append([]string{"-B", "-Dmaven.repo.local=" + local}, args...)...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "JAVA_HOME=" + java}, &out, &out
		err := cmd.Run()
		if (err == nil) != want {
			text := out.String()
			t.Fatal("mvn", args, err, text[max(0, len(text)-4000):])
		}
		return out.String()
	}
	p, done := newReplicationPairWith(t, "p2-other", false)
	defer done()
	p.repositories("p2-a", store.P2Format)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "p2-b", Format: store.P2Format, Mode: "hosted", Access: "tenant"})

	producer := t.TempDir()
	writeFiles(t, producer, bundleFiles("parent", "greeter", "cratectl.p2.greeter", "Export-Package: cratectl.p2.greeter\n", "cratectl/p2/greeter/Greeter.java",
		"package cratectl.p2.greeter;\npublic final class Greeter { public static String greet() { return \"Hello from a governed p2 repository\"; } }\n"))
	writeFiles(t, producer, map[string]string{
		"pom.xml":           strings.NewReplacer("PARENT", "parent", "MODULES", "<module>greeter</module><module>site</module>", "REPOSITORIES", "").Replace(tychoParent),
		"site/pom.xml":      `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent><groupId>cratectl.p2</groupId><artifactId>parent</artifactId><version>1.0.0-SNAPSHOT</version></parent><artifactId>site</artifactId><packaging>eclipse-repository</packaging></project>`,
		"site/category.xml": `<?xml version="1.0" encoding="UTF-8"?><site><bundle id="cratectl.p2.greeter" version="0.0.0"/></site>`,
	})
	maven(true, producer, "package")
	built := filepath.Join(producer, "site/target/repository")
	plugins, _ := filepath.Glob(filepath.Join(built, "plugins", "*.jar"))
	if len(plugins) != 1 {
		t.Fatal("the Tycho build produced no bundle", plugins)
	}
	read := func(path string) string {
		b, err := os.ReadFile(filepath.Join(built, path))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	plugin := "plugins/" + filepath.Base(plugins[0])
	put := func(want int, repo, path, body string) {
		t.Helper()
		if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/p2/"+repo+"/"+path, body); w.Code != want {
			t.Fatal("PUT", repo, path, w.Code, want, w.Body.String())
		}
	}
	// Order, xz and naming are enforced.
	put(409, "p2-b", "artifacts.jar", read("artifacts.jar"))
	put(400, "p2-b", "p2.index", "version=1\nartifact.repository.factory.order=artifacts.xml.xz,artifacts.xml,\\!\nmetadata.repository.factory.order=content.xml.xz,content.xml,\\!\n")
	put(400, "p2-b", "plugins/cratectl.p2.other_1.0.0.jar", read(plugin))
	published := []string{plugin, "artifacts.jar", "content.jar"}
	// Without xz, Tycho writes no p2.index; clients then read the jars.
	if _, err := os.Stat(filepath.Join(built, "p2.index")); err == nil {
		published = append(published, "p2.index")
	}
	for _, path := range published {
		put(201, "p2-a", path, read(path))
	}

	repository := "p2-a"
	consume := func(want bool, token string) string {
		// Tycho caches resolved bundles and remote metadata in the local
		// repository; clear them so every run resolves through cratectl.
		os.RemoveAll(filepath.Join(local, "p2"))
		os.RemoveAll(filepath.Join(local, ".cache", "tycho"))
		consumer := t.TempDir()
		writeFiles(t, consumer, bundleFiles("consumer", "app", "cratectl.p2.app", "Import-Package: cratectl.p2.greeter\n", "cratectl/p2/app/App.java",
			"package cratectl.p2.app;\npublic final class App { public static String run() { return cratectl.p2.greeter.Greeter.greet(); } }\n"))
		writeFiles(t, consumer, map[string]string{
			"pom.xml": strings.NewReplacer("PARENT", "consumer", "MODULES", "<module>app</module>",
				"REPOSITORIES", "<repositories><repository><id>cratectl</id><layout>p2</layout><url>"+p.base+"/p2/"+repository+"</url></repository></repositories>").Replace(tychoParent),
			"settings.xml": "<settings><servers><server><id>cratectl</id><username>p2-consumer</username><password>" + token + "</password></server></servers></settings>",
		})
		out := maven(want, consumer, "-s", filepath.Join(consumer, "settings.xml"), "verify")
		if want {
			if _, err := os.Stat(filepath.Join(consumer, "app/target/classes/cratectl/p2/app/App.class")); err != nil {
				t.Fatal("the consumer did not compile against the bundle", err)
			}
		}
		return out
	}
	reader := provisionReader(t, p, "p2-consumer")
	consume(true, reader)
	consume(false, "not-a-valid-token-for-this-registry-0000")
	// Search finds the bundle; a restricted repository is hidden from an
	// ungranted reader.
	if w := mavenHTTP(t, p.s, reader, "GET", "/api/v1/search?q=cratectl.p2.greeter", ""); w.Code != 200 || !strings.Contains(w.Body.String(), plugin) {
		t.Fatal("search", w.Code, w.Body.String())
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "p2-private", Format: store.P2Format, Mode: "hosted", Access: "restricted"})
	put(201, "p2-private", plugin, read(plugin))
	if w := mavenHTTP(t, p.s, reader, "GET", "/p2/p2-private/"+plugin, ""); w.Code != 403 && w.Code != 404 {
		t.Fatal("an ungranted reader read a restricted p2 repository", w.Code)
	}
	// Lifecycle: retiring the bundle stops the build; restoring it returns it.
	state, err := p.s.DB.ArtifactState(context.Background(), p.source, "p2-a", plugin)
	if err != nil {
		t.Fatal(err)
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	input := store.ArtifactStateRequest{Path: plugin, Digest: crypt.Digest([]byte(read(plugin))), Action: "delete", ExpectedRevision: state.Revision, Reason: "Retire the fixture bundle"}
	if w := api("PUT", "/api/v1/repositories/p2-a/artifacts/lifecycle", input, "p2-delete"); w.Code != 200 {
		t.Fatal("retire", w.Code, w.Body.String())
	}
	consume(false, reader)
	if state, err = p.s.DB.ArtifactState(context.Background(), p.source, "p2-a", plugin); err != nil || !state.Deleted {
		t.Fatal("retirement state", state, err)
	}
	input.Action, input.ExpectedRevision, input.Reason = "restore", state.Revision, "Return the fixture bundle"
	if w := api("PUT", "/api/v1/repositories/p2-a/artifacts/lifecycle", input, "p2-restore"); w.Code != 200 {
		t.Fatal("restore", w.Code, w.Body.String())
	}
	consume(true, reader)
	// A group serves a composite of its members; Tycho resolves through it.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "p2-all", Format: store.P2Format, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"p2-b", "p2-a"}}})
	if w := mavenHTTP(t, p.s, reader, "GET", "/p2/p2-all/compositeArtifacts.jar", ""); w.Code != 200 {
		t.Fatal("group composite", w.Code, w.Body.String())
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "PUT", "/p2/p2-all/"+plugin, read(plugin)); w.Code < 400 {
		t.Fatal("a group accepted a publication", w.Code)
	}
	repository = "p2-all"
	consume(true, reader)
	repository = "p2-a"
	// A proxy in the replica tenant serves the hosted repository; artifacts
	// are admitted only with the SHA-256 its artifacts.jar lists.
	mavenRepositories(t, p.s, p.replica, store.Repository{Name: "p2-proxy", Format: store.P2Format, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: p.base + "/p2/p2-a/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-p2"},
		Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	if w := mavenHTTP(t, p.s, p.replicaAdmin, "PUT", "/p2/p2-proxy/"+plugin, read(plugin)); w.Code < 400 {
		t.Fatal("a proxy accepted a publication", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/p2/p2-proxy/plugins/cratectl.p2.unlisted_1.0.0.jar", ""); w.Code != 404 {
		t.Fatal("a proxy served an artifact its index does not list", w.Code)
	}
	repository = "p2-proxy"
	consume(true, p.replicaReader)
	repository = "p2-a"
	// Replication carries the repository to the replica tenant.
	if got := p.replicate("p2-a"); got["copied"] != float64(len(published)) {
		t.Fatal("replication", got)
	}
	consume(true, p.replicaReader)
}
