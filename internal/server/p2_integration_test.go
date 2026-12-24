//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/p2"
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
// under another name, a wrong or revoked credential and another tenant's
// reader are refused, and a proxy that keeps nothing fresh serves its stale
// window with its source offline.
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
		cmd := exec.Command(mvn, append(append([]string{"-B", "-Dmaven.repo.local=" + local}, mavenCentralMirror(t, t.TempDir())...), args...)...)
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
	// Use the actual Tycho bundle before it exists, so neither format
	// validation nor immutability can account for the refusal.
	reader := provisionReader(t, p, "p2-consumer")
	if w := mavenHTTP(t, p.s, reader, "PUT", "/p2/p2-a/"+plugin, read(plugin)); w.Code != 403 {
		t.Fatal("reader publication", w.Code)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/p2/p2-a/"+plugin, ""); w.Code != 404 {
		t.Fatal("a refused publication left a bundle", w.Code)
	}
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
	consume(true, reader)
	consume(false, "not-a-valid-token-for-this-registry-0000")
	// A revoked credential stops Tycho at once.
	revoked := provisionReader(t, p, "p2-revoked")
	consume(true, revoked)
	if err := store.Revoke(context.Background(), p.ownerDSN, revoked); err != nil {
		t.Fatal(err)
	}
	consume(false, revoked)
	// Another tenant's repository of the same name holds nothing of this
	// tenant's: its reader's build cannot resolve the bundle there.
	consume(false, p.replicaReader)
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/p2/p2-a/"+plugin, ""); w.Code != 404 {
		t.Fatal("another tenant read this tenant's bundle", w.Code)
	}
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
	// A proxy that keeps nothing fresh resolves from revalidated metadata,
	// and with its source offline from its stale window.
	staleWindowCheck(t, p, "p2-proxy", func(name string) {
		repository = name
		consume(true, p.replicaReader)
	})
	repository = "p2-a"
	// Replication carries the repository to the replica tenant.
	if got := p.replicate("p2-a"); got["copied"] != float64(len(published)) {
		t.Fatal("replication", got)
	}
	consume(true, p.replicaReader)

	// Search, grants and decisions reach proxies, groups and replicas. The
	// replica's reader finds the bundle the proxy cached and the replica holds.
	if w := mavenHTTP(t, p.s, p.replicaReader, "GET", "/api/v1/search?q=cratectl.p2.greeter", ""); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"repository":"p2-proxy"`) || !strings.Contains(w.Body.String(), `"repository":"p2-a"`) {
		t.Fatal("search across a proxy and a replica", w.Code, w.Body.String())
	}
	// A restricted group over the replica and the proxy, and a restricted
	// proxy, serve Tycho only after a grant.
	mavenRepositories(t, p.s, p.replica,
		store.Repository{Name: "p2-replica-all", Format: store.P2Format, Mode: "group", Access: "restricted", Settings: store.RepositorySettings{Members: []string{"p2-proxy", "p2-a"}}},
		store.Repository{Name: "p2-proxy-private", Format: store.P2Format, Mode: "proxy", Access: "restricted", Settings: store.RepositorySettings{
			Upstream: &upstream.Config{URL: p.base + "/p2/p2-a/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "source-p2"},
			Cache:    store.CacheSettings{FreshSeconds: 1, StaleSeconds: 3600, NegativeSeconds: 1, AllowNoStore: true}}})
	replicaAPI := lifecycleHTTP(t, p.s, p.replicaAdmin)
	for _, repo := range []string{"p2-replica-all", "p2-proxy-private"} {
		repository = repo
		consume(false, p.replicaReader)
		if w := replicaAPI("PUT", "/api/v1/repositories/"+repo+"/grants", map[string]any{"actor": "replica-consumer", "read": true}, repo+"-grant"); w.Code != 200 {
			t.Fatal("grant", repo, w.Code, w.Body.String())
		}
		consume(true, p.replicaReader)
	}
	// Denying the bundle the proxy cached stops builds through the proxy; with
	// the replica's copy denied as well, the group has none to serve.
	w := mavenHTTP(t, p.s, p.replicaAdmin, "GET", "/api/v1/repositories/p2-proxy/artifacts?limit=500&metadata=omit", "")
	var listing struct {
		Items []struct{ Path, Digest string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
		t.Fatal("proxy listing", w.Code, w.Body.String())
	}
	var proxied, proxiedDigest string
	for _, item := range listing.Items {
		if _, kind, id, _, ok := p2.ProxyKind(item.Path); ok && kind == "plugin" && id == "cratectl.p2.greeter" {
			proxied, proxiedDigest = item.Path, item.Digest
		}
	}
	if proxied == "" {
		t.Fatal("the proxy did not cache the bundle", listing.Items)
	}
	decide := func(repo, path, digest, decision string) {
		t.Helper()
		if w := replicaAPI("PUT", "/api/v1/repositories/"+repo+"/decisions", map[string]any{"path": path, "digest": digest, "decision": decision}, repo+"-"+decision); w.Code != 200 {
			t.Fatal("decision", repo, decision, w.Code, w.Body.String())
		}
	}
	decide("p2-proxy", proxied, proxiedDigest, "denied")
	repository = "p2-proxy"
	consume(false, p.replicaReader)
	decide("p2-a", plugin, crypt.Digest([]byte(read(plugin))), "denied")
	repository = "p2-replica-all"
	consume(false, p.replicaReader)
	decide("p2-proxy", proxied, proxiedDigest, "allowed")
	decide("p2-a", plugin, crypt.Digest([]byte(read(plugin))), "allowed")
	consume(true, p.replicaReader)
	repository = "p2-a"
}

// Stock Tycho 5.0.4 resolves and compiles a bundle against
// org.eclipse.equinox.common from Eclipse's public 4.38 update site through
// a cratectl p2 proxy. The proxy follows the update site's composite to its
// child, reads the child's xz indexes and serves its artifact index without
// the upstream mirror list, so every download is made through cratectl; a
// denial of the cached bundle stops the build until it is lifted.
func TestP2ProxyOfTheEclipseUpdateSiteWithStockTycho(t *testing.T) {
	if publicJourney(t) {
		return
	}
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
	p, done := newReplicationPairWith(t, "p2-public-other", false)
	defer done()
	// Eclipse's bundles exceed the harness's 1 MiB object limit.
	blobs, err := blob.New(t.TempDir(), 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "eclipse-438", Format: store.P2Format, Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{
		Upstream: &upstream.Config{URL: "https://download.eclipse.org/eclipse/updates/4.38/", Networks: []string{"0.0.0.0/0", "::/0"}},
		Cache:    store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}})
	reader := provisionReader(t, p, "p2-eclipse-consumer")
	repository := "eclipse-438"
	build := func() (string, error) {
		os.RemoveAll(filepath.Join(local, "p2"))
		os.RemoveAll(filepath.Join(local, ".cache", "tycho"))
		consumer := t.TempDir()
		writeFiles(t, consumer, bundleFiles("consumer", "app", "cratectl.p2.eclipse.app", "Require-Bundle: org.eclipse.equinox.common\n", "cratectl/p2/eclipse/app/App.java",
			"package cratectl.p2.eclipse.app;\npublic final class App { public static boolean run() { return new org.eclipse.core.runtime.NullProgressMonitor().isCanceled(); } }\n"))
		writeFiles(t, consumer, map[string]string{
			"pom.xml": strings.NewReplacer("PARENT", "consumer", "MODULES", "<module>app</module>",
				"REPOSITORIES", "<repositories><repository><id>cratectl</id><layout>p2</layout><url>"+p.base+"/p2/"+repository+"</url></repository></repositories>").Replace(tychoParent),
			"settings.xml": "<settings><servers><server><id>cratectl</id><username>p2-eclipse-consumer</username><password>" + reader + "</password></server></servers></settings>",
		})
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-Dmaven.repo.local=" + local, "-s", filepath.Join(consumer, "settings.xml")},
			mavenCentralMirror(t, t.TempDir())...), "verify")...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = consumer, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "JAVA_HOME=" + java}, &out, &out
		err := cmd.Run()
		if err == nil {
			_, err = os.Stat(filepath.Join(consumer, "app/target/classes/cratectl/p2/eclipse/app/App.class"))
		}
		var notes []string
		for _, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, "[WARNING]") || strings.Contains(line, "[ERROR]") {
				notes = append(notes, line)
			}
		}
		return strings.Join(notes[:min(len(notes), 60)], "\n"), err
	}
	if out, err := build(); err != nil {
		t.Fatal("Tycho through the proxy of Eclipse's update site", err, out)
	}
	w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/repositories/eclipse-438/artifacts?limit=500&metadata=omit", "")
	var listing struct {
		Items []struct{ Path, Digest string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &listing) != nil {
		t.Fatal("proxy listing", w.Code, w.Body.String())
	}
	cached := map[string]string{}
	var child, common string
	var plugins []string
	for _, item := range listing.Items {
		cached[item.Path] = item.Digest
		if location, kind, id, _, ok := p2.ProxyKind(item.Path); ok && kind == "plugin" {
			plugins = append(plugins, item.Path)
			if id == "org.eclipse.equinox.common" {
				child, common = location, item.Path
			}
		}
	}
	if common == "" || !strings.HasPrefix(child, "R-4.38-") {
		t.Fatal("the proxy did not cache org.eclipse.equinox.common from the composite's child", listing.Items)
	}
	for _, file := range []string{"p2.index", "compositeContent.jar", "compositeArtifacts.jar", child + "/p2.index", child + "/content.xml.xz", child + "/artifacts.xml.xz"} {
		if cached[file] == "" {
			t.Fatal("the proxy did not cache", file, listing.Items)
		}
	}
	t.Log("cached", len(listing.Items), "files; composite child", child, "; bundles", plugins)
	// The composite names the proxied child; the artifact index names no
	// mirror list.
	if w := mavenHTTP(t, p.s, reader, "GET", "/p2/eclipse-438/compositeArtifacts.jar", ""); w.Code != 200 {
		t.Fatal("composite", w.Code)
	} else if _, children, err := p2.ParseComposite("compositeArtifacts.jar", w.Body.Bytes()); err != nil || strings.Join(children, ",") != child {
		t.Fatal("composite children", children, err)
	}
	w = mavenHTTP(t, p.s, reader, "GET", "/p2/eclipse-438/"+child+"/artifacts.jar", "")
	jar, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if w.Code != 200 || err != nil || len(jar.File) != 1 {
		t.Fatal("governed artifact index", w.Code, err)
	}
	member, err := jar.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	index, _ := io.ReadAll(member)
	member.Close()
	if bytes.Contains(index, []byte("name='p2.mirrorsURL'")) || !bytes.Contains(index, []byte("cratectl.upstream.p2.mirrorsURL")) || !bytes.Contains(index, []byte("id='org.eclipse.equinox.common'")) {
		t.Fatal("the served artifact index still names the upstream mirror list")
	}
	api := lifecycleHTTP(t, p.s, p.sourceOwner)
	decide := func(decision, key string) {
		t.Helper()
		if w := api("PUT", "/api/v1/repositories/eclipse-438/decisions", map[string]any{"path": common, "digest": cached[common], "decision": decision}, key); w.Code != 200 {
			t.Fatal("decision", decision, w.Code, w.Body.String())
		}
	}
	decide("denied", "p2-eclipse-deny")
	if out, err := build(); err == nil {
		t.Fatal("Tycho resolved a denied cached bundle", out)
	}
	decide("allowed", "p2-eclipse-allow")
	if out, err := build(); err != nil {
		t.Fatal("Tycho after the denial was lifted", err, out)
	}
	// A group with the proxy as its member resolves through it.
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "eclipse-group", Format: store.P2Format, Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"eclipse-438"}}})
	repository = "eclipse-group"
	if out, err := build(); err != nil {
		t.Fatal("Tycho through a group with the proxy as its member", err, out)
	}
}

// The p2 template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, the template's loop
// publishes a stock Tycho build's repository (artifacts first, then the
// indexes) with a writer's header file, and a stock Tycho consumer whose
// pom.xml declares the template's repository block, with a settings.xml
// server "cratectl" carrying a reader's token, compiles against the bundle.
// Maven trusts the operator's CA through the JVM's standard trust store
// properties; without that CA the same build is refused before any request
// reaches the server.
func TestClientConfigurationP2TemplateWorksWithStockTycho(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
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
	work := t.TempDir()
	// The JVM's trust store: the JDK's public roots, for Maven Central and
	// Tycho's own downloads, and the operator's CA.
	truststore := filepath.Join(work, "truststore.p12")
	p, done := newReplicationPairWith(t, "p2-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	if err := os.WriteFile(truststore, mustRead(t, filepath.Join(java, "lib/security/cacerts")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(filepath.Join(java, "bin/keytool"), "-importcert", "-noprompt", "-alias", "cratectl-operator", "-file", p.caFile,
		"-keystore", truststore, "-storepass", "changeit").CombinedOutput(); err != nil {
		t.Fatal("keytool", err, string(out))
	}
	maven := func(trusted bool, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-Dmaven.repo.local=" + local}, mavenCentralMirror(t, t.TempDir())...), args...)...)
		opts := "-Djava.net.useSystemProxies=false"
		if trusted {
			opts += " -Djavax.net.ssl.trustStore=" + truststore + " -Djavax.net.ssl.trustStorePassword=changeit"
		}
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "JAVA_HOME=" + java, "MAVEN_OPTS=" + opts}, &out, &out
		err := cmd.Run()
		text := out.String()
		return text[max(0, len(text)-4000):], err
	}
	const repo = "p2-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: store.P2Format, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "template-reader")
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
	lines := strings.Split(template, "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[1], "<repository><id>cratectl</id><layout>p2</layout>") || !strings.HasPrefix(lines[3], "for f in ") {
		t.Fatal("the p2 template changed shape", template)
	}

	// A stock Tycho build produces the repository; the template's loop
	// publishes it with a writer's header file.
	producer := t.TempDir()
	writeFiles(t, producer, bundleFiles("parent", "greeter", "cratectl.p2.greeter", "Export-Package: cratectl.p2.greeter\n", "cratectl/p2/greeter/Greeter.java",
		"package cratectl.p2.greeter;\npublic final class Greeter { public static String greet() { return \"Hello from the p2 template\"; } }\n"))
	writeFiles(t, producer, map[string]string{
		"pom.xml":           strings.NewReplacer("PARENT", "parent", "MODULES", "<module>greeter</module><module>site</module>", "REPOSITORIES", "").Replace(tychoParent),
		"site/pom.xml":      `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><parent><groupId>cratectl.p2</groupId><artifactId>parent</artifactId><version>1.0.0-SNAPSHOT</version></parent><artifactId>site</artifactId><packaging>eclipse-repository</packaging></project>`,
		"site/category.xml": `<?xml version="1.0" encoding="UTF-8"?><site><bundle id="cratectl.p2.greeter" version="0.0.0"/></site>`,
	})
	if out, err := maven(true, producer, "package"); err != nil {
		t.Fatal("the Tycho producer build", err, out)
	}
	header := filepath.Join(work, "writer.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+p.sourceOwner+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := exec.Command("/bin/sh", "-eu", "-c", strings.ReplaceAll(lines[3], "/private/path/writer.header", header))
	cmd.Dir, cmd.Stdout, cmd.Stderr = filepath.Join(producer, "site/target/repository"), &out, &out
	cmd.Env = []string{"PATH=" + filepath.Dir(curl) + ":/usr/bin:/bin", "HOME=" + work, "CURL_CA_BUNDLE=" + p.caFile}
	if err := cmd.Run(); err != nil {
		t.Fatal("publish with the template's loop", err, out.String())
	}

	// A Tycho consumer declares the template's repository block.
	consume := func(trusted bool) (string, string, error) {
		os.RemoveAll(filepath.Join(local, "p2"))
		os.RemoveAll(filepath.Join(local, ".cache", "tycho"))
		consumer := t.TempDir()
		writeFiles(t, consumer, bundleFiles("consumer", "app", "cratectl.p2.app", "Import-Package: cratectl.p2.greeter\n", "cratectl/p2/app/App.java",
			"package cratectl.p2.app;\npublic final class App { public static String run() { return cratectl.p2.greeter.Greeter.greet(); } }\n"))
		writeFiles(t, consumer, map[string]string{
			"pom.xml": strings.NewReplacer("PARENT", "consumer", "MODULES", "<module>app</module>",
				"REPOSITORIES", "<repositories>"+lines[1]+"</repositories>").Replace(tychoParent),
			"settings.xml": "<settings><servers><server><id>cratectl</id><username>token</username><password>" + reader + "</password></server></servers></settings>",
		})
		out, err := maven(trusted, consumer, "-s", filepath.Join(consumer, "settings.xml"), "verify")
		return consumer, out, err
	}
	var reached atomic.Int64
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/p2/") {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, text, err := consume(false)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("Tycho sent a request to a server it could not verify", err, reached.Load(), text)
	}
	consumer, text, err := consume(true)
	if err != nil {
		t.Fatal("the Tycho consumer through the template", err, text)
	}
	if _, err := os.Stat(filepath.Join(consumer, "app/target/classes/cratectl/p2/app/App.class")); err != nil {
		t.Fatal("the consumer did not compile against the bundle", err)
	}
}
