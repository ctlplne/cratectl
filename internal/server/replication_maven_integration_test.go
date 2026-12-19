//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/worker"
)

// Stock Maven deploys a library and an application that depends on it to a
// source tenant; a replica in another tenant pulls them, and stock Maven
// resolves the application with its dependency from the replica with strict
// checksums. A denied library at the source is withdrawn from the replica,
// so a fresh resolution fails until it is allowed again.
func TestReplicationPullsMavenRepositoriesWithStockMaven(t *testing.T) {
	replicationMavenJourney(t, false, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsMavenRepositoriesWithStockMaven(t *testing.T) {
	replicationMavenJourney(t, false, true)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesMavenRepositoriesWithStockMaven(t *testing.T) {
	replicationMavenJourney(t, true, false)
}

func replicationMavenJourney(t *testing.T, push, installations bool) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mvn := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn")
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(mvn); err != nil {
		t.Fatal("pinned stock Maven 3.10.0 is required; integration never silently skips", err)
	}
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		t.Fatal("pinned JDK 21 is required; integration never silently skips", err)
	}
	// Maven's own plugins persist in a project-owned repository between runs.
	plugins := filepath.Join(root, ".cache/cratectl-maven-replication-m2")
	p, done := newReplicationPairOn(t, "maven-replica", false, installations)
	defer done()
	p.pushMode = push
	ctx := context.Background()
	const repo = "libs"
	p.replicaRepositories(repo, "maven")
	owner, replicaAdmin, replicaReader, base := p.sourceOwner, p.replicaAdmin, p.replicaReader, p.base

	work := t.TempDir()
	settings := func(name, token string) string {
		t.Helper()
		p := filepath.Join(work, name+"-settings.xml")
		body := "<settings><servers><server><id>cratectl</id><username>token</username><password>" + token + "</password></server></servers></settings>"
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mirror := mavenCentralMirror(t, work)
	run := func(settingsFile, local string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-C", "-s", settingsFile, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
		err := cmd.Run()
		return out.String(), err
	}
	version, err := run(settings("source", owner), plugins, "--version")
	if err != nil {
		t.Fatal("mvn --version", err, version)
	}
	t.Logf("stock %s", strings.SplitN(version, "\n", 2)[0])
	files := map[string][]byte{}
	deploy := func(artifact, dependency string) {
		t.Helper()
		pom := `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.replica</groupId><artifactId>` + artifact +
			`</artifactId><version>1.0.0</version><packaging>jar</packaging>`
		if dependency != "" {
			pom += `<dependencies><dependency><groupId>dev.cratectl.replica</groupId><artifactId>` + dependency + `</artifactId><version>1.0.0</version></dependency></dependencies>`
		}
		pom += `</project>`
		jar := bytes.Repeat([]byte("replicated "+artifact+" bytes\n"), 400)
		for name, body := range map[string][]byte{artifact + ".pom": []byte(pom), artifact + ".jar": jar} {
			if err := os.WriteFile(filepath.Join(work, name), body, 0600); err != nil {
				t.Fatal(err)
			}
		}
		files[artifact+".jar"], files[artifact+".pom"] = jar, []byte(pom)
		if out, err := run(settings("source", owner), plugins, "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-Dfile="+artifact+".jar",
			"-DpomFile="+artifact+".pom", "-DrepositoryId=cratectl", "-Durl="+base+"/r/"+repo+"/"); err != nil {
			t.Fatal("mvn deploy-file", artifact, err, out)
		}
	}
	deploy("proof-dep", "")
	deploy("proof-app", "proof-dep")

	if first := p.sync(repo); first["copied"] < 4 {
		t.Fatal("replica copied too little", first)
	}
	resolve := func(local string) (string, error) {
		return run(settings("replica", replicaReader), local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
			"-Dartifact=dev.cratectl.replica:proof-app:1.0.0", "-DremoteRepositories=cratectl::default::"+p.rbase+"/r/"+repo+"/", "-Dtransitive=true")
	}
	// Plugins come from the shared repository; artifacts land in a fresh one.
	consumer := filepath.Join(work, "consumer")
	if err := os.CopyFS(consumer, os.DirFS(plugins)); err != nil {
		t.Fatal(err)
	}
	if out, err := resolve(consumer); err != nil {
		t.Fatal("stock Maven resolution from the replica", err, out)
	}
	for _, artifact := range []string{"proof-app", "proof-dep"} {
		for _, kind := range []string{".jar", ".pom"} {
			got, err := os.ReadFile(filepath.Join(consumer, "dev/cratectl/replica", artifact, "1.0.0", artifact+"-1.0.0"+kind))
			if err != nil || !bytes.Equal(got, files[artifact+kind]) {
				t.Fatal("replica bytes differ", artifact+kind, err)
			}
		}
	}

	// A scheduled pass, run by a worker of the replica's installation once
	// the replica's administrator enables the schedule, brings a newly
	// deployed artifact, which stock Maven then resolves from the replica.
	if !push {
		deploy("proof-extra", "")
		if w := mavenHTTP(t, p.rs, replicaAdmin, "PUT", "/api/v1/repositories/"+repo+"/replication/schedule", `{"enabled":true}`); w.Code != 200 {
			t.Fatal("enable the replication schedule", w.Code, w.Body.String())
		}
		workerToken, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, p.replicaDSN, p.replica.Tenant, "replication-worker", "worker", workerToken, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		workerIdentity, err := p.rs.DB.AuthenticateWorker(ctx, workerToken)
		if err != nil {
			t.Fatal(err)
		}
		running, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			done <- worker.Run(running, p.rs.DB, p.rs.Blobs, worker.Options{Name: "cratectl-maven-replication-worker", Identities: []store.WorkerIdentity{workerIdentity},
				EventConcurrency: 1, IntegrityConcurrency: 1, MaintenanceConcurrency: 1, Lease: 30 * time.Second, Poll: 100 * time.Millisecond, Timeout: time.Minute,
				MaxObjectBytes: 1 << 30, MaxEventBytes: 1 << 20, Replicate: p.rs.RunScheduledReplication})
		}()
		extra := "/r/" + repo + "/dev/cratectl/replica/proof-extra/1.0.0/proof-extra-1.0.0.jar"
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if w := mavenHTTP(t, p.rs, replicaReader, "GET", extra, ""); w.Code == 200 && bytes.Equal(w.Body.Bytes(), files["proof-extra.jar"]) {
				break
			}
			if time.Now().After(deadline) {
				stop()
				t.Fatal("the replica's worker did not run the scheduled pass")
			}
		}
		stop()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Fatal("worker", err)
		}
		scheduled := filepath.Join(work, "consumer-scheduled")
		if err := os.CopyFS(scheduled, os.DirFS(plugins)); err != nil {
			t.Fatal(err)
		}
		if out, err := run(settings("replica", replicaReader), scheduled, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
			"-Dartifact=dev.cratectl.replica:proof-extra:1.0.0", "-DremoteRepositories=cratectl::default::"+p.rbase+"/r/"+repo+"/"); err != nil {
			t.Fatal("stock Maven resolution of a scheduled pass's artifact", err, out)
		}
		if got, err := os.ReadFile(filepath.Join(scheduled, "dev/cratectl/replica/proof-extra/1.0.0/proof-extra-1.0.0.jar")); err != nil || !bytes.Equal(got, files["proof-extra.jar"]) {
			t.Fatal("scheduled pass bytes differ", err)
		}
	}

	// A source denial reaches the replica: a fresh resolution fails.
	p.deny(repo, "dev/cratectl/replica/proof-dep/1.0.0/proof-dep-1.0.0.jar", crypt.Digest(files["proof-dep.jar"]))
	if pass := p.sync(repo); pass["withdrawn"] == 0 {
		t.Fatal("denial did not reach the replica", pass)
	}
	denied := filepath.Join(work, "consumer-denied")
	if err := os.CopyFS(denied, os.DirFS(plugins)); err != nil {
		t.Fatal(err)
	}
	if out, err := resolve(denied); err == nil || !strings.Contains(out, "proof-dep") {
		t.Fatal("stock Maven resolved a dependency withdrawn at the source", err, out)
	}
}

// mavenCentralURL is the Maven Central a proxy journey uses as its remote:
// the mirror CRATECTL_MAVEN_CENTRAL_MIRROR names when set, which holds the
// same files, else Central itself.
func mavenCentralURL(t *testing.T) string {
	t.Helper()
	mirror := os.Getenv("CRATECTL_MAVEN_CENTRAL_MIRROR")
	if mirror == "" {
		return "https://repo1.maven.org/maven2/"
	}
	u, err := url.Parse(mirror)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/") {
		t.Fatal("CRATECTL_MAVEN_CENTRAL_MIRROR must be an https URL ending in /", mirror)
	}
	return mirror
}

// mavenCentralMirror returns the global-settings arguments that make Maven
// resolve Maven Central through the mirror CRATECTL_MAVEN_CENTRAL_MIRROR
// names, or none when it is unset. CI sets it to Google's mirror of Central,
// whose plugins these journeys fetch and which rate-limits shared runners.
// cratectl's own repositories are reached directly.
func mavenCentralMirror(t *testing.T, dir string) []string {
	t.Helper()
	mirror := os.Getenv("CRATECTL_MAVEN_CENTRAL_MIRROR")
	if mirror == "" {
		return nil
	}
	u, err := url.Parse(mirror)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !strings.HasSuffix(u.Path, "/") {
		t.Fatal("CRATECTL_MAVEN_CENTRAL_MIRROR must be an https URL ending in /", mirror)
	}
	file := filepath.Join(dir, "maven-central-mirror.xml")
	body := "<settings><mirrors><mirror><id>cratectl-central-mirror</id><mirrorOf>central</mirrorOf><url>" + html.EscapeString(mirror) +
		"</url></mirror></mirrors></settings>"
	if err := os.WriteFile(file, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return []string{"-gs", file}
}

// The Maven template, copied from the console in stock Chromium, works as
// written once its placeholders are filled: over HTTPS, a writer deploys an
// artifact to the template's URL under its server id, and a reader's
// project that declares the template's repository block, with a
// settings.xml server of the same id, username token and a reader's token
// as the password, resolves the artifact with exactly its bytes. Maven
// trusts the operator's CA through the JVM's standard trust store
// properties; without that CA the same resolution is refused before any
// request reaches the server.
func TestClientConfigurationMavenTemplateWorksWithStockMaven(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	mvn := filepath.Join(root, ".cache/apache-maven-3.10.0/bin/mvn")
	java := filepath.Join(root, ".cache/jdk-21.0.13+9/Contents/Home")
	if _, err := os.Stat(mvn); err != nil {
		t.Fatal("pinned stock Maven 3.10.0 is required; integration never silently skips", err)
	}
	if _, err := os.Stat(filepath.Join(java, "bin/java")); err != nil {
		t.Fatal("pinned JDK 21 is required; integration never silently skips", err)
	}
	plugins := filepath.Join(root, ".cache/cratectl-maven-replication-m2")
	p, done := newReplicationPairWith(t, "maven-template-other", true)
	defer done()
	p.s.PublicURL = p.base
	const repo = "maven-tmpl"
	mavenRepositories(t, p.s, p.source, store.Repository{Name: repo, Format: "maven", Mode: "hosted", Access: "tenant"})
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
	block, note, ok := strings.Cut(template, "\n\n<!--")
	between := func(open, close string) string {
		_, rest, _ := strings.Cut(block, open)
		value, _, _ := strings.Cut(rest, close)
		return value
	}
	id, endpoint := between("<id>", "</id>"), between("<url>", "</url>")
	if !ok || !strings.HasPrefix(block, "<repository>") || !strings.HasSuffix(block, "</repository>") || id == "" || !strings.HasPrefix(endpoint, p.base+"/") ||
		!strings.Contains(note, "same server id, username token") {
		t.Fatal("the Maven template changed shape", template)
	}
	work := t.TempDir()
	settings := func(name, token string) string {
		t.Helper()
		path := filepath.Join(work, name+"-settings.xml")
		body := "<settings><servers><server><id>" + id + "</id><username>token</username><password>" + token + "</password></server></servers></settings>"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// The JVM's trust store: the JDK's public roots, for Maven Central's
	// plugins, and the operator's CA.
	truststore := filepath.Join(work, "truststore.p12")
	if err := os.WriteFile(truststore, mustRead(t, filepath.Join(java, "lib/security/cacerts")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(filepath.Join(java, "bin/keytool"), "-importcert", "-noprompt", "-alias", "cratectl-operator", "-file", p.caFile,
		"-keystore", truststore, "-storepass", "changeit").CombinedOutput(); err != nil {
		t.Fatal("keytool", err, string(out))
	}
	mirror := mavenCentralMirror(t, work)
	run := func(dir, settingsFile, local string, trusted bool, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-s", settingsFile, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		opts := "-Djava.net.useSystemProxies=false"
		if trusted {
			opts += " -Djavax.net.ssl.trustStore=" + truststore + " -Djavax.net.ssl.trustStorePassword=changeit"
		}
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=" + opts}
		err := cmd.Run()
		return out.String(), err
	}
	// A writer deploys proof-template 1.0.0 to the template's URL.
	pom := `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.template</groupId>` +
		`<artifactId>proof-template</artifactId><version>1.0.0</version><packaging>jar</packaging></project>`
	jar := bytes.Repeat([]byte("template artifact bytes\n"), 300)
	if os.WriteFile(filepath.Join(work, "proof-template.pom"), []byte(pom), 0o600) != nil || os.WriteFile(filepath.Join(work, "proof-template.jar"), jar, 0o600) != nil {
		t.Fatal("artifact fixture")
	}
	if out, err := run(work, settings("writer", p.sourceOwner), plugins, true, "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file",
		"-Dfile=proof-template.jar", "-DpomFile=proof-template.pom", "-DrepositoryId="+id, "-Durl="+endpoint); err != nil {
		t.Fatal("mvn deploy-file to the template's repository", err, out)
	}
	// A reader's project declares the template's repository block.
	project := filepath.Join(work, "app")
	if err := os.MkdirAll(project, 0o700); err != nil || os.WriteFile(filepath.Join(project, "pom.xml"), []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0">`+
		`<modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.template</groupId><artifactId>app</artifactId><version>1.0.0</version>`+
		`<repositories>`+block+`</repositories><dependencies><dependency><groupId>dev.cratectl.template</groupId><artifactId>proof-template</artifactId>`+
		`<version>1.0.0</version></dependency></dependencies></project>`), 0o600) != nil {
		t.Fatal("project", err)
	}
	resolve := func(label string, trusted bool) (string, string, error) {
		t.Helper()
		local := filepath.Join(work, "local-"+label)
		if err := os.CopyFS(local, os.DirFS(plugins)); err != nil {
			t.Fatal(err)
		}
		out, err := run(project, settings("reader", reader), local, trusted, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:resolve")
		return local, out, err
	}
	var reached atomic.Int64
	path := strings.TrimPrefix(endpoint, p.base)
	count := func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, path) {
			reached.Add(1)
		}
		return false
	}
	p.intercept.Store(&count)
	_, out, err := resolve("untrusted", false)
	p.intercept.Store(nil)
	if err == nil || reached.Load() != 0 {
		t.Fatal("Maven sent a request to a server it could not verify", err, reached.Load(), out)
	}
	local, out, err := resolve("trusted", true)
	if err != nil {
		t.Fatal("Maven resolution through the template", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(local, "dev/cratectl/template/proof-template/1.0.0/proof-template-1.0.0.jar")); err != nil || !bytes.Equal(got, jar) {
		t.Fatal("the resolved artifact", err, out)
	}
}
