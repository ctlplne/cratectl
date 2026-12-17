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
	"github.com/jackc/pgx/v5"
)

// Stock Maven deploys a library and an application that depends on it to a
// source tenant; a replica in another tenant pulls them, and stock Maven
// resolves the application with its dependency from the replica with strict
// checksums. A denied library at the source is withdrawn from the replica,
// so a fresh resolution fails until it is allowed again.
func TestReplicationPullsMavenRepositoriesWithStockMaven(t *testing.T) {
	replicationMavenJourney(t, false)
}

// The same journey with push replication: the source pushes its feed to a
// push replica in the other tenant.
func TestReplicationPushesMavenRepositoriesWithStockMaven(t *testing.T) {
	replicationMavenJourney(t, true)
}

func replicationMavenJourney(t *testing.T, push bool) {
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
	s, database, owner, admin := schemaServer(t)
	ctx := context.Background()
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	provision := func(tenant, actor, role string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, database.OwnerDSN, tenant, actor, role, token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	feedReader := provision(admin.Tenant, "maven-replication-reader", "reader")
	replicaAdmin := provision("maven-replica", "operator", "admin")
	replicaReader := provision("maven-replica", "maven-consumer", "reader")
	replicaIdentity, err := s.DB.Authenticate(ctx, replicaAdmin)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := testnet.ListenOwned()
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	s.PublicURL = base
	s.UpstreamCredentials["maven-replica/libs-feed"] = UpstreamCredential{Value: feedReader, AllowedURL: base + "/api/v1/repositories/"}
	server := &httptest.Server{Listener: listener, Config: &http.Server{Handler: s}}
	server.Start()
	defer server.Close()
	const repo = "libs"
	if push {
		// The source pushes to a push replica with the replica's administrator.
		s.UpstreamCredentials[admin.Tenant+"/push-target"] = UpstreamCredential{Value: replicaAdmin, AllowedURL: base + "/api/v1/repositories/"}
		mavenRepositories(t, s, replicaIdentity, store.Repository{Name: repo, Format: "maven", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "mirror"}}})
		mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "maven", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{IntervalSeconds: 300,
				Target: upstream.Config{URL: base + "/api/v1/repositories/" + repo + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "push-target"}}}})
	} else {
		mavenRepositories(t, s, admin, store.Repository{Name: repo, Format: "maven", Mode: "hosted", Access: "tenant"})
		mavenRepositories(t, s, replicaIdentity, store.Repository{Name: repo, Format: "maven", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "mirror",
				Source: upstream.Config{URL: base + "/api/v1/repositories/" + repo + "/replication/", Networks: s.PrivateUpstreamNetworks, CredentialRef: "libs-feed"}}}})
	}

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
	run := func(settingsFile, local string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append([]string{"-B", "-ntp", "-C", "-s", settingsFile, "-Dmaven.repo.local=" + local}, args...)...)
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

	replicate := func() map[string]any {
		t.Helper()
		w := mavenHTTP(t, s, replicaAdmin, "POST", "/api/v1/repositories/"+repo+"/replication/run", "")
		if push {
			w = mavenHTTP(t, s, owner, "POST", "/api/v1/repositories/"+repo+"/replication/push", "")
		}
		var out map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out["complete"] != true || out["failure"] != nil {
			t.Fatal("replication run", w.Code, w.Body.String())
		}
		return out
	}
	first := replicate()
	if copied := first["outcomes"].(map[string]any)["copied"]; copied == nil || copied.(float64) < 4 {
		t.Fatal("replica copied too little", first)
	}
	resolve := func(local string) (string, error) {
		return run(settings("replica", replicaReader), local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
			"-Dartifact=dev.cratectl.replica:proof-app:1.0.0", "-DremoteRepositories=cratectl::default::"+base+"/r/"+repo+"/", "-Dtransitive=true")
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

	// A source denial reaches the replica: a fresh resolution fails.
	if err := s.DB.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		_, err := store.Decide(ctx, tx, admin, repo, "dev/cratectl/replica/proof-dep/1.0.0/proof-dep-1.0.0.jar", crypt.Digest(files["proof-dep.jar"]), "denied")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if pass := replicate(); pass["outcomes"].(map[string]any)["withdrawn"] == nil {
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
