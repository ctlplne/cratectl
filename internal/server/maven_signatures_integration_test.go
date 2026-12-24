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
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// A Maven signature policy (ADR 0171): stock GnuPG signs a library's jar and
// POM with a trusted key, another version is left unsigned, and a third is
// signed with a rogue key. Stock Maven deploys all three and stock curl
// uploads the detached .asc signatures. A repository that pins the trusted
// key lets stock Maven resolve only the trusted version. The unsigned and
// rogue versions, and an unsigned version given another file's signature,
// are refused with 403. Signatures and metadata are served as they are,
// and a writer may still read its unsigned upload.
func TestMavenSignaturePolicyWithStockMavenAndGnuPG(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	gpg, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatal("stock gpg is required; integration never silently skips", err)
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
	p, done := newReplicationPair(t, "maven-signatures-other")
	defer done()
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	gpgEnv := []string{"PATH=/usr/bin:/bin:" + filepath.Dir(gpg), "GNUPGHOME=" + home, "HOME=" + home}
	defer func() {
		cmd := exec.Command(filepath.Join(filepath.Dir(gpg), "gpgconf"), "--kill", "gpg-agent")
		cmd.Env = gpgEnv
		_ = cmd.Run()
		os.RemoveAll(home)
	}()
	if err := os.Chmod(home, 0700); err != nil {
		t.Fatal(err)
	}
	runGPG := func(args ...string) []byte {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := exec.Command(gpg, append([]string{"--batch", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = gpgEnv, &out, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal("gpg", args, err, stderr.String())
		}
		return out.Bytes()
	}
	const trusted, rogue = "Library Publisher <publisher@example.invalid>", "Rogue Publisher <rogue@example.invalid>"
	runGPG("--quick-gen-key", trusted, "ed25519", "sign", "1d")
	runGPG("--quick-gen-key", rogue, "ed25519", "sign", "1d")
	public := string(runGPG("--armor", "--export", trusted))
	keyID, err := crypt.OpenPGPKeyID([]byte(public))
	if err != nil {
		t.Fatal(err)
	}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "signed-libs", Format: "maven", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{MavenSignatureKeys: []string{public}}})
	invalid, _ := json.Marshal(store.Repository{Name: "generic-signed", Format: "generic", Mode: "hosted", Access: "tenant", Settings: store.RepositorySettings{MavenSignatureKeys: []string{public}}})
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/repositories", string(invalid)); w.Code != 400 {
		t.Fatal("a generic repository accepted Maven signature keys", w.Code, w.Body.String())
	}
	ctx := context.Background()
	readerToken, _ := crypt.Token()
	if err := store.Provision(ctx, p.ownerDSN, p.source.Tenant, "maven-reader", "reader", readerToken, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	work := t.TempDir()
	settings := func(name, token string) string {
		t.Helper()
		path := filepath.Join(work, name+"-settings.xml")
		if err := os.WriteFile(path, []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+token+"</password></server></servers></settings>"), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	mirror := mavenCentralMirror(t, work)
	plugins := filepath.Join(root, ".cache/cratectl-maven-replication-m2")
	runMaven := func(settingsFile, local string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-C", "-s", settingsFile, "-Dmaven.repo.local=" + local}, mirror...), args...)...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
		err := cmd.Run()
		return out.String(), err
	}
	calls := 0
	call := func(token, method, target string, upload []byte) (int, string, string) {
		t.Helper()
		calls++
		header := filepath.Join(work, "h"+strconv.Itoa(calls))
		if err := os.WriteFile(header, []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		args := []string{"--silent", "--noproxy", "*", "--header", "@" + header, "--request", method, "--output", "-", "--dump-header", filepath.Join(work, "d"+strconv.Itoa(calls)), "--write-out", "\n%{http_code}"}
		if upload != nil {
			file := filepath.Join(work, "u"+strconv.Itoa(calls))
			if err := os.WriteFile(file, upload, 0600); err != nil {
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
		headers, _ := os.ReadFile(filepath.Join(work, "d"+strconv.Itoa(calls)))
		text := out.String()
		n := strings.LastIndexByte(text, '\n')
		code, _ := strconv.Atoi(text[n+1:])
		return code, text[:n], string(headers)
	}
	dir := func(version string) string {
		return "/r/signed-libs/dev/cratectl/signed/lib/" + version + "/lib-" + version
	}
	signatures := map[string][]byte{}
	// The same files, as a plain Maven origin serves them, for a proxy.
	origin := map[string][]byte{}
	for _, release := range []struct{ version, signer string }{{"1.0.0", trusted}, {"1.1.0", ""}, {"1.2.0", rogue}} {
		jar := filepath.Join(work, "lib-"+release.version+".jar")
		pom := filepath.Join(work, "lib-"+release.version+".pom")
		if os.WriteFile(jar, bytes.Repeat([]byte("signed library "+release.version+"\n"), 300), 0600) != nil ||
			os.WriteFile(pom, []byte(`<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.signed</groupId><artifactId>lib</artifactId><version>`+release.version+`</version><packaging>jar</packaging></project>`), 0600) != nil {
			t.Fatal("library files")
		}
		if out, err := runMaven(settings("writer", p.sourceOwner), plugins, "org.apache.maven.plugins:maven-deploy-plugin:3.1.4:deploy-file", "-Dfile="+jar, "-DpomFile="+pom,
			"-DrepositoryId=cratectl", "-Durl="+p.base+"/r/signed-libs/"); err != nil {
			t.Fatal("mvn deploy-file", release.version, err, out)
		}
		for _, file := range []string{jar, pom} {
			origin[strings.TrimPrefix(dir(release.version), "/r/signed-libs/")+filepath.Ext(file)] = mustRead(t, file)
		}
		if release.signer == "" {
			continue
		}
		for _, file := range []string{jar, pom} {
			signature := runGPG("--armor", "--detach-sign", "--local-user", release.signer, "--output", "-", file)
			signatures[filepath.Base(file)] = signature
			origin[strings.TrimPrefix(dir(release.version), "/r/signed-libs/")+filepath.Ext(file)+".asc"] = signature
			if code, out, _ := call(p.sourceOwner, "PUT", dir(release.version)+filepath.Ext(file)+".asc", signature); code != 201 {
				t.Fatal("upload signature", file, code, out)
			}
		}
	}
	origin[strings.TrimPrefix(dir("1.1.0"), "/r/signed-libs/")+".jar.asc"] = signatures["lib-1.0.0.jar"]
	// An unsigned version given another file's signature stays refused.
	if code, out, _ := call(p.sourceOwner, "PUT", dir("1.1.0")+".jar.asc", signatures["lib-1.0.0.jar"]); code != 201 {
		t.Fatal("upload a misplaced signature", code, out)
	}

	resolve := func(version string) (string, error) {
		local := filepath.Join(work, "consumer-"+version)
		if err := os.CopyFS(local, os.DirFS(plugins)); err != nil {
			t.Fatal(err)
		}
		return runMaven(settings("reader", readerToken), local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
			"-Dartifact=dev.cratectl.signed:lib:"+version, "-DremoteRepositories=cratectl::default::"+p.base+"/r/signed-libs/", "-Dtransitive=false")
	}
	if out, err := resolve("1.0.0"); err != nil {
		t.Fatal("stock Maven resolution of the signed version", err, out)
	}
	for _, version := range []string{"1.1.0", "1.2.0"} {
		if out, err := resolve(version); err == nil {
			t.Fatal("stock Maven resolved a version without a trusted signature", version, out)
		}
	}
	if code, _, headers := call(readerToken, "GET", dir("1.0.0")+".jar", nil); code != 200 || !strings.Contains(strings.ToLower(headers), "x-cratectl-signature-key: "+strings.ToLower(keyID)) {
		t.Fatal("the signed jar's verifying key", code, headers)
	}
	for target, want := range map[string]int{
		dir("1.1.0") + ".jar":      403,
		dir("1.2.0") + ".jar":      403,
		dir("1.2.0") + ".pom":      403,
		dir("1.0.0") + ".jar.asc":  200,
		dir("1.0.0") + ".jar.sha1": 200,
		"/r/signed-libs/dev/cratectl/signed/lib/maven-metadata.xml": 200,
	} {
		if code, out, _ := call(readerToken, "GET", target, nil); code != want || (want == 403 && !strings.Contains(out, "maven_signature_required")) {
			t.Fatal("policy on", target, code, out)
		}
	}
	if code, _, _ := call(p.sourceOwner, "GET", dir("1.1.0")+".jar", nil); code != 200 {
		t.Fatal("a writer could not read its unsigned upload", code)
	}

	// A proxy of a plain Maven origin that pins the key enforces it on what
	// it caches; a group applies the policy of the member that serves a
	// file.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := origin[strings.TrimPrefix(r.URL.Path, "/maven2/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	defer server.Close()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "signed-proxy", Format: "maven", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{MavenSignatureKeys: []string{public},
			Upstream: &upstream.Config{URL: server.URL + "/maven2/", Networks: p.s.PrivateUpstreamNetworks},
			Cache:    store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}},
		store.Repository{Name: "signed-group", Format: "maven", Mode: "group", Access: "tenant", Settings: store.RepositorySettings{Members: []string{"signed-libs"}}})
	for _, repo := range []string{"signed-proxy", "signed-group"} {
		via := func(version, ext string) string {
			return "/r/" + repo + "/dev/cratectl/signed/lib/" + version + "/lib-" + version + ext
		}
		for target, want := range map[string]int{via("1.0.0", ".jar"): 200, via("1.0.0", ".pom"): 200, via("1.1.0", ".jar"): 403, via("1.2.0", ".jar"): 403} {
			if code, out, _ := call(readerToken, "GET", target, nil); code != want || (want == 403 && !strings.Contains(out, "maven_signature_required")) {
				t.Fatal("policy through", repo, target, code, out)
			}
		}
	}
	local := filepath.Join(work, "consumer-group")
	if err := os.CopyFS(local, os.DirFS(plugins)); err != nil {
		t.Fatal(err)
	}
	if out, err := runMaven(settings("reader", readerToken), local, "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get",
		"-Dartifact=dev.cratectl.signed:lib:1.0.0", "-DremoteRepositories=cratectl::default::"+p.base+"/r/signed-proxy/", "-Dtransitive=false"); err != nil {
		t.Fatal("stock Maven resolution through the signature-pinning proxy", err, out)
	}
}

// A Sigstore policy on proxies of Maven Central (ADR 0177): one accepts the
// release workflows of sigstore-java and protobuf-specs, another accepts
// only cosign's. Through the first, a reader is served sigstore-java 2.4.0's
// POM and jar because each one's .sigstore.json, fetched from Central, signs
// its exact bytes for that workflow, and the response names it. Stock Maven
// resolves protobuf-specs 0.5.2 through it. gson 2.11.0, which Central holds without bundles, is
// refused (403 maven_sigstore_required), and Maven cannot resolve it. The
// second proxy refuses sigstore-java, whose bundles name another
// publisher. A group cannot carry the policy. The proxies' remote is the
// mirror of Central that CRATECTL_MAVEN_CENTRAL_MIRROR names when set (CI
// sets Google's, since Central refuses shared runners), else Central.
func TestMavenSigstorePolicyThroughCentralProxyWithStockMaven(t *testing.T) {
	if publicJourney(t) {
		return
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
	trustedRoot, err := os.ReadFile("../crypto/testdata/sigstore/trusted_root.json")
	if err != nil {
		t.Fatal(err)
	}
	p, done := newReplicationPair(t, "maven-sigstore-other")
	defer done()
	// sigstore-java's jar is larger than the shared fixture's object cap.
	if p.s.Blobs, err = blob.New(t.TempDir(), 64<<20); err != nil {
		t.Fatal(err)
	}
	public := []string{"0.0.0.0/0", "::/0"}
	policy := func(prefixes ...string) *store.ProvenancePolicy {
		identities := []crypt.SigstoreIdentity{}
		for _, prefix := range prefixes {
			identities = append(identities, crypt.SigstoreIdentity{Issuer: "https://token.actions.githubusercontent.com", SubjectPrefix: prefix})
		}
		return &store.ProvenancePolicy{TrustedRoot: string(trustedRoot), Identities: identities}
	}
	central := mavenCentralURL(t)
	t.Logf("Maven Central remote: %s", central)
	proxy := func(name string, prefixes ...string) store.Repository {
		return store.Repository{Name: name, Format: "maven", Mode: "proxy", Access: "tenant", Settings: store.RepositorySettings{MavenSigstore: policy(prefixes...),
			Upstream: &upstream.Config{URL: central, Networks: public},
			Cache:    store.CacheSettings{FreshSeconds: 3600, StaleSeconds: 86400, NegativeSeconds: 60}}}
	}
	group, _ := json.Marshal(store.Repository{Name: "sigstore-group", Format: "maven", Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{"central-sigstore"}, MavenSigstore: policy("https://github.com/sigstore/sigstore-java/")}})
	mavenRepositories(t, p.s, p.source, proxy("central-sigstore", "https://github.com/sigstore/sigstore-java/", "https://github.com/sigstore/protobuf-specs/"),
		proxy("central-cosign", "https://github.com/sigstore/cosign/"))
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/repositories", string(group), "Content-Type", "application/json"); w.Code != 400 {
		t.Fatal("a group accepted a Sigstore policy", w.Code, w.Body.String())
	}
	reader := provisionReader(t, p, "maven-sigstore-reader")
	// retrievals reports the proxies' recorded fetches when a check fails.
	retrievals := func() string {
		var out []string
		_ = p.s.DB.Tx(context.Background(), p.source, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(context.Background(), `SELECT repository||' '||path||' '||state||' '||last_error FROM cratectl.retrievals ORDER BY repository,path LIMIT 50`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var line string
				if rows.Scan(&line) == nil {
					out = append(out, line)
				}
			}
			return rows.Err()
		})
		return strings.Join(out, "\n")
	}
	const base = "dev/sigstore/sigstore-java/2.4.0/sigstore-java-2.4.0"
	for _, file := range []string{base + ".pom", base + ".jar"} {
		w := mavenHTTP(t, p.s, reader, "GET", "/r/central-sigstore/"+file, "")
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("X-Cratectl-Signature-Identity"), "https://github.com/sigstore/sigstore-java/.github/workflows/") {
			t.Fatal("a file with an accepted bundle", file, w.Code, w.Header().Get("X-Cratectl-Signature-Identity"), w.Body.String(), retrievals())
		}
		if w := mavenHTTP(t, p.s, reader, "GET", "/r/central-cosign/"+file, ""); w.Code != 403 || !strings.Contains(w.Body.String(), "maven_sigstore_required") {
			t.Fatal("a file whose bundle names another publisher", file, w.Code, w.Body.String())
		}
	}
	if w := mavenHTTP(t, p.s, reader, "GET", "/r/central-sigstore/com/google/code/gson/gson/2.11.0/gson-2.11.0.jar", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "maven_sigstore_required") {
		t.Fatal("a file without a bundle", w.Code, w.Body.String())
	}

	work := t.TempDir()
	settings := filepath.Join(work, "settings.xml")
	// Every repository, Central included, is reached through the proxy, so
	// nothing bypasses its policy; the plugin comes from the local cache.
	if err := os.WriteFile(settings, []byte("<settings><mirrors><mirror><id>cratectl</id><mirrorOf>*</mirrorOf><url>"+p.base+"/r/central-sigstore/</url></mirror></mirrors>"+
		"<servers><server><id>cratectl</id><username>token</username><password>"+reader+"</password></server></servers></settings>"), 0600); err != nil {
		t.Fatal(err)
	}
	// The dependency plugin is build infrastructure, not content under
	// test: it is resolved first from Central (or the CI mirror) into a base
	// local repository, outside the policy.
	seeded := filepath.Join(work, "m2-base")
	if err := os.CopyFS(seeded, os.DirFS(filepath.Join(root, ".cache/cratectl-maven-replication-m2"))); err != nil {
		t.Fatal(err)
	}
	warm := filepath.Join(work, "warm-settings.xml")
	if err := os.WriteFile(warm, []byte("<settings/>"), 0600); err != nil {
		t.Fatal(err)
	}
	var warmed bytes.Buffer
	cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-s", warm, "-Dmaven.repo.local=" + seeded}, mavenCentralMirror(t, work)...), "org.apache.maven.plugins:maven-dependency-plugin:3.8.1:help")...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = work, &warmed, &warmed
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
	if err := cmd.Run(); err != nil {
		t.Fatal("resolve the dependency plugin from Central", err, warmed.String())
	}
	if _, err := os.Stat(filepath.Join(seeded, "com/google/code/gson/gson/2.11.0")); err == nil {
		t.Fatal("the control artifact is already in the local repository")
	}
	// Maven records which repository each local file came from and will not
	// use it for another; the warmed plugin is for any repository.
	if err := filepath.WalkDir(seeded, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Name() == "_remote.repositories" {
			return os.Remove(path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	resolve := func(coordinate string) (string, error) {
		local := filepath.Join(work, "m2-"+strings.ReplaceAll(coordinate, ":", "-"))
		if err := os.CopyFS(local, os.DirFS(seeded)); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(mvn, "-B", "-ntp", "-C", "-s", settings, "-Dmaven.repo.local="+local,
			"org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get", "-Dartifact="+coordinate, "-DremoteRepositories=cratectl::default::"+p.base+"/r/central-sigstore/", "-Dtransitive=false")
		cmd.Dir, cmd.Stdout, cmd.Stderr = work, &out, &out
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1", "MAVEN_OPTS=-Djava.net.useSystemProxies=false"}
		err := cmd.Run()
		return out.String(), err
	}
	// sigstore-java's POM imports BOMs that Central holds without bundles,
	// which the policy refuses like any file; protobuf-specs needs none.
	if out, err := resolve("dev.sigstore:protobuf-specs:0.5.2"); err != nil {
		t.Fatal("stock Maven resolution of an artifact with accepted bundles", err, out)
	}
	if out, err := resolve("com.google.code.gson:gson:2.11.0"); err == nil {
		t.Fatal("stock Maven resolved an artifact without bundles", out)
	}
}
