//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/url"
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
)

// nexusFixture is a running Nexus Repository OSS container with the
// candidate cratectl CLI and its owner-private configuration inside it.
type nexusFixture struct {
	t                     *testing.T
	docker, name, private string
}

// startNexus starts the pinned Nexus image without publishing a port and
// installs a Linux build of the candidate CLI configured for the pair's
// source tenant over TLS.
func startNexus(t *testing.T, p *replicationPair) *nexusFixture {
	t.Helper()
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Nexus Repository; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	f := &nexusFixture{t: t, docker: docker, name: "cratectl-nexus-" + strconv.FormatInt(time.Now().UnixNano(), 36), private: t.TempDir()}
	binary := filepath.Join(f.private, "bin", "cratectl")
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", binary, "./cmd/cratectl")
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("linux CLI build", err, string(out))
	}
	if strings.TrimSpace(f.run(true, "images", "-q", nexusImage)) == "" {
		f.run(true, "pull", "--platform", "linux/amd64", nexusImage)
	}
	f.run(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", f.name, "--add-host", "example.com:host-gateway",
		"-e", "INSTALL4J_ADD_VM_PARAMS=-Xms1g -Xmx1g -XX:MaxDirectMemorySize=1g -Djava.util.prefs.userRoot=/nexus-data/javaprefs", nexusImage)
	t.Cleanup(func() { exec.Command(docker, "stop", f.name).Run() })
	ready := false
	for attempt := 0; attempt < 120 && !ready; attempt++ {
		out, _ := exec2(docker, "exec", f.name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:8081/service/rest/v1/status/writable")
		ready = strings.TrimSpace(out) == "200"
		if !ready {
			time.Sleep(5 * time.Second)
		}
	}
	if !ready {
		t.Fatal("Nexus did not become writable", f.run(false, "logs", "--tail", "40", f.name))
	}
	token := filepath.Join(f.private, "admin.token")
	config, _ := json.Marshal(map[string]any{"version": 1, "url": strings.Replace(p.base, "127.0.0.1", "example.com", 1), "token_file": "/opt/migrate/admin.token", "ca_file": "/opt/migrate/ca.pem"})
	if os.WriteFile(token, []byte(p.sourceOwner), 0600) != nil || os.WriteFile(filepath.Join(f.private, "client.json"), config, 0600) != nil {
		t.Fatal("migration configuration")
	}
	f.exec(true, "mkdir -m 700 -p /opt/migrate/state && cp /nexus-data/admin.password /opt/migrate/source.password && chmod 600 /opt/migrate/source.password")
	for _, c := range [][2]string{{binary, "/opt/migrate/cratectl"}, {token, "/opt/migrate/admin.token"}, {filepath.Join(f.private, "client.json"), "/opt/migrate/client.json"}, {p.caFile, "/opt/migrate/ca.pem"}} {
		f.run(true, "cp", c[0], f.name+":"+c[1])
	}
	f.exec(true, "chmod 600 /opt/migrate/admin.token /opt/migrate/client.json && chmod 755 /opt/migrate/cratectl")
	return f
}

func (f *nexusFixture) run(want bool, args ...string) string {
	f.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(f.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		f.t.Fatal("docker", args, err, out.String())
	}
	return out.String()
}

// exec runs a shell script as root inside the container, with $A holding the
// Nexus administrator's credentials and $B its local address.
func (f *nexusFixture) exec(want bool, script string) string {
	f.t.Helper()
	return f.run(want, "exec", "-u", "0", f.name, "sh", "-c", `A="admin:$(cat /nexus-data/admin.password)"; B=http://127.0.0.1:8081; `+script)
}

// hosted creates a hosted source repository. Raw repositories hold
// arbitrary bytes, so they skip Nexus's content-type validation.
func (f *nexusFixture) hosted(format, repo string) {
	f.t.Helper()
	strict := strconv.FormatBool(format != "raw")
	f.exec(true, `curl -sf -u "$A" -X POST -H 'Content-Type: application/json' $B/service/rest/v1/repositories/`+format+`/hosted -d '{"name":"`+repo+
		`","online":true,"storage":{"blobStoreName":"default","strictContentTypeValidation":`+strict+`,"writePolicy":"ALLOW"}}'`)
}

// component uploads one file through Nexus's component upload API.
func (f *nexusFixture) component(repo, field, file string, data []byte) string {
	f.t.Helper()
	local := filepath.Join(f.private, file)
	if err := os.WriteFile(local, data, 0644); err != nil {
		f.t.Fatal(err)
	}
	f.run(true, "cp", local, f.name+":/tmp/"+file)
	return strings.TrimSpace(f.exec(true, `curl -s -o /dev/null -w '%{http_code}' -u "$A" -F '`+field+`=@/tmp/`+file+`' "$B/service/rest/v1/components?repository=`+repo+`"`))
}

func (f *nexusFixture) migrate(want bool, command string, extra ...string) string {
	f.t.Helper()
	args := append([]string{"exec", "-u", "0", f.name, "/opt/migrate/cratectl", "migrate-nexus", command, "--source", "http://127.0.0.1:8081", "--source-user", "admin",
		"--source-password-file", "/opt/migrate/source.password", "--config", "/opt/migrate/client.json", "--state", "/opt/migrate/state"}, extra...)
	return f.run(want, args...)
}

// npmTarball builds an npm package tarball with a package.json and a module.
func npmTarball(t *testing.T, name, version, module string) []byte {
	t.Helper()
	manifest, _ := json.Marshal(map[string]any{"name": name, "version": version, "main": "index.js", "license": "MIT", "description": "cratectl migration fixture"})
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	w := tar.NewWriter(z)
	for _, f := range [][2]string{{"package/package.json", string(manifest)}, {"package/index.js", module}} {
		if err := w.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg, ModTime: time.Unix(1700000000, 0)}); err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(f[1]))
	}
	if w.Close() != nil || z.Close() != nil {
		t.Fatal("tarball")
	}
	return out.Bytes()
}

// The migration tool moves hosted npm and PyPI repositories from a real
// Nexus Repository into cratectl through cratectl's own publication APIs:
// tarballs become npm versions with the dist-tags that name them, and
// wheels become Python distributions, while Nexus's package documents and
// index pages are counted as derived and not copied. Stock npm installs the
// latest version and stock pip downloads a pinned wheel from cratectl with
// exact bytes; a later sync copies only a new version, which moves latest;
// cutover makes both source repositories read-only and rollback reverses it.
func TestNexusMigrationOfNPMAndPyPIWithStockClients(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock node is required; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	pip := filepath.Join(root, ".cache/cratectl-clients-venv/bin/pip")
	if found, err := exec.LookPath("pip"); err == nil {
		pip = found
	}
	if _, err := os.Stat(pip); err != nil {
		t.Fatal("stock pip is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "migrate-formats-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "npm-libs", Format: "npm", Mode: "hosted", Access: "restricted"},
		store.Repository{Name: "pypi-libs", Format: "pypi", Mode: "hosted", Access: "tenant"})
	provision := func(actor string) string {
		t.Helper()
		token, err := crypt.Token()
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(context.Background(), p.ownerDSN, p.source.Tenant, actor, "reader", token, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		return token
	}
	consumer, stranger := provision("npm-consumer"), provision("npm-stranger")
	f := startNexus(t, p)
	f.hosted("npm", "npm-src")
	f.hosted("pypi", "pypi-src")
	// Source roles the operator translates explicitly; Nexus created the
	// repository-view privileges with the repositories.
	for _, role := range [][2]string{{"npm-consumers", `"nx-repository-view-npm-npm-src-read","nx-repository-view-npm-npm-src-browse","nx-repository-view-*-*-read"`},
		{"npm-publishers", `"nx-repository-view-npm-npm-src-add","nx-repository-view-npm-npm-src-edit","nx-repository-view-npm-npm-src-read"`}} {
		f.exec(true, `curl -sf -u "$A" -X POST -H 'Content-Type: application/json' $B/service/rest/v1/security/roles -d '{"id":"`+role[0]+`","name":"`+role[0]+
			`","description":"cratectl migration fixture","privileges":[`+role[1]+`],"roles":[]}'`)
	}
	tarballs := map[string][]byte{}
	for _, version := range []string{"1.0.0", "1.1.0"} {
		tarballs[version] = npmTarball(t, "migrated-words", version, "module.exports = 'Hello from "+version+"';\n")
		if code := f.component("npm-src", "npm.asset", "migrated-words-"+version+".tgz", tarballs[version]); code != "204" {
			t.Fatal("npm upload to Nexus", version, code)
		}
	}
	wheelName, wheel := pythonWheel(t, "migrated_words", "1.0", "", "salutation = 'Hello from Nexus'\n")
	if code := f.component("pypi-src", "pypi.asset", wheelName, wheel); code != "204" {
		t.Fatal("pypi upload to Nexus", code)
	}
	mapping := []string{"--map", "npm-src=npm-libs", "--map", "pypi-src=pypi-libs", "--grant", "npm-consumers=npm-consumer", "--grant", "npm-publishers=npm-publisher"}
	out := f.migrate(true, "plan", mapping...)
	var plan struct {
		Grants []struct {
			Role, Actor, Target string
			Read, Write         bool
		} `json:"grants"`
		Untranslated []string `json:"untranslated_privileges"`
		Mappings     []struct {
			Source        string
			Supported     bool
			Copy, Derived int
			TargetFormat  string `json:"target_format"`
			Reason        string
		} `json:"mappings"`
		Changed bool `json:"changed"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 2 || !plan.Mappings[0].Supported || plan.Mappings[0].Copy != 2 || plan.Mappings[0].Derived < 1 ||
		!plan.Mappings[1].Supported || plan.Mappings[1].Copy != 1 || len(plan.Grants) != 2 ||
		plan.Grants[0].Actor != "npm-consumer" || !plan.Grants[0].Read || plan.Grants[0].Write || plan.Grants[0].Target != "npm-libs" ||
		plan.Grants[1].Actor != "npm-publisher" || !plan.Grants[1].Read || !plan.Grants[1].Write ||
		!strings.Contains(strings.Join(plan.Untranslated, ";"), "nx-repository-view-*-*-read covers every repository") {
		t.Fatal("plan", out)
	}
	if w := mavenHTTP(t, p.s, consumer, "GET", "/npm/npm-libs/migrated-words", ""); w.Code == 200 {
		t.Fatal("the consumer read the restricted repository before the grants were applied")
	}
	out = f.migrate(true, "sync", mapping...)
	if !strings.Contains(out, `"copied":3,`) || !strings.Contains(out, `"grants":2`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", mapping...); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	sourceTags := func() map[string]string {
		t.Helper()
		var document struct {
			Tags map[string]string `json:"dist-tags"`
		}
		raw := f.exec(true, `curl -sf -u "$A" $B/repository/npm-src/migrated-words`)
		if json.Unmarshal([]byte(raw), &document) != nil {
			t.Fatal("Nexus package document", raw)
		}
		return document.Tags
	}
	targetTags := func() map[string]string {
		t.Helper()
		var document struct {
			Tags map[string]string `json:"dist-tags"`
		}
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/npm/npm-libs/migrated-words", "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &document) != nil {
			t.Fatal("cratectl package document", w.Code, w.Body.String())
		}
		return document.Tags
	}
	if source, target := sourceTags(), targetTags(); source["latest"] == "" || target["latest"] != source["latest"] {
		t.Fatal("dist-tags", source, target)
	}

	// Stock clients consume the migrated packages from cratectl.
	private := t.TempDir()
	registry := p.base + "/npm/npm-libs/"
	installs := 0
	install := func(token, spec string) (string, error) {
		t.Helper()
		installs++
		home := filepath.Join(private, "npm-"+strconv.Itoa(installs))
		app := filepath.Join(home, "app")
		if err := os.MkdirAll(app, 0700); err != nil || os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name":"app","version":"1.0.0","private":true}`), 0600) != nil {
			t.Fatal(err)
		}
		rc := filepath.Join(home, ".npmrc")
		if err := os.WriteFile(rc, []byte("registry="+registry+"\n"+strings.TrimPrefix(registry, "https:")+":_authToken="+token+"\ncafile="+p.caFile+"\nfund=false\naudit=false\nupdate-notifier=false\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		cmd := exec.Command(npm, "install", spec, "--userconfig", rc, "--cache", filepath.Join(home, "cache"))
		cmd.Env = []string{"PATH=" + filepath.Dir(npm) + ":" + filepath.Dir(node) + ":/usr/bin:/bin", "HOME=" + home, "NO_PROXY=*", "no_proxy=*", "NPM_CONFIG_UPDATE_NOTIFIER=false"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = app, &buf, &buf
		if err := cmd.Run(); err != nil {
			return buf.String(), err
		}
		said, err := exec.Command(node, "-e", "process.chdir(process.argv[1]); process.stdout.write(require(process.argv[1] + '/node_modules/migrated-words'))", app).CombinedOutput()
		return string(said), err
	}
	if got, err := install(consumer, "migrated-words"); err != nil || got != "Hello from "+sourceTags()["latest"] {
		t.Fatal("stock npm install of the latest migrated version by the translated grant", err, got)
	}
	if got, err := install(stranger, "migrated-words"); err == nil {
		t.Fatal("stock npm installed from a restricted repository without a grant", got)
	}
	index := func() string {
		u, _ := url.Parse(p.base + "/pypi/pypi-libs/simple/")
		u.User = url.UserPassword("token", p.sourceOwner)
		return u.String()
	}
	dest := filepath.Join(private, "pip")
	var pipOut bytes.Buffer
	cmd := exec.Command(pip, "download", "--no-cache-dir", "--no-deps", "--dest", dest, "--cert", p.caFile, "--index-url", index(), "migrated-words==1.0")
	cmd.Env = []string{"PATH=" + filepath.Dir(pip) + ":/usr/bin:/bin", "HOME=" + private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1"}
	cmd.Stdout, cmd.Stderr = &pipOut, &pipOut
	if err := cmd.Run(); err != nil {
		t.Fatal("stock pip download of the migrated wheel", err, pipOut.String())
	}
	if got, err := os.ReadFile(filepath.Join(dest, wheelName)); err != nil || !bytes.Equal(got, wheel) {
		t.Fatal("migrated wheel bytes", err)
	}

	// A later sync copies only the new version, which carries latest.
	tarballs["1.2.0"] = npmTarball(t, "migrated-words", "1.2.0", "module.exports = 'Hello from 1.2.0';\n")
	if code := f.component("npm-src", "npm.asset", "migrated-words-1.2.0.tgz", tarballs["1.2.0"]); code != "204" {
		t.Fatal("npm upload of 1.2.0", code)
	}
	if out = f.migrate(true, "sync", mapping...); !strings.Contains(out, `"copied":1,`) {
		t.Fatal("incremental sync", out)
	}
	if source, target := sourceTags(), targetTags(); target["latest"] != source["latest"] {
		t.Fatal("dist-tags after the incremental sync", source, target)
	}

	// Cutover makes both sources read-only; rollback reverses it.
	out = f.migrate(true, "cutover", append(mapping, "--authorize-source-change")...)
	var cutover struct {
		Cutover map[string]string `json:"cutover"`
	}
	if json.Unmarshal([]byte(out), &cutover) != nil || !strings.HasSuffix(cutover.Cutover["npm-src"], "-> DENY") || !strings.HasSuffix(cutover.Cutover["pypi-src"], "-> DENY") {
		t.Fatal("cutover", out)
	}
	late := npmTarball(t, "migrated-words", "1.3.0", "module.exports = 'too late';\n")
	if code := f.component("npm-src", "npm.asset", "migrated-words-1.3.0.tgz", late); code == "204" {
		t.Fatal("the source accepted an npm upload after cutover")
	}
	f.migrate(true, "rollback", append(mapping, "--authorize-source-change")...)
	if code := f.component("npm-src", "npm.asset", "migrated-words-1.3.0.tgz", late); code != "204" {
		t.Fatal("the source stayed read-only after rollback", code)
	}
}

// A measured migration of one thousand assets from a real Nexus Repository:
// the plan, the sync and the verification each complete, every asset is
// copied once, a repeated sync copies nothing, and the durations and
// throughput are logged for the evidence record.
func TestNexusMigrationAtScaleIsMeasured(t *testing.T) {
	p, done := newReplicationPairWith(t, "migrate-scale-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "bulk-files", Format: "generic", Mode: "hosted", Access: "tenant"})
	f := startNexus(t, p)
	f.hosted("raw", "bulk-src")
	const assets = 1000
	started := time.Now()
	f.exec(true, `i=0; while [ $i -lt `+strconv.Itoa(assets)+` ]; do head -c 4096 /dev/urandom > /tmp/bulk; curl -sf -u "$A" --upload-file /tmp/bulk "$B/repository/bulk-src/batch-$((i % 20))/file-$i.bin" || exit 1; i=$((i + 1)); done`)
	t.Logf("filled the source with %d assets in %s", assets, time.Since(started).Round(time.Millisecond))
	mapping := []string{"--map", "bulk-src=bulk-files"}
	started = time.Now()
	out := f.migrate(true, "plan", mapping...)
	planned := time.Since(started)
	if !strings.Contains(out, `"copy":`+strconv.Itoa(assets)) {
		t.Fatal("plan", out)
	}
	started = time.Now()
	out = f.migrate(true, "sync", mapping...)
	synced := time.Since(started)
	var report struct {
		Copied      int   `json:"copied"`
		CopiedBytes int64 `json:"copied_bytes"`
	}
	if json.Unmarshal([]byte(out), &report) != nil || report.Copied != assets || report.CopiedBytes != assets*4096 {
		t.Fatal("sync", out)
	}
	started = time.Now()
	if out = f.migrate(true, "verify", mapping...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":`+strconv.Itoa(assets)) {
		t.Fatal("verify", out)
	}
	verified := time.Since(started)
	if out = f.migrate(true, "sync", mapping...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a repeated sync copied again", out)
	}
	t.Logf("migration scale: %d assets, %d bytes; plan %s; sync %s (%.1f assets/s, %.2f MiB/s); verify %s",
		assets, report.CopiedBytes, planned.Round(time.Millisecond), synced.Round(time.Millisecond), float64(assets)/synced.Seconds(),
		float64(report.CopiedBytes)/(1<<20)/synced.Seconds(), verified.Round(time.Millisecond))
}

// The Nexus importer copies a Docker repository into a cratectl OCI
// repository through the registry API Nexus serves under the repository's
// path: a multi-platform image index with its children, attestations and
// blobs, and a file artifact with two tags. Stock ORAS reads the same
// digests and bytes from cratectl. A later sync moves a tag the migration
// set when the source moves it; cutover makes the source refuse pushes and
// rollback restores them; a tag someone re-pointed in cratectl is reported
// as a conflict and left alone.
func TestNexusMigrationOfDockerWithStockORAS(t *testing.T) {
	root, _ := filepath.Abs("../..")
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("stock oras is required at", oras, err)
	}
	p, done := newReplicationPairWith(t, "migrate-docker-other", true)
	defer done()
	// The migration client reaches cratectl as example.com, so upload
	// Locations name it; host clients resolve it to loopback.
	public := strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	p.s.PublicURL = public
	// Image layers exceed the harness's 1 MiB object limit.
	blobs, err := blob.New(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	p.s.Blobs = blobs
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "oci-apps", Format: "oci", Mode: "hosted", Access: "tenant"})
	f := startNexus(t, p)
	// The connector port is reachable only inside the container's network
	// namespace; the importer itself reads through the main port.
	f.exec(true, `curl -sf -u "$A" -X POST -H 'Content-Type: application/json' $B/service/rest/v1/repositories/docker/hosted -d '{"name":"docker-src","online":true,`+
		`"storage":{"blobStoreName":"default","strictContentTypeValidation":true,"writePolicy":"ALLOW"},"docker":{"v1Enabled":false,"forceBasicAuth":true,"httpPort":8082}}'`)
	password := strings.TrimSpace(f.exec(true, "cat /nexus-data/admin.password"))
	fixtures := filepath.Join(f.private, "fixtures")
	if err := os.MkdirAll(fixtures, 0755); err != nil {
		t.Fatal(err)
	}
	notes := func(text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixtures, "notes.txt"), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
	}
	push := func(want bool, tags string) string {
		t.Helper()
		return f.run(want, "run", "--rm", "--network", "container:"+f.name, "-v", fixtures+":/work", "-w", "/work", harborOrasImage,
			"push", "--plain-http", "-u", "admin", "-p", password, "127.0.0.1:8082/apps/notes:"+tags, "notes.txt:text/plain")
	}
	notes("notes held in Nexus 1\n")
	push(true, "1.0,latest")
	for attempt := 0; ; attempt++ {
		var out bytes.Buffer
		cmd := exec.Command(f.docker, "run", "--rm", "--network", "container:"+f.name, harborOrasImage, "cp", "--to-plain-http", "--to-username", "admin", "--to-password", password,
			"-r", harborFixtureIndex, "127.0.0.1:8082/apps/busybox:1.37.0")
		cmd.Stdout, cmd.Stderr = &out, &out
		if cmd.Run() == nil {
			break
		}
		if attempt == 2 {
			t.Fatal("copy the fixture image into Nexus", out.String())
		}
		time.Sleep(10 * time.Second)
	}
	mapping := []string{"--map", "docker-src=oci-apps"}
	out := f.migrate(true, "plan", mapping...)
	var plan struct {
		Mappings []struct {
			Supported              bool
			Copy, Referenced, Skip int
		} `json:"mappings"`
		Unsupported []string `json:"unsupported"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Copy < 4 || plan.Mappings[0].Referenced < 4 ||
		strings.Contains(strings.Join(plan.Unsupported, ";"), "docker-src/") {
		t.Fatal("plan", out)
	}
	out = f.migrate(true, "sync", mapping...)
	if !strings.Contains(out, `"copied":`+strconv.Itoa(plan.Mappings[0].Copy)+`,`) {
		t.Fatal("sync", plan.Mappings[0].Copy, out)
	}
	if out = f.migrate(true, "verify", mapping...); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	if out = f.migrate(true, "sync", mapping...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a repeated sync copied again", out)
	}

	// Stock ORAS reads the migrated digests and bytes from cratectl.
	host := strings.TrimPrefix(public, "https://")
	orasHost := func(dir string, args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		cmd := exec.Command(oras, append(args, "--resolve", host+":127.0.0.1", "--ca-file", p.caFile, "--username", "token", "--password", p.sourceOwner)...)
		cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}, &buf, &buf
		if err := cmd.Run(); err != nil {
			t.Fatal("oras", args, err, buf.String())
		}
		return buf.String()
	}
	if out := orasHost("", "manifest", "fetch", "--descriptor", host+"/oci-apps/apps/busybox:1.37.0"); !strings.Contains(out, "sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028") {
		t.Fatal("the migrated index differs", out)
	}
	pulled := func(tag string) string {
		t.Helper()
		dir := t.TempDir()
		orasHost("", "pull", "--output", dir, host+"/oci-apps/apps/notes:"+tag)
		got, err := os.ReadFile(filepath.Join(dir, "notes.txt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	if got := pulled("1.0"); got != "notes held in Nexus 1\n" || pulled("latest") != got {
		t.Fatal("the migrated artifact differs", got)
	}

	// A later sync follows latest, which the migration set, to the source's
	// new version.
	notes("notes held in Nexus 2\n")
	push(true, "1.1,latest")
	if out = f.migrate(true, "sync", mapping...); strings.Contains(out, `"copied":0,`) || pulled("latest") != "notes held in Nexus 2\n" || pulled("1.0") != "notes held in Nexus 1\n" {
		t.Fatal("incremental sync", out)
	}
	if out = f.migrate(true, "verify", mapping...); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify after the incremental sync", out)
	}

	// Cutover makes the Docker repository refuse pushes; rollback reverses it.
	out = f.migrate(true, "cutover", append(mapping, "--authorize-source-change")...)
	var cutover struct {
		Cutover map[string]string `json:"cutover"`
	}
	if json.Unmarshal([]byte(out), &cutover) != nil || cutover.Cutover["docker-src"] != "ALLOW -> DENY" {
		t.Fatal("cutover", out)
	}
	notes("notes held in Nexus 3\n")
	push(false, "1.2,latest")
	f.migrate(true, "rollback", append(mapping, "--authorize-source-change")...)
	push(true, "1.2,latest")

	// Someone re-points latest in cratectl; the source's move is now a
	// conflict, which sync reports and never overwrites.
	local := t.TempDir()
	if err := os.WriteFile(filepath.Join(local, "notes.txt"), []byte("changed in cratectl\n"), 0644); err != nil {
		t.Fatal(err)
	}
	orasHost(local, "push", host+"/oci-apps/apps/notes:latest", "notes.txt:text/plain")
	out = f.migrate(false, "sync", mapping...)
	if !strings.Contains(out, `"conflicts":["docker-src/v2/apps/notes/manifests/latest"]`) || pulled("latest") != "changed in cratectl\n" || pulled("1.2") != "notes held in Nexus 3\n" {
		t.Fatal("a re-pointed tag was not reported as a conflict", out)
	}
}
