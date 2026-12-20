//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// pulpImage is Pulp 3's all-in-one image (multi-architecture index).
const pulpImage = "docker.io/pulp/pulp@sha256:451c344b8c469570c151c36259c67f6e26c93cfae4855df74b4431842a7e97c3"

// pulpAPI prefixes a shell script run in the Pulp container with the admin's
// curl arguments and the API root, and a helper that waits for a task.
const pulpAPI = `A="-s -u admin:cratectl-pulp-pass"; B=http://127.0.0.1/pulp/api/v3;
field() { python3 -c "import json,sys; print(json.load(sys.stdin)$1)"; }
wait_task() { for i in $(seq 1 90); do S=$(curl $A http://127.0.0.1$1 | field '["state"]'); [ "$S" = completed ] && return 0; [ "$S" = failed ] && { curl $A http://127.0.0.1$1 >&2; return 1; }; sleep 1; done; return 1; }
`

// pulpFixture is a real Pulp 3 server in a container, with the Linux
// cratectl CLI, an administrator's client configuration and the source
// password copied in under /opt/migrate.
type pulpFixture struct {
	t                     *testing.T
	docker, name, private string
}

func startPulp(t *testing.T, p *replicationPair) *pulpFixture {
	t.Helper()
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run Pulp; integration never silently skips", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	f := &pulpFixture{t: t, docker: docker, private: t.TempDir(), name: "cratectl-pulp-" + strconv.FormatInt(time.Now().UnixNano(), 36)}
	binary := filepath.Join(f.private, "bin", "cratectl")
	build := exec.Command(filepath.Join(root, ".cache/go/bin/go"), "build", "-trimpath", "-o", binary, "./cmd/cratectl")
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatal("linux CLI build", err, string(out))
	}
	settings := filepath.Join(f.private, "pulp-settings")
	os.MkdirAll(settings, 0755)
	// The registry authenticates with tokens, as a production Pulp does: the
	// image's own openssl makes the token signing key.
	f.run(true, "run", "--rm", "-v", settings+":/etc/pulp", "--entrypoint", "sh", pulpImage, "-c",
		"mkdir -p /etc/pulp/certs && openssl ecparam -genkey -name prime256v1 -noout -out /etc/pulp/certs/token_private_key.pem && "+
			"openssl ec -in /etc/pulp/certs/token_private_key.pem -pubout -out /etc/pulp/certs/token_public_key.pem 2>/dev/null && chmod 644 /etc/pulp/certs/*.pem")
	os.WriteFile(filepath.Join(settings, "settings.py"), []byte("CONTENT_ORIGIN='http://127.0.0.1'\nSECRET_KEY='cratectl-local-test-secret-key-0123456789abcdef'\nANALYTICS=False\n"+
		"TOKEN_SERVER='http://127.0.0.1/token/'\nTOKEN_SIGNATURE_ALGORITHM='ES256'\nPUBLIC_KEY_PATH='/etc/pulp/certs/token_public_key.pem'\nPRIVATE_KEY_PATH='/etc/pulp/certs/token_private_key.pem'\n"), 0644)
	f.run(true, "run", "--detach", "--rm", "--name", f.name, "--add-host", "example.com:host-gateway", "-v", settings+":/etc/pulp", pulpImage)
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "2", f.name).Run() })
	// On Linux the container's root owns what it writes into the mounted
	// settings; hand it back before the test's temporary directory is removed.
	t.Cleanup(func() {
		exec.Command(docker, "exec", "-u", "0", f.name, "chown", "-R", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()), "/etc/pulp").Run()
	})
	ready := false
	for attempt := 0; attempt < 60 && !ready; attempt++ {
		out, _ := exec2(docker, "exec", f.name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1/pulp/api/v3/status/")
		ready = strings.TrimSpace(out) == "200"
		if !ready {
			time.Sleep(5 * time.Second)
		}
	}
	if !ready {
		t.Fatal("Pulp did not become ready", f.run(false, "logs", "--tail", "40", f.name))
	}
	f.inside(true, "pulpcore-manager reset-admin-password --password cratectl-pulp-pass >/dev/null 2>&1")
	token := filepath.Join(f.private, "admin.token")
	os.WriteFile(token, []byte(p.sourceOwner), 0600)
	config, _ := json.Marshal(map[string]any{"version": 1, "url": strings.Replace(p.base, "127.0.0.1", "example.com", 1), "token_file": "/opt/migrate/admin.token", "ca_file": "/opt/migrate/ca.pem"})
	os.WriteFile(filepath.Join(f.private, "client.json"), config, 0600)
	os.WriteFile(filepath.Join(f.private, "source.password"), []byte("cratectl-pulp-pass"), 0600)
	f.inside(true, "mkdir -m 700 -p /opt/migrate/state")
	for _, c := range [][2]string{{binary, "/opt/migrate/cratectl"}, {token, "/opt/migrate/admin.token"}, {filepath.Join(f.private, "client.json"), "/opt/migrate/client.json"},
		{p.caFile, "/opt/migrate/ca.pem"}, {filepath.Join(f.private, "source.password"), "/opt/migrate/source.password"}} {
		f.run(true, "cp", c[0], f.name+":"+c[1])
	}
	f.inside(true, "chmod 600 /opt/migrate/admin.token /opt/migrate/client.json /opt/migrate/source.password && chmod 755 /opt/migrate/cratectl")
	return f
}

func (f *pulpFixture) run(want bool, args ...string) string {
	f.t.Helper()
	var out bytes.Buffer
	cmd := exec.Command(f.docker, args...)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); (err == nil) != want {
		f.t.Fatal("docker", args[:min(len(args), 4)], err, out.String())
	}
	return out.String()
}

func (f *pulpFixture) inside(want bool, script string) string {
	f.t.Helper()
	return f.run(want, "exec", "-u", "0", f.name, "sh", "-c", script)
}

// api runs a script in the container with the admin's API helpers.
func (f *pulpFixture) api(script string) string {
	f.t.Helper()
	return strings.TrimSpace(f.run(true, "exec", "-u", "0", f.name, "bash", "-c", pulpAPI+script))
}

// copyIn places bytes at a path in the container.
func (f *pulpFixture) copyIn(data []byte, target string) {
	f.t.Helper()
	local := filepath.Join(f.private, "upload")
	os.WriteFile(local, data, 0644)
	f.run(true, "cp", local, f.name+":"+target)
}

// repository creates a repository of a Pulp type and returns its href.
func (f *pulpFixture) repository(kind, name string, autopublish bool) string {
	f.t.Helper()
	return f.api(`curl $A -X POST -H "Content-Type: application/json" $B/repositories/` + kind + `/ -d '{"name":"` + name + `","autopublish":` + strconv.FormatBool(autopublish) + `}' >/dev/null;
curl $A "$B/repositories/` + kind + `/?name=` + name + `" | field '["results"][0]["pulp_href"]'`)
}

// distribution serves a repository or a publication at a base path.
func (f *pulpFixture) distribution(kind, name, source string) {
	f.t.Helper()
	f.api(`T=$(curl $A -X POST -H "Content-Type: application/json" $B/distributions/` + kind + `/ -d '{"name":"` + name + `","base_path":"` + name + `",` + source + `}' | field '["task"]'); wait_task $T`)
}

func (f *pulpFixture) migrate(want bool, command string, extra ...string) string {
	f.t.Helper()
	args := append([]string{"exec", "-u", "0", f.name, "/opt/migrate/cratectl", "migrate-pulp", command, "--source", "http://127.0.0.1", "--source-user", "admin",
		"--source-password-file", "/opt/migrate/source.password", "--config", "/opt/migrate/client.json", "--state", "/opt/migrate/state"}, extra...)
	return f.run(want, args...)
}

// cratectl migrate-pulp plans, syncs (resuming an interrupted run),
// verifies and incrementally re-syncs a Pulp file repository from a real
// Pulp 3 server, downloading through the repository's distribution; Pulp
// cannot freeze repositories through its API, so cutover refuses until the
// operator attests a manual freeze, records the source inventory
// fingerprint, and rollback reports a later source change.
func TestPulpMigrationWithRealPulp(t *testing.T) {
	p, done := newReplicationPairWith(t, "pulp-migrate-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-files", Format: "generic", Mode: "hosted", Access: "tenant"})
	f := startPulp(t, p)
	repoHref := f.repository("file/file", "files-src", true)
	f.distribution("file/file", "files-src", `"repository":"`+repoHref+`"`)
	upload := func(path, body string) {
		t.Helper()
		f.copyIn([]byte(body), "/tmp/upload")
		f.api(`T=$(curl $A -X POST -F file=@/tmp/upload -F relative_path=` + path + ` -F repository=` + repoHref + ` $B/content/file/files/ | field '["task"]'); wait_task $T`)
	}
	files := map[string]string{"docs/readme.txt": "Acme documentation\n", "docs/guide/intro.md": "# Introduction\n", "bin/tool-1.0.tgz": strings.Repeat("tool bytes ", 500)}
	for path, body := range files {
		upload(path, body)
	}
	migrate := func(want bool, command string, extra ...string) string {
		t.Helper()
		return f.migrate(want, command, append([]string{"--map", "files-src=pulp-files"}, extra...)...)
	}
	out := migrate(true, "plan")
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
		Changed bool `json:"changed"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || plan.Changed || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Copy != 3 {
		t.Fatal("plan", out)
	}
	if saved := f.inside(true, "cat /opt/migrate/state/plan.json"); !strings.Contains(saved, `"source_server": "Pulp/`) || !strings.Contains(saved, "cratectl-pulp-migration-plan-v1") {
		t.Fatal("saved plan", saved[:min(len(saved), 1500)])
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/pulp-files/docs/readme.txt", ""); w.Code != 404 {
		t.Fatal("the dry run changed cratectl", w.Code)
	}
	migrate(false, "sync", "--max-assets", "2")
	if out = migrate(true, "sync"); !strings.Contains(out, `"resumed_from_checkpoint":2`) {
		t.Fatal("resumed sync", out)
	}
	if out = migrate(true, "verify"); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	for path, body := range files {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/pulp-files/"+path, ""); w.Code != 200 || w.Body.String() != body {
			t.Fatal("migrated bytes", path, w.Code)
		}
	}
	upload("docs/changelog.txt", "1.1: new\n")
	if out = migrate(true, "sync"); !strings.Contains(out, `"copied":1,`) {
		t.Fatal("incremental sync", out)
	}
	if out = migrate(false, "cutover", "--authorize-source-change"); !strings.Contains(out, "--source-frozen") {
		t.Fatal("cutover without a manual freeze", out)
	}
	out = migrate(true, "cutover", "--authorize-source-change", "--source-frozen")
	if !strings.Contains(out, `"frozen by operator"`) || !strings.Contains(out, `"source_inventory_sha256"`) {
		t.Fatal("cutover", out)
	}
	upload("docs/late.txt", "written after cutover\n")
	if out = migrate(true, "rollback", "--authorize-source-change", "--source-frozen"); !strings.Contains(out, `"source_changed_since_cutover":true`) {
		t.Fatal("rollback did not report the later source change", out)
	}
}

// cratectl migrate-pulp moves RPM and Python repositories from a real Pulp 3
// server (ADR 0200). Two stock-built RPMs in an autopublished repository
// (Pulp's default nested layout) and one in a repository published by hand
// with the flat layout move into hosted RPM repositories at their canonical
// locations, each downloaded from where its publication serves it; a wheel
// moves into a hosted PyPI repository under its project and version. The
// plan copies only what is missing, verify is complete, cratectl serves the
// exact bytes, stock dnf in the Pulp container installs a migrated package
// over HTTPS, stock pip downloads the migrated wheel, and a second sync
// copies nothing.
func TestPulpMigrationOfRPMAndPythonWithRealPulp(t *testing.T) {
	pip, err := exec.LookPath("pip")
	if err != nil {
		t.Fatal("stock pip is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-rpm-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "pulp-rpms", Format: store.RPMFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pulp-flat", Format: store.RPMFormat, Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pulp-python", Format: "pypi", Mode: "hosted", Access: "tenant"})
	f := startPulp(t, p)
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join("..", "rpm", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	packages := map[string][]byte{"cratectl-base-1.0-1.noarch.rpm": read("cratectl-base-1.0-1.noarch.rpm"), "cratectl-hello-2.1-3.noarch.rpm": read("cratectl-hello-2.1-3.noarch.rpm")}
	uploadRPM := func(repo, name string) {
		t.Helper()
		f.copyIn(packages[name], "/tmp/"+name)
		f.api(`T=$(curl $A -X POST -F file=@/tmp/` + name + ` -F repository=` + repo + ` $B/content/rpm/packages/ | field '["task"]'); wait_task $T`)
	}
	rpms := f.repository("rpm/rpm", "rpms-src", true)
	f.distribution("rpm/rpm", "rpms-src", `"repository":"`+rpms+`"`)
	for name := range packages {
		uploadRPM(rpms, name)
	}
	flat := f.repository("rpm/rpm", "rpms-flat", false)
	uploadRPM(flat, "cratectl-base-1.0-1.noarch.rpm")
	publication := f.api(`V=$(curl $A http://127.0.0.1` + flat + ` | field '["latest_version_href"]');
T=$(curl $A -X POST -H "Content-Type: application/json" $B/publications/rpm/rpm/ -d "{\"repository_version\":\"$V\",\"layout\":\"flat\"}" | field '["task"]'); wait_task $T >/dev/null;
curl $A http://127.0.0.1$T | field '["created_resources"][0]'`)
	f.distribution("rpm/rpm", "rpms-flat", `"publication":"`+publication+`"`)
	if code := f.api(`curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1/pulp/content/rpms-flat/Packages/cratectl-base-1.0-1.noarch.rpm`); code != "200" {
		t.Fatal("the flat publication does not serve the package where its layout puts it", code)
	}
	python := f.repository("python/python", "py-src", true)
	f.distribution("python/pypi", "py-src", `"repository":"`+python+`"`)
	wheelName, wheel := pythonWheel(t, "pulp_words", "1.0", "", "salutation = 'Hello from Pulp'\n")
	f.copyIn(wheel, "/tmp/"+wheelName)
	f.api(`T=$(curl $A -X POST -F file=@/tmp/` + wheelName + ` -F relative_path=` + wheelName + ` -F repository=` + python + ` $B/content/python/packages/ | field '["task"]'); wait_task $T`)

	maps := []string{"--map", "rpms-src=pulp-rpms", "--map", "rpms-flat=pulp-flat", "--map", "py-src=pulp-python"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 3 {
		t.Fatal("plan", out)
	}
	for n, want := range []int{2, 1, 1} {
		if m := plan.Mappings[n]; !m.Supported || m.Copy != want || m.Assets != want {
			t.Fatal("plan mapping", n, out)
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rpm/pulp-rpms/Packages/c/cratectl-base-1.0-1.noarch.rpm", ""); w.Code != 404 {
		t.Fatal("the dry run changed cratectl", w.Code)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":4,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", maps...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":4`) {
		t.Fatal("verify", out)
	}
	for repo, names := range map[string][]string{"pulp-rpms": {"cratectl-base-1.0-1.noarch.rpm", "cratectl-hello-2.1-3.noarch.rpm"}, "pulp-flat": {"cratectl-base-1.0-1.noarch.rpm"}} {
		for _, name := range names {
			if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rpm/"+repo+"/Packages/c/"+name, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), packages[name]) {
				t.Fatal("migrated RPM bytes", repo, name, w.Code)
			}
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rpm/pulp-rpms/repodata/repomd.xml", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "primary") {
		t.Fatal("repodata of the migrated repository", w.Code)
	}
	// Stock dnf in the Pulp container installs a migrated package over HTTPS.
	repoFile := "[cratectl-pulp-rpms]\nname=cratectl pulp-rpms\nbaseurl=" + strings.Replace(p.base, "127.0.0.1", "example.com", 1) + "/rpm/pulp-rpms/\nsslcacert=/opt/migrate/ca.pem\n" +
		"username=token\npassword=" + p.sourceOwner + "\ngpgcheck=0\nenabled=1\nmetadata_expire=0\nskip_if_unavailable=False\n"
	f.copyIn([]byte(repoFile), "/etc/yum.repos.d/cratectl-pulp-rpms.repo")
	f.inside(true, "chmod 600 /etc/yum.repos.d/cratectl-pulp-rpms.repo")
	if out := f.inside(true, "dnf -y -q --disablerepo='*' --enablerepo=cratectl-pulp-rpms install cratectl-hello >/dev/null 2>&1 || dnf -y --disablerepo='*' --enablerepo=cratectl-pulp-rpms install cratectl-hello; rpm -q cratectl-hello"); !strings.Contains(out, "cratectl-hello-2.1-3.noarch") {
		t.Fatal("stock dnf install from the migrated repository", out)
	}
	// Stock pip downloads the migrated wheel.
	index, _ := url.Parse(p.base + "/pypi/pulp-python/simple/")
	index.User = url.UserPassword("token", p.sourceOwner)
	dest := filepath.Join(f.private, "pip")
	cmd := exec.Command(pip, "download", "--no-cache-dir", "--no-deps", "--dest", dest, "--cert", p.caFile, "--index-url", index.String(), "pulp-words==1.0")
	cmd.Env = []string{"PATH=" + filepath.Dir(pip) + ":/usr/bin:/bin", "HOME=" + f.private, "NO_PROXY=*", "no_proxy=*", "PIP_DISABLE_PIP_VERSION_CHECK=1"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal("stock pip download of the migrated wheel", err, string(out))
	}
	if got, err := os.ReadFile(filepath.Join(dest, wheelName)); err != nil || !bytes.Equal(got, wheel) {
		t.Fatal("migrated wheel bytes", err)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a second sync copied again", out)
	}
}

// cratectl migrate-pulp moves a Pulp container repository (ADR 0200) whose
// registry authenticates with tokens. Stock oras pushes an image into Pulp
// under two tags; the plan copies its manifest and tags, carrying the blobs
// they name, into a hosted OCI repository under the distribution's path;
// verify is complete; stock oras pulls the same digest and bytes from
// cratectl; a new tag pushed later is the only thing the next sync copies,
// and a repeated sync copies nothing.
func TestPulpMigrationOfContainersWithStockORAS(t *testing.T) {
	root, _ := filepath.Abs("../..")
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("stock oras is required at", oras, err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-oci-other", true)
	defer done()
	// The importer reaches cratectl as example.com, so upload Locations name
	// it; host clients resolve it to loopback.
	public := strings.Replace(p.base, "127.0.0.1", "example.com", 1)
	p.s.PublicURL = public
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-oci", Format: "oci", Mode: "hosted", Access: "tenant"})
	f := startPulp(t, p)
	fixtures := filepath.Join(f.private, "fixtures")
	if err := os.MkdirAll(fixtures, 0755); err != nil {
		t.Fatal(err)
	}
	push := func(text string, tags string) string {
		t.Helper()
		if err := os.WriteFile(filepath.Join(fixtures, "notes.txt"), []byte(text), 0644); err != nil {
			t.Fatal(err)
		}
		out := f.run(true, "run", "--rm", "--network", "container:"+f.name, "-v", fixtures+":/work", "-w", "/work", harborOrasImage,
			"push", "--plain-http", "-u", "admin", "-p", "cratectl-pulp-pass", "127.0.0.1/acme/words:"+tags, "notes.txt:text/plain")
		for _, line := range strings.Split(out, "\n") {
			if digest, ok := strings.CutPrefix(strings.TrimSpace(line), "Digest: "); ok {
				return digest
			}
		}
		t.Fatal("oras push printed no digest", out)
		return ""
	}
	first := push("notes held in Pulp 1\n", "1.0,latest")
	mapping := []string{"--map", "acme/words=pulp-oci"}
	out := f.migrate(true, "plan", mapping...)
	var plan struct {
		Mappings []struct {
			Supported                      bool
			Assets, Copy, Referenced, Skip int
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Copy != 3 || plan.Mappings[0].Referenced != 2 {
		t.Fatal("plan", out)
	}
	if out = f.migrate(true, "sync", mapping...); !strings.Contains(out, `"copied":3,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", mapping...); !strings.Contains(out, `"complete":true`) {
		t.Fatal("verify", out)
	}
	host := strings.TrimPrefix(public, "https://")
	orasHost := func(args ...string) string {
		t.Helper()
		var buf bytes.Buffer
		cmd := exec.Command(oras, append(args, "--resolve", host+":127.0.0.1", "--ca-file", p.caFile, "--username", "token", "--password", p.sourceOwner)...)
		cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}, &buf, &buf
		if err := cmd.Run(); err != nil {
			t.Fatal("oras", args, err, buf.String())
		}
		return buf.String()
	}
	pulled := func(tag string) (string, string) {
		t.Helper()
		dir := t.TempDir()
		orasHost("pull", "--output", dir, host+"/pulp-oci/acme/words:"+tag)
		got, err := os.ReadFile(filepath.Join(dir, "notes.txt"))
		if err != nil {
			t.Fatal(err)
		}
		return string(got), orasHost("manifest", "fetch", "--descriptor", host+"/pulp-oci/acme/words:"+tag)
	}
	for _, tag := range []string{"1.0", "latest"} {
		if got, descriptor := pulled(tag); got != "notes held in Pulp 1\n" || !strings.Contains(descriptor, first) {
			t.Fatal("the migrated image", tag, got, descriptor, first)
		}
	}
	second := push("notes held in Pulp 2\n", "2.0")
	if out = f.migrate(true, "sync", mapping...); !strings.Contains(out, `"copied":2,`) {
		t.Fatal("incremental sync", out)
	}
	if got, descriptor := pulled("2.0"); got != "notes held in Pulp 2\n" || !strings.Contains(descriptor, second) {
		t.Fatal("the incrementally migrated tag", got, descriptor, second)
	}
	if out = f.migrate(true, "sync", mapping...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a repeated sync copied again", out)
	}
}

// cratectl migrate-pulp moves Debian packages (ADR 0222) that stock dpkg-deb
// built, from a Pulp repository with a simple publication and one with a
// structured publication whose packages sit in two release components. The
// plan counts them, sync copies them to cratectl's pool paths with exact
// bytes, verify is complete, and stock apt installs a migrated package with
// its dependency from each once the administrator signs it. A distribution
// serving an older publication is refused rather than copied from.
func TestPulpMigrationOfDebianWithStockAPT(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apt and Pulp; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-deb-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-debs", Format: "apt", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "pulp-debs-structured", Format: "apt", Mode: "hosted", Access: "tenant"})
	c, fixtures := startAPTClient(t, docker, p)
	f := startPulp(t, p)
	packages := map[string][]byte{}
	for _, name := range []string{"cratectl-apt-base.deb", "cratectl-apt-hello.deb", "cratectl-apt-hello-1.0.deb"} {
		data, err := os.ReadFile(filepath.Join(fixtures, name))
		if err != nil {
			t.Fatal(err)
		}
		packages[name] = data
		f.copyIn(data, "/tmp/"+name)
	}
	upload := func(repo, name, release string) {
		t.Helper()
		f.api(`T=$(curl $A -X POST -F file=@/tmp/` + name + ` -F repository=` + repo + release + ` $B/content/deb/packages/ | field '["task"]'); wait_task $T`)
	}
	publish := func(repo, layout string) string {
		t.Helper()
		return f.api(`V=$(curl $A http://127.0.0.1` + repo + ` | field '["latest_version_href"]');
T=$(curl $A -X POST -H "Content-Type: application/json" $B/publications/deb/apt/ -d "{\"repository_version\":\"$V\",\"` + layout + `\":true}" | field '["task"]'); wait_task $T >/dev/null;
curl $A http://127.0.0.1$T | field '["created_resources"][0]'`)
	}
	simple := f.repository("deb/apt", "debs-simple", false)
	upload(simple, "cratectl-apt-base.deb", "")
	upload(simple, "cratectl-apt-hello.deb", "")
	f.distribution("deb/apt", "debs-simple", `"publication":"`+publish(simple, "simple")+`"`)
	structured := f.repository("deb/apt", "debs-structured", false)
	upload(structured, "cratectl-apt-base.deb", " -F distribution=bookworm -F component=main")
	upload(structured, "cratectl-apt-hello-1.0.deb", " -F distribution=bookworm -F component=contrib")
	f.distribution("deb/apt", "debs-structured", `"publication":"`+publish(structured, "structured")+`"`)

	maps := []string{"--map", "debs-simple=pulp-debs", "--map", "debs-structured=pulp-debs-structured"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 2 {
		t.Fatal("plan", out)
	}
	for n, m := range plan.Mappings {
		if !m.Supported || m.Copy != 2 || m.Assets != 2 {
			t.Fatal("plan mapping", n, out)
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/apt/pulp-debs/pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb", ""); w.Code != 404 {
		t.Fatal("the dry run changed cratectl", w.Code)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":4,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", maps...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":4`) {
		t.Fatal("verify", out)
	}
	for repo, want := range map[string]map[string]string{
		"pulp-debs":            {"pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb": "cratectl-apt-base.deb", "pool/cratectl-apt-hello/2.0-1/all/cratectl-apt-hello.deb": "cratectl-apt-hello.deb"},
		"pulp-debs-structured": {"pool/cratectl-apt-base/1.0-1/all/cratectl-apt-base.deb": "cratectl-apt-base.deb", "pool/cratectl-apt-hello/1.0-1/all/cratectl-apt-hello.deb": "cratectl-apt-hello-1.0.deb"},
	} {
		for target, fixture := range want {
			if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/apt/"+repo+"/"+target, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), packages[fixture]) {
				t.Fatal("migrated Debian bytes", repo, target, w.Code)
			}
		}
	}
	// Stock apt installs a migrated package and its dependency from each
	// repository once the administrator signs it.
	for repo, greeting := range map[string]string{"pulp-debs": "Hello from a governed APT repository", "pulp-debs-structured": "Hello 1.0 from a governed APT repository"} {
		if code := c.sign(p, repo, "signer"); code != 201 && code != 200 {
			t.Fatal("sign", repo, code)
		}
		if out, err := c.install(p.sourceOwner, "cratectl-apt-hello", repo); err != nil || !strings.Contains(out, greeting) {
			t.Fatal("stock apt install from the migrated repository", repo, err, out)
		}
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a second sync copied again", out)
	}

	// A new version the distribution does not yet serve is refused rather
	// than inventoried from an older publication.
	upload(simple, "cratectl-apt-hello-1.0.deb", "")
	if out = f.migrate(false, "plan", maps...); !strings.Contains(out, "not its latest version") {
		t.Fatal("a stale publication was planned", out)
	}
	t.Log("stale publication refused:", strings.TrimSpace(out))
}

// cratectl migrate-pulp moves a Pulp Maven repository (ADR 0223). A library
// and an application that depends on it, with the library's artifact
// metadata, deployed through Pulp's Maven deploy endpoint, are copied to
// their Maven paths with exact bytes, verify is complete, and stock Maven
// resolves the application with its dependency from cratectl over HTTPS.
// Before, the plan reported the repository supported and copied nothing.
func TestPulpMigrationOfMavenWithStockMaven(t *testing.T) {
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
	p, done := newReplicationPairWith(t, "pulp-migrate-maven-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-maven", Format: "maven", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "pulp-maven-reader")
	f := startPulp(t, p)
	// Maven repositories take no autopublish setting.
	source := f.api(`curl $A -X POST -H "Content-Type: application/json" $B/repositories/maven/maven/ -d '{"name":"mvn-src"}' | field '["pulp_href"]'`)
	f.distribution("maven/maven", "mvn-src", `"repository":"`+source+`"`)
	files := map[string][]byte{}
	deploy := func(target string, body []byte) {
		t.Helper()
		files[target] = body
		f.copyIn(body, "/tmp/deploy")
		if code := f.api(`curl $A -o /dev/null -w "%{http_code}" -X PUT --data-binary @/tmp/deploy http://127.0.0.1/pulp/maven/mvn-src/` + target); code != "201" {
			t.Fatal("deploy to Pulp", target, code)
		}
	}
	pom := func(artifact, dependency string) []byte {
		body := `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>dev.cratectl.pulp</groupId><artifactId>` + artifact +
			`</artifactId><version>1.0.0</version><packaging>jar</packaging>`
		if dependency != "" {
			body += `<dependencies><dependency><groupId>dev.cratectl.pulp</groupId><artifactId>` + dependency + `</artifactId><version>1.0.0</version></dependency></dependencies>`
		}
		return []byte(body + `</project>`)
	}
	for _, artifact := range []struct{ name, dependency string }{{"pulp-lib", ""}, {"pulp-app", "pulp-lib"}} {
		dir := "dev/cratectl/pulp/" + artifact.name + "/1.0.0/" + artifact.name + "-1.0.0"
		deploy(dir+".jar", bytes.Repeat([]byte("migrated "+artifact.name+" bytes\n"), 300))
		deploy(dir+".pom", pom(artifact.name, artifact.dependency))
	}
	deploy("dev/cratectl/pulp/pulp-lib/maven-metadata.xml", []byte(`<?xml version="1.0" encoding="UTF-8"?><metadata><groupId>dev.cratectl.pulp</groupId>`+
		`<artifactId>pulp-lib</artifactId><versioning><latest>1.0.0</latest><release>1.0.0</release><versions><version>1.0.0</version></versions>`+
		`<lastUpdated>20261220000000</lastUpdated></versioning></metadata>`))

	maps := []string{"--map", "mvn-src=pulp-maven"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported             bool
			Assets, Copy, Derived int
		} `json:"mappings"`
	}
	// Pulp's deploy endpoint also keeps each artifact's maven-metadata.xml
	// with its MD5, SHA-1 and SHA-256 files. cratectl computes checksums,
	// so the six checksum files are derived and not copied.
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Assets != 12 || plan.Mappings[0].Copy != 6 ||
		plan.Mappings[0].Derived != 6 {
		listing, _ := exec2(f.docker, "exec", f.name, "python3", "-c", "import json; [print(a['path']) for a in json.load(open('/opt/migrate/state/plan.json'))['actions']]")
		t.Fatal("plan", out, listing)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":6,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", maps...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":6`) {
		t.Fatal("verify", out)
	}
	for target, body := range files {
		if strings.HasSuffix(target, "maven-metadata.xml") {
			continue
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/pulp-maven/"+target, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), body) {
			t.Fatal("migrated Maven bytes", target, w.Code)
		}
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/r/pulp-maven/dev/cratectl/pulp/pulp-lib/maven-metadata.xml", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "<version>1.0.0</version>") {
		t.Fatal("migrated Maven metadata", w.Code, w.Body.String())
	}

	// Stock Maven, trusting the operator's CA, resolves the application and
	// its dependency from the migrated repository with a reader's token.
	work := t.TempDir()
	truststore := filepath.Join(work, "truststore.p12")
	if err := os.WriteFile(truststore, mustRead(t, filepath.Join(java, "lib/security/cacerts")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(filepath.Join(java, "bin/keytool"), "-importcert", "-noprompt", "-alias", "cratectl-operator", "-file", p.caFile,
		"-keystore", truststore, "-storepass", "changeit").CombinedOutput(); err != nil {
		t.Fatal("keytool", err, string(out))
	}
	settings := filepath.Join(work, "settings.xml")
	if err := os.WriteFile(settings, []byte("<settings><servers><server><id>cratectl</id><username>token</username><password>"+reader+"</password></server></servers></settings>"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Maven's own plugins seed the local repository when an earlier
	// journey has kept them; otherwise Maven fetches them.
	local := filepath.Join(work, "local")
	if _, err := os.Stat(plugins); err == nil {
		if err := os.CopyFS(local, os.DirFS(plugins)); err != nil {
			t.Fatal(err)
		}
	}
	var resolved bytes.Buffer
	cmd := exec.Command(mvn, append(append([]string{"-B", "-ntp", "-s", settings, "-Dmaven.repo.local=" + local}, mavenCentralMirror(t, work)...),
		"org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get", "-Dartifact=dev.cratectl.pulp:pulp-app:1.0.0",
		"-DremoteRepositories=cratectl::default::"+p.base+"/r/pulp-maven/", "-Dtransitive=true")...)
	cmd.Dir, cmd.Stdout, cmd.Stderr = work, &resolved, &resolved
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + work, "JAVA_HOME=" + java, "NO_PROXY=127.0.0.1",
		"MAVEN_OPTS=-Djava.net.useSystemProxies=false -Djavax.net.ssl.trustStore=" + truststore + " -Djavax.net.ssl.trustStorePassword=changeit"}
	if err := cmd.Run(); err != nil {
		t.Fatal("stock Maven resolution from the migrated repository", err, resolved.String())
	}
	for _, artifact := range []string{"pulp-app", "pulp-lib"} {
		target := "dev/cratectl/pulp/" + artifact + "/1.0.0/" + artifact + "-1.0.0.jar"
		if got, err := os.ReadFile(filepath.Join(local, target)); err != nil || !bytes.Equal(got, files[target]) {
			t.Fatal("stock Maven resolved other bytes", target, err)
		}
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a second sync copied again", out)
	}
}

// cratectl migrate-pulp moves a Pulp gem repository (ADR 0224). Two gems
// that stock gem built, one depending on the other, uploaded to Pulp and
// published, are copied to cratectl's gem paths with exact bytes through
// the RubyGems push API, verify is complete, and stock gem installs the
// dependent gem with its dependency from cratectl over HTTPS with a
// reader's token.
func TestPulpMigrationOfRubyGemsWithStockGem(t *testing.T) {
	gemTool, err := exec.LookPath("gem")
	if err != nil {
		t.Fatal("stock gem is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-gem-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-gems", Format: store.RubyGemsFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "pulp-gems-reader")
	work := t.TempDir()
	gemEnv := []string{"PATH=" + filepath.Dir(gemTool) + ":/usr/bin:/bin", "HOME=" + work, "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8", "SSL_CERT_FILE=" + p.caFile}
	runGem := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(gemTool, args...)
		cmd.Dir, cmd.Env = dir, gemEnv
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("gem", args, err, string(out))
		}
		return string(out)
	}
	t.Log("stock gem", strings.TrimSpace(runGem(work, "--version")))
	gems := map[string][]byte{}
	for _, g := range []struct{ name, dependency string }{{"pulp-words", ""}, {"pulp-greeter", "pulp-words"}} {
		dir := filepath.Join(work, g.name)
		if err := os.MkdirAll(filepath.Join(dir, "lib"), 0o700); err != nil {
			t.Fatal(err)
		}
		spec := "Gem::Specification.new do |s|\n  s.name = \"" + g.name + "\"\n  s.version = \"1.0.0\"\n  s.summary = \"cratectl Pulp migration fixture\"\n" +
			"  s.authors = [\"cratectl\"]\n  s.license = \"MIT\"\n  s.files = [\"lib/" + strings.ReplaceAll(g.name, "-", "_") + ".rb\"]\n"
		if g.dependency != "" {
			spec += "  s.add_dependency \"" + g.dependency + "\", \"= 1.0.0\"\n"
		}
		spec += "end\n"
		if os.WriteFile(filepath.Join(dir, g.name+".gemspec"), []byte(spec), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, "lib", strings.ReplaceAll(g.name, "-", "_")+".rb"), []byte("module Fixture; end\n"), 0o600) != nil {
			t.Fatal("gem fixture")
		}
		runGem(dir, "build", g.name+".gemspec")
		data, err := os.ReadFile(filepath.Join(dir, g.name+"-1.0.0.gem"))
		if err != nil {
			t.Fatal(err)
		}
		gems[g.name+"-1.0.0.gem"] = data
	}
	f := startPulp(t, p)
	// Gem repositories take no autopublish setting.
	source := f.api(`curl $A -X POST -H "Content-Type: application/json" $B/repositories/gem/gem/ -d '{"name":"gems-src"}' | field '["pulp_href"]'`)
	for file, data := range gems {
		f.copyIn(data, "/tmp/"+file)
		f.api(`T=$(curl $A -X POST -F file=@/tmp/` + file + ` -F repository=` + source + ` $B/content/gem/gem/ | field '["task"]'); wait_task $T`)
	}
	publication := f.api(`V=$(curl $A http://127.0.0.1` + source + ` | field '["latest_version_href"]');
T=$(curl $A -X POST -H "Content-Type: application/json" $B/publications/gem/gem/ -d "{\"repository_version\":\"$V\"}" | field '["task"]'); wait_task $T >/dev/null;
curl $A http://127.0.0.1$T | field '["created_resources"][0]'`)
	f.distribution("gem/gem", "gems-src", `"publication":"`+publication+`"`)

	maps := []string{"--map", "gems-src=pulp-gems"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Assets != 2 || plan.Mappings[0].Copy != 2 {
		t.Fatal("plan", out)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":2,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", maps...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":2`) {
		t.Fatal("verify", out)
	}
	for file, data := range gems {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/rubygems/pulp-gems/gems/"+file, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
			t.Fatal("migrated gem bytes", file, w.Code)
		}
	}
	// Stock gem installs the dependent gem and its dependency from cratectl.
	sourceURL, _ := url.Parse(p.base + "/rubygems/pulp-gems/")
	sourceURL.User = url.UserPassword("token", reader)
	installed := filepath.Join(work, "installed")
	runGem(work, "install", "pulp-greeter", "--version", "1.0.0", "--clear-sources", "--source", sourceURL.String(), "--install-dir", installed, "--no-document")
	for file, data := range gems {
		if got, err := os.ReadFile(filepath.Join(installed, "cache", file)); err != nil || !bytes.Equal(got, data) {
			t.Fatal("stock gem installed other bytes", file, err)
		}
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a second sync copied again", out)
	}
}

// cratectl migrate-pulp moves a Pulp npm repository (ADR 0225). Two
// packages that stock npm packed, one depending on the other, are
// published through cratectl's npm API at their tarball paths with exact
// bytes and Pulp's dist-tags, verify is complete, and stock npm installs
// the dependent package with its dependency from cratectl over HTTPS.
func TestPulpMigrationOfNPMWithStockNPM(t *testing.T) {
	npm, err := exec.LookPath("npm")
	if err != nil {
		t.Fatal("stock npm is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-npm-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-npm", Format: "npm", Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "pulp-npm-reader")
	work := t.TempDir()
	npmEnv := []string{"PATH=" + filepath.Dir(npm) + ":/usr/bin:/bin", "HOME=" + work, "npm_config_cache=" + filepath.Join(work, "npm-cache"),
		"npm_config_update_notifier=false", "npm_config_fund=false", "npm_config_audit=false", "NO_PROXY=*", "no_proxy=*"}
	runNPM := func(dir string, env []string, args ...string) string {
		t.Helper()
		cmd := exec.Command(npm, args...)
		cmd.Dir, cmd.Env = dir, append(append([]string{}, npmEnv...), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("npm", args, err, string(out))
		}
		return string(out)
	}
	t.Log("stock npm", strings.TrimSpace(runNPM(work, nil, "--version")))
	tarballs := map[string][]byte{}
	for _, pkg := range []struct{ name, dependency string }{{"pulp-words", ""}, {"pulp-greeter", "pulp-words"}} {
		dir := filepath.Join(work, pkg.name)
		manifest := `{"name": "` + pkg.name + `", "version": "1.0.0", "main": "index.js", "license": "MIT", "description": "cratectl Pulp migration fixture"`
		if pkg.dependency != "" {
			manifest += `, "dependencies": {"` + pkg.dependency + `": "1.0.0"}`
		}
		if os.MkdirAll(dir, 0o700) != nil || os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest+"}\n"), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, "index.js"), []byte("module.exports = '"+pkg.name+"';\n"), 0o600) != nil {
			t.Fatal("npm fixture")
		}
		runNPM(dir, nil, "pack", "--silent")
		data, err := os.ReadFile(filepath.Join(dir, pkg.name+"-1.0.0.tgz"))
		if err != nil {
			t.Fatal(err)
		}
		tarballs[pkg.name] = data
	}
	f := startPulp(t, p)
	source := f.api(`curl $A -X POST -H "Content-Type: application/json" $B/repositories/npm/npm/ -d '{"name":"npm-src"}' | field '["pulp_href"]'`)
	for name := range tarballs {
		f.copyIn(tarballs[name], "/tmp/"+name+".tgz")
		f.api(`T=$(curl $A -X POST -F file=@/tmp/` + name + `.tgz -F relative_path=` + name + `/-/` + name + `-1.0.0.tgz -F repository=` + source + ` $B/content/npm/packages/ | field '["task"]'); wait_task $T`)
	}
	f.distribution("npm/npm", "npm-src", `"repository":"`+source+`"`)

	maps := []string{"--map", "npm-src=pulp-npm"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Assets != 2 || plan.Mappings[0].Copy != 2 {
		t.Fatal("plan", out)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":2,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", maps...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":2`) {
		t.Fatal("verify", out)
	}
	for name, data := range tarballs {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/npm/pulp-npm/"+name+"/-/"+name+"-1.0.0.tgz", ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
			t.Fatal("migrated npm bytes", name, w.Code)
		}
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/npm/pulp-npm/"+name, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"latest":"1.0.0"`) {
			t.Fatal("migrated npm dist-tags", name, w.Code, w.Body.String())
		}
	}
	// Stock npm installs the dependent package and its dependency.
	host := strings.TrimPrefix(p.base, "https://")
	npmrc := filepath.Join(work, "npmrc")
	if err := os.WriteFile(npmrc, []byte("registry="+p.base+"/npm/pulp-npm/\ncafile="+p.caFile+"\n//"+host+"/npm/pulp-npm/:_authToken=${CRATECTL_TOKEN}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(work, "app")
	if os.MkdirAll(app, 0o700) != nil || os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"name": "pulp-app", "version": "1.0.0", "private": true}`), 0o600) != nil {
		t.Fatal("npm app")
	}
	runNPM(app, []string{"NPM_CONFIG_USERCONFIG=" + npmrc, "CRATECTL_TOKEN=" + reader}, "install", "--ignore-scripts", "pulp-greeter@1.0.0")
	for name := range tarballs {
		if got, err := os.ReadFile(filepath.Join(app, "node_modules", name, "index.js")); err != nil || string(got) != "module.exports = '"+name+"';\n" {
			t.Fatal("stock npm installed", name, err, string(got))
		}
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a second sync copied again", out)
	}
}

// cratectl migrate-pulp moves a Pulp Ansible repository (ADR 0226). Two
// collections that stock ansible-galaxy built, one depending on the other,
// and a role are copied to their cratectl paths with exact bytes, verify
// is complete, and stock ansible-galaxy installs the dependent collection
// with its dependency, and the role, from cratectl over HTTPS.
func TestPulpMigrationOfAnsibleWithStockGalaxy(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	p, done := newReplicationPairWith(t, "pulp-migrate-ansible-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-ansible", Format: store.AnsibleFormat, Mode: "hosted", Access: "tenant"})
	reader := provisionReader(t, p, "pulp-ansible-reader")
	work := t.TempDir()
	runs := 0
	galaxy := func(dir string, args ...string) string {
		t.Helper()
		runs++
		config := filepath.Join(work, "config-"+strconv.Itoa(runs)+".cfg")
		if err := os.WriteFile(config, []byte("[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+p.base+"/ansible/pulp-ansible/\ntoken = "+reader+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + work, "ANSIBLE_CONFIG=" + config, "ANSIBLE_HOME=" + filepath.Join(work, "ansible-home-"+strconv.Itoa(runs)),
			"ANSIBLE_LOCAL_TEMP=" + filepath.Join(work, "tmp"), "ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8",
			"SSL_CERT_FILE=" + p.caFile}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatal("ansible-galaxy", args, err, string(out))
		}
		return string(out)
	}
	archives := map[string][]byte{}
	for _, c := range []struct{ name, dependency string }{{"words", ""}, {"greeter", "pulpns.words"}} {
		galaxy(work, "collection", "init", "pulpns."+c.name)
		dir := filepath.Join(work, "pulpns", c.name)
		manifest, err := os.ReadFile(filepath.Join(dir, "galaxy.yml"))
		if err != nil {
			t.Fatal(err)
		}
		if c.dependency != "" {
			if !strings.Contains(string(manifest), "dependencies: {}") {
				t.Fatal("ansible-galaxy's collection skeleton names no empty dependencies to replace", string(manifest))
			}
			manifest = []byte(strings.Replace(string(manifest), "dependencies: {}", "dependencies:\n  "+c.dependency+": \"==1.0.0\"", 1))
		}
		if os.WriteFile(filepath.Join(dir, "galaxy.yml"), manifest, 0o600) != nil || os.MkdirAll(filepath.Join(dir, "meta"), 0o700) != nil ||
			os.WriteFile(filepath.Join(dir, "meta", "runtime.yml"), []byte("requires_ansible: \">=2.15.0\"\n"), 0o600) != nil {
			t.Fatal("collection fixture")
		}
		galaxy(dir, "collection", "build", "--force")
		data, err := os.ReadFile(filepath.Join(dir, "pulpns-"+c.name+"-1.0.0.tar.gz"))
		if err != nil {
			t.Fatal(err)
		}
		archives["pulpns-"+c.name+"-1.0.0.tar.gz"] = data
	}
	// The role archive holds only the role's regular files under one
	// top-level directory, as Galaxy builds it, whatever this host's tar adds.
	var roleBuffer bytes.Buffer
	zipped := gzip.NewWriter(&roleBuffer)
	archive := tar.NewWriter(zipped)
	for _, file := range []struct{ name, body string }{
		{"pulpns.base/meta/main.yml", "galaxy_info:\n  role_name: base\n  namespace: pulpns\n  author: cratectl\n  description: fixture\n  license: MIT\n  min_ansible_version: \"2.15\"\n  platforms: []\ndependencies: []\n"},
		{"pulpns.base/tasks/main.yml", "- ansible.builtin.debug:\n    msg: hello from a migrated role\n"},
	} {
		if archive.WriteHeader(&tar.Header{Name: file.name, Mode: 0o644, Size: int64(len(file.body)), Typeflag: tar.TypeReg, ModTime: time.Unix(1700000000, 0)}) != nil {
			t.Fatal("role archive")
		}
		archive.Write([]byte(file.body))
	}
	if archive.Close() != nil || zipped.Close() != nil {
		t.Fatal("role archive")
	}
	roleArchive := roleBuffer.Bytes()

	f := startPulp(t, p)
	source := f.api(`curl $A -X POST -H "Content-Type: application/json" $B/repositories/ansible/ansible/ -d '{"name":"ans-src"}' | field '["pulp_href"]'`)
	for file, data := range archives {
		f.copyIn(data, "/tmp/"+file)
		f.api(`T=$(curl $A -X POST -F file=@/tmp/` + file + ` -F repository=` + source + ` $B/content/ansible/collection_versions/ | field '["task"]'); wait_task $T`)
	}
	f.copyIn(roleArchive, "/tmp/base-1.0.0.tar.gz")
	f.api(`ART=$(curl $A -X POST -F file=@/tmp/base-1.0.0.tar.gz $B/artifacts/ | field '["pulp_href"]');
ROLE=$(curl $A -X POST -H "Content-Type: application/json" $B/content/ansible/roles/ -d "{\"artifact\":\"$ART\",\"namespace\":\"pulpns\",\"name\":\"base\",\"version\":\"1.0.0\"}" | field '["pulp_href"]');
T=$(curl $A -X POST -H "Content-Type: application/json" http://127.0.0.1` + source + `modify/ -d "{\"add_content_units\":[\"$ROLE\"]}" | field '["task"]'); wait_task $T`)
	f.distribution("ansible/ansible", "ans-src", `"repository":"`+source+`"`)

	maps := []string{"--map", "ans-src=pulp-ansible"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported    bool
			Assets, Copy int
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || !plan.Mappings[0].Supported || plan.Mappings[0].Assets != 3 || plan.Mappings[0].Copy != 3 {
		t.Fatal("plan", out)
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":3,`) {
		t.Fatal("sync", out)
	}
	if out = f.migrate(true, "verify", maps...); !strings.Contains(out, `"complete":true`) || !strings.Contains(out, `"verified":3`) {
		t.Fatal("verify", out)
	}
	// Collections download from their download URL with exact bytes; verify
	// compared every stored digest, the role's included, with Pulp's.
	for file, data := range archives {
		if w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/ansible/pulp-ansible/download/"+file, ""); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), data) {
			t.Fatal("migrated collection bytes", file, w.Code)
		}
	}
	// Stock ansible-galaxy installs the dependent collection with its
	// dependency, and the role, from cratectl.
	installed := filepath.Join(work, "installed")
	galaxy(work, "collection", "install", "pulpns.greeter:==1.0.0", "-p", installed)
	for _, name := range []string{"greeter", "words"} {
		if _, err := os.Stat(filepath.Join(installed, "ansible_collections", "pulpns", name, "MANIFEST.json")); err != nil {
			t.Fatal("stock ansible-galaxy did not install", name, err)
		}
	}
	roles := filepath.Join(work, "roles")
	galaxy(work, "role", "install", "--roles-path", roles, "pulpns.base,1.0.0")
	if got, err := os.ReadFile(filepath.Join(roles, "pulpns.base", "tasks", "main.yml")); err != nil || !strings.Contains(string(got), "hello from a migrated role") {
		t.Fatal("stock ansible-galaxy role install", err, string(got))
	}
	if out = f.migrate(true, "sync", maps...); !strings.Contains(out, `"copied":0,`) {
		t.Fatal("a second sync copied again", out)
	}
}

// A Pulp Hugging Face repository only caches the Hub: Pulp refuses to
// create its content directly (501), so cratectl migrate-pulp does not copy
// it. The plan names a cratectl Hugging Face proxy of the same Hub instead,
// and verify refuses the mapping (ADR 0227).
func TestPulpHuggingFaceRepositoriesPlanAsProxies(t *testing.T) {
	p, done := newReplicationPairWith(t, "pulp-migrate-hf-other", true)
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "pulp-models", Format: store.HuggingFaceFormat, Mode: "hosted", Access: "tenant"})
	f := startPulp(t, p)
	source := f.api(`curl $A -X POST -H "Content-Type: application/json" $B/repositories/hugging_face/hugging-face/ -d '{"name":"hf-src"}' | field '["pulp_href"]'`)
	f.distribution("hugging_face/hugging-face", "hf-src", `"repository":"`+source+`"`)
	created := f.api(`printf '{"model_type":"fixture"}' > /tmp/config.json; ART=$(curl $A -X POST -F file=@/tmp/config.json $B/artifacts/ | field '["pulp_href"]');
curl $A -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" $B/content/hugging_face/hugging-face/ -d "{\"artifact\":\"$ART\",\"relative_path\":\"config.json\",\"repo_id\":\"acme/tiny\"}"`)
	if created != "501" {
		t.Fatal("Pulp created Hugging Face content directly", created)
	}
	maps := []string{"--map", "hf-src=pulp-models"}
	out := f.migrate(true, "plan", maps...)
	var plan struct {
		Mappings []struct {
			Supported bool
			Reason    string
		} `json:"mappings"`
	}
	if json.Unmarshal([]byte(out), &plan) != nil || len(plan.Mappings) != 1 || plan.Mappings[0].Supported || !strings.Contains(plan.Mappings[0].Reason, "Hugging Face proxy") {
		t.Fatal("plan", out)
	}
	if out = f.migrate(false, "verify", maps...); !strings.Contains(out, "hugging_face content") {
		t.Fatal("verify accepted a Hugging Face mapping", out)
	}
}
