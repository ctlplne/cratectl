//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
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
