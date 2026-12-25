//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

// smallDisk mounts a filesystem for one test. Its size is checked before anything
// is written, because behind a mount that failed lies the real disk.
func smallDisk(t *testing.T, kind string, megabytes int64) string {
	t.Helper()
	dir := t.TempDir()
	image, mount := filepath.Join(dir, "disk.dmg"), filepath.Join(dir, "disk")
	if err := os.Mkdir(mount, 0700); err != nil {
		t.Fatal(err)
	}
	run := func(program string, args ...string) {
		t.Helper()
		if out, err := exec.Command(program, args...).CombinedOutput(); err != nil {
			t.Fatal("small disk: ", program, args, err, string(out))
		}
	}
	if runtime.GOOS == "darwin" {
		run("/usr/bin/hdiutil", "create", "-quiet", "-size", fmt.Sprintf("%dm", megabytes), "-fs", kind, "-volname", "cratectl-small", image)
		run("/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-mountpoint", mount, image)
		t.Cleanup(func() { run("/usr/bin/hdiutil", "detach", "-quiet", "-force", mount) })
	} else {
		if err := os.WriteFile(image, nil, 0600); err != nil || os.Truncate(image, megabytes<<20) != nil {
			t.Fatal("small disk", err)
		}
		run("sudo", "-n", "mkfs."+kind, "-q", image)
		run("sudo", "-n", "mount", "-o", "loop", image, mount)
		t.Cleanup(func() { run("sudo", "-n", "umount", "--lazy", mount) })
		run("sudo", "-n", "chown", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), mount)
	}
	if _, total := diskRoom(t, mount); total > megabytes<<20 || total < megabytes<<19 {
		t.Fatal("no small disk is mounted; its size is", total)
	}
	return mount
}

func diskRoom(t *testing.T, dir string) (free, total int64) {
	t.Helper()
	disk, err := blob.New(dir, 1)
	if err == nil {
		free, total, err = disk.Space()
	}
	if err != nil {
		t.Fatal("the disk's space", err)
	}
	return free, total
}

// The disk of the objects fills up. What has no room is refused with an answer
// that says so to each client, and leaves nothing: no file, no record, and no
// blame for the source of a proxy. What is stored can be read, also after a
// restart. Deleting, purging and collecting still work and make room. A reserve
// is left to others on the same disk, and an operator can see it coming.
func TestAFullDiskRefusesPublicationsAndLosesNothing(t *testing.T) {
	disks := map[string]int64{"ext4": 80, "xfs": 320}
	if runtime.GOOS == "darwin" {
		disks = map[string]int64{"APFS": 80}
	}
	for kind, megabytes := range disks {
		t.Run(kind, func(t *testing.T) { fillADisk(t, kind, megabytes) })
	}
}

func fillADisk(t *testing.T, kind string, megabytes int64) {
	const tenant, megabyte = "full-disk", 1 << 20
	stock := func(name string) string {
		t.Helper()
		path, err := exec.LookPath(name)
		if err != nil {
			t.Fatal("stock", name, "is required; integration never silently skips", err)
		}
		return path
	}
	curl, npm := stock("curl"), stock("npm")
	root, _ := filepath.Abs("../..")
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("stock oras is required at", oras, err)
	}
	random := func(seed byte, size int) []byte {
		b := make([]byte, size)
		_, _ = rand.NewChaCha8([32]byte{seed}).Read(b)
		return b
	}
	remote := map[string][]byte{"/small.bin": random(1, 64<<10), "/large.bin": random(2, 6*megabyte)}
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := remote[r.URL.Path]; ok {
			_, _ = w.Write(body)
			return
		}
		w.WriteHeader(404)
	})}}
	origin.Start()
	defer origin.Close()

	disk := smallDisk(t, kind, megabytes)
	f := newReclaimProcesses(t, tenant)
	f.objects = filepath.Join(disk, "objects")
	f.serveArgs = []string{"--storage-reserve-bytes", "0"}
	daemon := f.serve("spacious")
	f.worker()
	settings := store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 600}}
	for _, repo := range []store.Repository{{Name: "files", Format: "generic", Mode: "hosted"}, {Name: "pkgs", Format: "npm", Mode: "hosted"}, {Name: "images", Format: "oci", Mode: "hosted"},
		{Name: "remote", Format: "generic", Mode: "proxy", Settings: settings}} {
		repo.Access = "tenant"
		if code, raw := f.request("POST", "/api/v1/repositories", "create-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(raw))
		}
	}
	bearer := lifecycleFile(t, f.private, "admin.header", []byte("Authorization: Bearer "+f.admin+"\n"))
	call := func(path string, args ...string) (int, []byte) {
		t.Helper()
		body := filepath.Join(t.TempDir(), "body")
		if f.ca != "" {
			args = append(args, "--cacert", f.ca)
		}
		out, err := lifecycleClient(t, f.private, f.admin, nil, curl, append([]string{"--disable", "--silent", "--show-error", "--max-time", "120", "--output", body, "--write-out", "%{http_code}",
			"--header", "@" + bearer, f.url() + path}, args...)...)
		code, parsed := strconv.Atoi(out)
		if err != nil || parsed != nil {
			t.Fatal("curl", path, err, out)
		}
		data, _ := os.ReadFile(body)
		return code, data
	}
	put := func(path string, body []byte, args ...string) (int, []byte) {
		t.Helper()
		return call("/r/files/"+path, append([]string{"--upload-file", lifecycleFile(t, t.TempDir(), "upload", body)}, args...)...)
	}
	module := func(version string, size int) string {
		return "module.exports = '" + base64.StdEncoding.EncodeToString(random(version[0], size)) + "'\n"
	}
	runNPM := func(dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		address := f.url() + "/npm/pkgs/"
		config := lifecycleFile(t, home, "npmrc", []byte("registry="+address+"\n"+strings.TrimPrefix(address, "http:")+":_authToken="+f.admin+"\naudit=false\nfund=false\nupdate-notifier=false\nfetch-retries=0\n"))
		return lifecycleClient(t, dir, f.admin, []string{"HOME=" + home}, npm, append(args, "--userconfig", config, "--cache", filepath.Join(home, "cache"), "--ignore-scripts")...)
	}
	publish := func(version string, size int) (string, error) {
		t.Helper()
		return runNPM(f.private, "publish", lifecycleFile(t, t.TempDir(), "words.tgz", npmTarball(t, "crowded-words", version, module(version, size))))
	}
	install := func(version string, size int) {
		t.Helper()
		dir := t.TempDir()
		lifecycleFile(t, dir, "package.json", []byte(`{"name":"app","version":"1.0.0"}`))
		if out, err := runNPM(dir, "install", "crowded-words@"+version); err != nil || string(mustRead(t, filepath.Join(dir, "node_modules/crowded-words/index.js"))) != module(version, size) {
			t.Fatal("npm install", version, err, out)
		}
	}
	runORAS := func(dir string, args ...string) (string, error) {
		t.Helper()
		home := t.TempDir()
		return lifecycleClient(t, dir, f.admin, []string{"HOME=" + home, "DOCKER_CONFIG=" + home}, oras, append(args, "--plain-http", "--username", "token", "--password", f.admin)...)
	}
	image := strings.TrimPrefix(f.url(), "http://") + "/images/app"
	push := func(tag string, size int) (string, error) {
		t.Helper()
		dir := t.TempDir()
		lifecycleFile(t, dir, "layer.bin", random(tag[0], size))
		return runORAS(dir, "push", image+":"+tag, "layer.bin:application/octet-stream")
	}
	pull := func(tag string, size int) {
		t.Helper()
		dir := t.TempDir()
		if out, err := runORAS(dir, "pull", image+":"+tag); err != nil || !bytes.Equal(mustRead(t, filepath.Join(dir, "layer.bin")), random(tag[0], size)) {
			t.Fatal("oras pull", tag, err, out)
		}
	}
	files := map[string][]byte{"builds/old.bin": random(3, 24*megabyte), "builds/kept.bin": random(4, 3*megabyte)}
	for path, body := range files {
		if code, out := put(path, body); code != 201 {
			t.Fatal("publish", path, code, string(out))
		}
	}
	if out, err := publish("1.0.0", 100<<10); err != nil {
		t.Fatal("npm publish", err, out)
	}
	if out, err := push("1.0.0", megabyte); err != nil {
		t.Fatal("oras push", err, out)
	}
	filesServed := func(why string) {
		t.Helper()
		for path, body := range files {
			if code, got := call("/r/files/" + path); code != 200 || !bytes.Equal(got, body) {
				t.Fatal(why, path, code, len(got))
			}
		}
	}
	stillServed := func(why string) {
		t.Helper()
		filesServed(why)
		if code, got := call("/r/remote/small.bin"); code != 200 || !bytes.Equal(got, remote["/small.bin"]) {
			t.Fatal(why, "the proxy's copy", code, len(got))
		}
		install("1.0.0", 100<<10)
		pull("1.0.0", megabyte)
	}
	stillServed("with room")

	// Something else takes the rest of the disk but one megabyte.
	ballast := filepath.Join(disk, "ballast")
	fill := func() {
		t.Helper()
		file, err := os.OpenFile(ballast, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		for n := int64(0); n < 8*megabytes; n++ {
			free, _ := diskRoom(t, disk)
			if free < megabyte {
				return
			}
			if _, err := file.Write(random(5, int(min(free-megabyte/2, 4*megabyte)))); err != nil || file.Sync() != nil {
				return
			}
		}
		t.Fatal("the small disk did not fill")
	}
	fill()
	nothingLeft := func(why string) {
		t.Helper()
		if entries, err := os.ReadDir(filepath.Join(f.objects, tenant, "staged")); err != nil || len(entries) != 0 {
			t.Fatal(why, "left partial files", len(entries), err)
		}
		owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
		if err != nil {
			t.Fatal(err)
		}
		defer owner.Close(t.Context())
		var artifacts, events int
		if err := owner.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM cratectl.artifacts WHERE path IN ('builds/new.bin','builds/piped.bin','large.bin') OR path LIKE '%2.0.0%'),
(SELECT count(*) FROM cratectl.events WHERE payload LIKE '%builds/new.bin%' OR payload LIKE '%builds/piped.bin%')`).Scan(&artifacts, &events); err != nil || artifacts != 0 || events != 0 {
			t.Fatal(why, "was recorded", artifacts, events, err)
		}
	}
	code, body := 0, []byte(nil)
	full := func(why string) {
		t.Helper()
		var said struct{ Error struct{ Code, Action string } }
		if json.Unmarshal(body, &said) != nil || code != 507 || said.Error.Code != "storage_full" || !strings.Contains(said.Error.Action, "Nothing was stored") {
			t.Fatal(why, code, string(body[:min(len(body), 400)]))
		}
	}
	refused := func(why string) {
		t.Helper()
		code, body = put("builds/new.bin", random(6, 6*megabyte))
		full(why + ": a file")
		code, body = put("builds/piped.bin", random(7, 6*megabyte), "--header", "Transfer-Encoding: chunked")
		full(why + ": a file of unknown size")
		code, body = call("/r/remote/large.bin")
		full(why + ": a file of the proxy's source")
		if out, err := publish("2.0.0", 4*megabyte); err == nil || !strings.Contains(out, "507") {
			t.Fatal(why, "npm publish", err, out)
		}
		if out, err := push("2.0.0", 6*megabyte); err == nil || !strings.Contains(out, "no room") {
			t.Fatal(why, "oras push", err, out)
		}
		nothingLeft(why)
	}
	refused("a full disk")
	stillServed("on a full disk")
	stopProcess(t, daemon)
	daemon = f.serve("crowded")
	stillServed("after a restart on a full disk")
	refused("after a restart")

	// Deleting makes room, also now.
	lifecycle := "/api/v1/repositories/files/artifacts/lifecycle"
	var state store.ArtifactState
	if code, raw := f.request("GET", lifecycle+"?path=builds%2Fold.bin", "", nil); code != 0 || json.Unmarshal(raw, &state) != nil {
		t.Fatal("lifecycle", string(raw))
	}
	if code, raw := f.request("PUT", lifecycle, "retire-old", map[string]any{"path": "builds/old.bin", "digest": state.Digest, "action": "delete", "expected_revision": state.Revision, "reason": "make room"}); code != 0 {
		t.Fatal("retire", string(raw))
	}
	collectHostedVersion(t, f, tenant, "files", files, []string{"builds/old.bin"})
	delete(files, "builds/old.bin")
	if free, _ := diskRoom(t, disk); free < 20*megabyte {
		t.Fatal("collecting 24 MiB left only", free, "bytes free")
	}
	files["builds/new.bin"] = random(6, 6*megabyte)
	if code, out := put("builds/new.bin", files["builds/new.bin"]); code != 201 {
		t.Fatal("publish after collecting", code, string(out))
	}
	if err := os.Remove(ballast); err != nil {
		t.Fatal(err)
	}
	// A source is asked again soon after a fill that found no room.
	time.Sleep(2100 * time.Millisecond)
	if code, got := call("/r/remote/large.bin"); code != 200 || !bytes.Equal(got, remote["/large.bin"]) {
		t.Fatal("the proxy after there was room", code, len(got))
	}
	if out, err := publish("2.0.0", 4*megabyte); err != nil {
		t.Fatal("npm publish after there was room", err, out)
	}
	install("2.0.0", 4*megabyte)
	if out, err := push("2.0.0", 6*megabyte); err != nil {
		t.Fatal("oras push after there was room", err, out)
	}
	pull("2.0.0", 6*megabyte)

	// The reserve is left alone, and the metrics, which need TLS, show it.
	stopProcess(t, daemon)
	scraper, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	free, total := diskRoom(t, disk)
	reserve := free - 4*megabyte
	f.serveArgs = []string{"--storage-reserve-bytes", strconv.FormatInt(reserve, 10), "--metrics-token-file", lifecycleFile(t, f.private, "metrics.token", []byte(scraper+"\n"))}
	f.serveTLS("reserved")
	code, body = put("builds/more.bin", random(8, 6*megabyte))
	full("the reserve")
	if left, _ := diskRoom(t, disk); left < reserve {
		t.Fatal("the reserve was used", left, reserve)
	}
	if code, out := put("builds/little.bin", random(9, megabyte)); code != 201 {
		t.Fatal("a file that leaves the reserve", code, string(out))
	}
	files["builds/little.bin"] = random(9, megabyte)
	filesServed("beside a reserve")
	scrape, err := lifecycleClient(t, f.private, scraper, nil, curl, "--disable", "--silent", "--show-error", "--fail", "--cacert", f.ca, "--header", "@"+lifecycleFile(t, f.private, "scraper.header", []byte("Authorization: Bearer "+scraper+"\n")), f.url()+"/metrics")
	series := map[string]int64{}
	for _, line := range strings.Split(scrape, "\n") {
		if name, value, ok := strings.Cut(line, " "); ok && strings.HasPrefix(name, "cratectl_storage_") {
			series[name], _ = strconv.ParseInt(value, 10, 64)
		}
	}
	if now, _ := diskRoom(t, disk); err != nil || series["cratectl_storage_reserve_bytes"] != reserve || series["cratectl_storage_total_bytes"] != total ||
		series["cratectl_storage_free_bytes"] < now-megabyte || series["cratectl_storage_free_bytes"] > now+megabyte {
		t.Fatal("metrics", err, series, "free", now, "of", total)
	}
}
