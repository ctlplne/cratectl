//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testnet"
)

// processClientURL is where clients in containers reach an owned daemon
// process: example.com maps to host-gateway, which reaches the host's
// loopback directly on Docker Desktop and through testnet.BridgeRelay on
// Linux.
const processClientURL = "http://example.com:38443"

// serveForContainers starts an owned daemon that clients in containers
// reach at processClientURL, relaying the docker0 bridge on Linux for as
// long as the test runs, across restarts of the daemon.
func serveForContainers(t *testing.T, f *reclaimProcesses, label string) *exec.Cmd {
	t.Helper()
	f.advertised = processClientURL
	if relay := testnet.BridgeRelay("127.0.0.1:38443"); relay != nil {
		t.Cleanup(func() { relay.Close() })
	}
	return f.serve(label)
}

// interruptUpload sends a request whose body stops halfway, as a client
// that loses its connection does, and closes the connection.
func interruptUpload(t *testing.T, f *reclaimProcesses, path string, body []byte) {
	t.Helper()
	host := strings.TrimPrefix(reclaimPublicURL, "http://")
	conn, err := net.Dial("tcp", host)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", path, host, f.admin, len(body))
	conn.Write(body[:len(body)/2])
	conn.Close()
}

// processReader provisions a reader credential in the daemon's tenant.
func processReader(t *testing.T, f *reclaimProcesses, tenant, actor string) string {
	t.Helper()
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, actor, "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return reader
}

// Stock dnf against a real cratectld process: an upload cut off midway
// publishes no package; after a full publication the daemon is killed and
// restarted, and stock dnf installs the newest package with its dependency
// and the earlier one by its exact version, with the stored bytes intact,
// while the package is refused at another coordinate.
func TestRPMSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run dnf; integration never silently skips", err)
	}
	const tenant, repo = "rpm-process", "rpms"
	f := newReclaimProcesses(t, tenant)
	serve := serveForContainers(t, f, "cratectld-rpm")
	if code, out := f.request("POST", "/api/v1/repositories", "rpm-process-repository", map[string]any{"name": repo, "format": store.RPMFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the RPM repository", string(out))
	}
	reader := processReader(t, f, tenant, "rpm-reader")
	c, built := startRPMClientAt(t, docker, processClientURL, "")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, older, newer := read("cratectl-base-1.0-1.noarch.rpm"), read("cratectl-hello-2.0-1.noarch.rpm"), read("cratectl-hello-2.1-3.noarch.rpm")
	path := func(file string) string { return "/rpm/" + repo + "/Packages/c/" + file }
	publish := func(file string, body []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", path(file), body)
		return code
	}
	for file, body := range map[string][]byte{"cratectl-base-1.0-1.noarch.rpm": base, "cratectl-hello-2.0-1.noarch.rpm": older} {
		if code := publish(file, body); code != 201 {
			t.Fatal("publish", file, code)
		}
	}
	install := func(pkg, want string) {
		t.Helper()
		if out, err := c.install(reader, pkg, repo); err != nil || !strings.Contains(out, want) {
			t.Fatal("dnf install", pkg, err, out)
		}
	}
	install("cratectl-hello", "Hello 2.0 from a governed RPM repository")

	// An upload cut off midway publishes nothing.
	interruptUpload(t, f, path("cratectl-hello-2.1-3.noarch.rpm"), newer)
	install("cratectl-hello", "Hello 2.0 from a governed RPM repository")
	if out, err := c.available(reader, "cratectl-hello-1:2.1-3.noarch", repo); err == nil {
		t.Fatal("an interrupted upload published a package", out)
	}

	// A full publication, then the daemon restarts.
	if code := publish("cratectl-hello-2.1-3.noarch.rpm", newer); code != 201 {
		t.Fatal("publish 2.1-3", code)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-rpm-restarted")
	install("cratectl-hello", "Hello from a governed RPM repository")
	install("cratectl-hello-1:2.0-1.noarch", "Hello 2.0 from a governed RPM repository")
	if code, raw := f.hosted("GET", path("cratectl-hello-2.1-3.noarch.rpm"), nil); code != 200 || !bytes.Equal(raw, newer) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code := publish("cratectl-hello-9.9-9.noarch.rpm", newer); code != 409 {
		t.Fatal("a package was accepted at another coordinate after restart", code)
	}
}

// Stock abuild and apk against a real cratectld process: an upload cut off
// midway publishes no package and leaves the signed index as it was; after
// a full publication and a fresh signature the daemon is killed and
// restarted, and stock apk installs the newest package with its dependency
// and the earlier one by its exact version, with the stored bytes intact,
// while the package is refused at another architecture.
func TestAPKSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run apk; integration never silently skips", err)
	}
	const tenant, repo = "apk-process", "apks"
	f := newReclaimProcesses(t, tenant)
	serve := serveForContainers(t, f, "cratectld-apk")
	if code, out := f.request("POST", "/api/v1/repositories", "apk-process-repository", map[string]any{"name": repo, "format": store.APKFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the APK repository", string(out))
	}
	reader := processReader(t, f, tenant, "apk-reader")
	c, built := startAPKClientAt(t, docker, processClientURL, "")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, older, newer := read("cratectl-apk-base-1.0-r0.apk"), read("cratectl-apk-hello-1.0-r0.apk"), read("cratectl-apk-hello-2.0-r1.apk")
	path := func(file string) string { return "/apk/" + repo + "/noarch/" + file }
	publish := func(file string, body []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", path(file), body)
		return code
	}
	// sign has the administrator sign the live index for the client's
	// architecture with abuild-sign and publish it.
	sign := func() {
		t.Helper()
		code, unsigned := f.hosted("GET", "/apk/"+repo+"/"+c.arch+"/APKINDEX.unsigned.tar.gz", nil)
		if code != 200 {
			t.Fatal("unsigned index", code)
		}
		local := filepath.Join(c.private, "APKINDEX.tar.gz")
		if err := os.WriteFile(local, unsigned, 0o644); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":/tmp/APKINDEX.tar.gz")
		if out, err := c.exec("chown builder /tmp/APKINDEX.tar.gz && su builder -c 'abuild-sign -q -k /home/builder/cratectl-signer.rsa -p cratectl-signer.rsa.pub /tmp/APKINDEX.tar.gz'"); err != nil {
			t.Fatal("abuild-sign", err, out)
		}
		c.docker2(true, "cp", c.name+":/tmp/APKINDEX.tar.gz", local)
		signed, _ := os.ReadFile(local)
		if code, _ := f.hosted("PUT", "/apk/"+repo+"/"+c.arch+"/APKINDEX.tar.gz", signed); code != 201 && code != 200 {
			t.Fatal("publish the signed index", code)
		}
	}
	for file, body := range map[string][]byte{"cratectl-apk-base-1.0-r0.apk": base, "cratectl-apk-hello-1.0-r0.apk": older} {
		if code := publish(file, body); code != 201 {
			t.Fatal("publish", file, code)
		}
	}
	sign()
	install := func(pkg, want string) {
		t.Helper()
		if out, err := c.install(reader, pkg, repo); err != nil || !strings.Contains(out, want) {
			t.Fatal("apk add", pkg, err, out)
		}
	}
	install("cratectl-apk-hello", "Hello 1.0 from a governed APK repository")

	// An upload cut off midway publishes nothing; the signed index stands.
	interruptUpload(t, f, path("cratectl-apk-hello-2.0-r1.apk"), newer)
	install("cratectl-apk-hello", "Hello 1.0 from a governed APK repository")
	if out, _ := c.available(reader, "cratectl-apk-hello", repo); strings.Contains(out, "2.0-r1") {
		t.Fatal("an interrupted upload published a package", out)
	}

	// A full publication and a fresh signature, then the daemon restarts.
	if code := publish("cratectl-apk-hello-2.0-r1.apk", newer); code != 201 {
		t.Fatal("publish 2.0-r1", code)
	}
	sign()
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-apk-restarted")
	install("cratectl-apk-hello", "Hello from a governed APK repository")
	install("cratectl-apk-hello=1.0-r0", "Hello 1.0 from a governed APK repository")
	if code, raw := f.hosted("GET", path("cratectl-apk-hello-2.0-r1.apk"), nil); code != 200 || !bytes.Equal(raw, newer) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code, _ := f.hosted("PUT", "/apk/"+repo+"/x86_64/cratectl-apk-hello-2.0-r1.apk", newer); code != 409 {
		t.Fatal("a package was accepted at another architecture after restart", code)
	}
}

// Stock opkg (OpenWrt 24.10) with signature checking against a real
// cratectld process: an upload cut off midway publishes no package and
// leaves the signed Packages as it was; after a full publication and a
// fresh usign signature the daemon is killed and restarted, and stock opkg
// installs the newest package with its dependency and the earlier one from
// its file, with the stored bytes intact, while the package is refused at
// another version.
func TestOPKGSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run opkg; integration never silently skips", err)
	}
	const tenant, repo = "opkg-process", "feeds"
	f := newReclaimProcesses(t, tenant)
	serve := serveForContainers(t, f, "cratectld-opkg")
	if code, out := f.request("POST", "/api/v1/repositories", "opkg-process-repository", map[string]any{"name": repo, "format": store.OPKGFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the opkg feed", string(out))
	}
	reader := processReader(t, f, tenant, "opkg-reader")
	c, built := startOPKGClientAt(t, docker, processClientURL, "")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(built, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	base, older, newer := read("cratectl-opkg-base_1.0-r1_all.ipk"), read("cratectl-opkg-hello_1.0-r1_all.ipk"), read("cratectl-opkg-hello_2.0-r1_all.ipk")
	path := func(file string) string { return "/opkg/" + repo + "/" + file }
	publish := func(file string, body []byte) int {
		t.Helper()
		code, _ := f.hosted("PUT", path(file), body)
		return code
	}
	// sign has the administrator sign the live Packages with usign and
	// publish Packages.sig.
	sign := func() {
		t.Helper()
		code, packages := f.hosted("GET", path("Packages"), nil)
		if code != 200 {
			t.Fatal("Packages", code)
		}
		local := filepath.Join(c.private, "Packages")
		if err := os.WriteFile(local, packages, 0o644); err != nil {
			t.Fatal(err)
		}
		c.docker2(true, "cp", local, c.name+":/tmp/Packages")
		if out, err := c.exec("rm -f /tmp/Packages.sig && usign -S -m /tmp/Packages -s /root/signer.sec -x /tmp/Packages.sig"); err != nil {
			t.Fatal("usign", err, out)
		}
		c.docker2(true, "cp", c.name+":/tmp/Packages.sig", filepath.Join(c.private, "Packages.sig"))
		signed, _ := os.ReadFile(filepath.Join(c.private, "Packages.sig"))
		if code, _ := f.hosted("PUT", path("Packages.sig"), signed); code != 201 && code != 200 {
			t.Fatal("publish Packages.sig", code)
		}
	}
	for file, body := range map[string][]byte{"cratectl-opkg-base_1.0-r1_all.ipk": base, "cratectl-opkg-hello_1.0-r1_all.ipk": older} {
		if code := publish(file, body); code != 201 {
			t.Fatal("publish", file, code)
		}
	}
	sign()
	install := func(pkg, want string) {
		t.Helper()
		if out, err := c.install(reader, pkg, repo); err != nil || !strings.Contains(out, want) {
			t.Fatal("opkg install", pkg, err, out)
		}
	}
	install("cratectl-opkg-hello", "Hello 1.0 from a governed opkg feed")

	// An upload cut off midway publishes nothing; the signed Packages stands.
	interruptUpload(t, f, path("cratectl-opkg-hello_2.0-r1_all.ipk"), newer)
	install("cratectl-opkg-hello", "Hello 1.0 from a governed opkg feed")
	if out, _ := c.available(reader, "cratectl-opkg-hello", repo); strings.Contains(out, "2.0-r1") {
		t.Fatal("an interrupted upload published a package", out)
	}

	// A full publication and a fresh signature, then the daemon restarts.
	if code := publish("cratectl-opkg-hello_2.0-r1_all.ipk", newer); code != 201 {
		t.Fatal("publish 2.0-r1", code)
	}
	sign()
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-opkg-restarted")
	install("cratectl-opkg-hello", "Hello from a governed opkg feed")
	if out, err := c.installFile(reader, repo, "cratectl-opkg-hello_1.0-r1_all.ipk"); err != nil || !strings.Contains(out, "Hello 1.0 from a governed opkg feed") {
		t.Fatal("opkg install of the earlier version after restart", err, out)
	}
	if code, raw := f.hosted("GET", path("cratectl-opkg-hello_2.0-r1_all.ipk"), nil); code != 200 || !bytes.Equal(raw, newer) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code := publish("cratectl-opkg-hello_9.9-r9_all.ipk", newer); code != 409 {
		t.Fatal("a package was accepted at another version after restart", code)
	}
}

// Stock nix against a real cratectld process: a NAR upload cut off midway
// publishes nothing, so its store path cannot be substituted; after nix
// copy uploads the whole signed closure the daemon is killed and
// restarted, and stock nix-store substitutes both store paths with checked
// signatures and hashes, the cache serves the same bytes as before the
// restart, and a .narinfo is refused at another store path.
func TestNixSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run nix; integration never silently skips", err)
	}
	const tenant, repo = "nix-process", "cache"
	f := newReclaimProcesses(t, tenant)
	serve := serveForContainers(t, f, "cratectld-nix")
	if code, out := f.request("POST", "/api/v1/repositories", "nix-process-repository", map[string]any{"name": repo, "format": store.NixFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the Nix cache", string(out))
	}
	reader := processReader(t, f, tenant, "nix-reader")
	c := startNixClientAt(t, docker, processClientURL, "")
	// A second store path, built as the first is, with the same dependency;
	// building it again gives the same path.
	build := func() string {
		t.Helper()
		// Adding the dependency's file again restores its store path.
		out, err := c.exec(`nix-store --add /tmp/dep >/dev/null && nix-build --no-out-link -E "derivation { name = \"cratectl-nix-hello-2\"; system = builtins.currentSystem; builder = \"/bin/sh\"; args = [\"-c\" \"echo Hello 2 from a governed Nix cache > \$out; echo \${builtins.storePath \"` + c.dep + `\"} >> \$out\"]; }" 2>/dev/null`)
		if path := strings.TrimSpace(out); err == nil && strings.HasPrefix(path, "/nix/store/") {
			return path
		}
		t.Fatal("the second store path", err, out)
		return ""
	}
	second := build()
	secondDrv, err := c.exec("nix-store -q --deriver " + second)
	if err != nil {
		t.Fatal("the second derivation", err, secondDrv)
	}
	// The second path's signed NAR and .narinfo, as nix copy makes them.
	if out, err := c.exec(`rm -rf /tmp/fc && nix copy --option substituters '' --to 'file:///tmp/fc?secret-key=/root/signer.sec&compression=xz' ` + second + ` 2>&1`); err != nil {
		t.Fatal("nix copy to a file cache", err, out)
	}
	files := filepath.Join(c.private, "fc")
	c.docker2(true, "cp", c.name+":/tmp/fc", files)
	info, err := os.ReadFile(filepath.Join(files, narInfoPath(second)))
	if err != nil {
		t.Fatal(err)
	}
	narPath := ""
	for line := range strings.SplitSeq(string(info), "\n") {
		if v, ok := strings.CutPrefix(line, "URL: "); ok {
			narPath = v
		}
	}
	nar, err := os.ReadFile(filepath.Join(files, narPath))
	if narPath == "" || err != nil {
		t.Fatal("the second path's NAR", narPath, err)
	}
	// realise deletes every fixture path locally, since both paths and
	// their derivations keep the dependency alive, then substitutes one
	// from the cache alone with nix-store.
	realise := func(path, drv string) (string, error) {
		t.Helper()
		c.netrc(reader)
		return c.exec(`nix-store --delete ` + c.out + ` ` + c.drv + ` ` + second + ` ` + strings.TrimSpace(secondDrv) + ` ` + c.dep + ` >/dev/null 2>&1; rm -rf /root/.cache/nix; test ! -e ` + path + ` && test ! -e ` + c.dep + ` &&
nix-store -r ` + path + ` --option substituters '` + c.cache(repo) + `' --option trusted-public-keys '` + c.pub + `' 2>&1 && cat ` + path)
	}
	if out, err := c.upload(f.admin, repo, "signer", c.out); err != nil {
		t.Fatal("nix copy", err, out)
	}
	if out, err := realise(c.out, c.drv); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r", err, out)
	}

	// The second path's NAR upload is cut off midway.
	interruptUpload(t, f, "/nix/"+repo+"/"+narPath, nar)
	if code, _ := f.hosted("PUT", "/nix/"+repo+"/"+narInfoPath(second), info); code != 409 {
		t.Fatal("a .narinfo was accepted without its NAR after an interrupted upload", code)
	}
	if out, err := realise(second, secondDrv); err == nil {
		t.Fatal("an interrupted upload published a store path", out)
	}

	// A full nix copy of the rebuilt path, then the daemon restarts.
	if build() != second {
		t.Fatal("the rebuilt store path differs")
	}
	if out, err := c.upload(f.admin, repo, "signer", second); err != nil {
		t.Fatal("nix copy of the second path", err, out)
	}
	_, servedInfo := f.hosted("GET", "/nix/"+repo+"/"+narInfoPath(second), nil)
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-nix-restarted")
	if out, err := realise(second, secondDrv); err != nil || !strings.Contains(out, "Hello 2 from a governed Nix cache") {
		t.Fatal("nix-store -r of the second path after restart", err, out)
	}
	if out, err := realise(c.out, c.drv); err != nil || !strings.Contains(out, "Hello from a governed Nix cache") {
		t.Fatal("nix-store -r of the first path after restart", err, out)
	}
	if code, raw := f.hosted("GET", "/nix/"+repo+"/"+narInfoPath(second), nil); code != 200 || !bytes.Equal(raw, servedInfo) {
		t.Fatal("the restarted daemon served another .narinfo", code)
	}
	if code, _ := f.hosted("PUT", "/nix/"+repo+"/"+narInfoPath(c.out), info); code != 400 {
		t.Fatal("a .narinfo was accepted at another store path after restart", code)
	}
}

// Stock Vagrant 2.4.9 against a real cratectld process: an upload cut off
// midway publishes no box version; after a full publication the daemon is
// killed and restarted, and stock vagrant box add takes the newest version
// by default and the earlier one by version, with the stored bytes intact,
// while a box is refused under another provider.
func TestVagrantSurviveDaemonRestartAndInterruptedPublication(t *testing.T) {
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Fatal("stock docker is required to run vagrant; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	deb := filepath.Join(root, ".cache/cratectl-vagrant-2.4.9", vagrantPackage)
	raw, err := os.ReadFile(deb)
	if err != nil || crypt.Digest(raw) != vagrantPackageSHA256 {
		t.Fatal("the pinned stock Vagrant package is required at", deb, err)
	}
	const tenant, repo = "vagrant-process", "boxes"
	f := newReclaimProcesses(t, tenant)
	serve := serveForContainers(t, f, "cratectld-vagrant")
	if code, out := f.request("POST", "/api/v1/repositories", "vagrant-process-repository", map[string]any{"name": repo, "format": store.VagrantFormat, "mode": "hosted"}); code != 0 {
		t.Fatal("create the Vagrant repository", string(out))
	}
	reader := processReader(t, f, tenant, "vagrant-reader")
	token, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	base, _ := url.Parse(processClientURL)
	c := &vagrantClient{t: t, docker: docker, name: "cratectl-vagrant-" + strings.ToLower(token[:10]), private: t.TempDir(), scheme: base.Scheme, host: base.Host}
	if strings.TrimSpace(c.docker2(true, "images", "-q", vagrantClientImage)) == "" {
		c.docker2(true, "pull", "--platform", "linux/amd64", vagrantClientImage)
	}
	c.docker2(true, "run", "--detach", "--rm", "--platform", "linux/amd64", "--name", c.name, "--add-host", "example.com:host-gateway", vagrantClientImage, "sleep", "3600")
	t.Cleanup(func() { exec.Command(docker, "stop", "--time", "1", c.name).Run() })
	// vagrant box add names /root/ca.pem; plain HTTP needs no CA.
	if out, err := c.exec("touch /root/ca.pem"); err != nil {
		t.Fatal(err, out)
	}
	c.docker2(true, "cp", deb, c.name+":/root/"+vagrantPackage)
	if out, err := c.exec("dpkg -i /root/" + vagrantPackage + " >/dev/null 2>&1 && vagrant --version"); err != nil {
		t.Fatal("installing stock Vagrant", err, out)
	} else {
		t.Log(out)
	}
	older, newer := vagrantBox(t, "virtualbox", "1.0.0"), vagrantBox(t, "virtualbox", "1.1.0")
	path := func(version, provider string) string {
		return "/vagrant/" + repo + "/acme/hello/" + version + "/" + provider + ".box"
	}
	if code, _ := f.hosted("PUT", path("1.0.0", "virtualbox"), older); code != 201 {
		t.Fatal("publish 1.0.0", code)
	}
	add := func(want string, extra ...string) {
		t.Helper()
		if out, err := c.add(reader, repo, "hello", extra...); err != nil || !strings.Contains(out, want) {
			t.Fatal("vagrant box add", extra, err, out)
		}
	}
	add("acme/hello (virtualbox, 1.0.0")

	// An upload cut off midway publishes nothing.
	interruptUpload(t, f, path("1.1.0", "virtualbox"), newer)
	add("acme/hello (virtualbox, 1.0.0")
	if out, err := c.add(reader, repo, "hello", "--box-version", "1.1.0"); err == nil {
		t.Fatal("an interrupted upload published a box version", out)
	}

	// A full publication, then the daemon restarts.
	if code, _ := f.hosted("PUT", path("1.1.0", "virtualbox"), newer); code != 201 {
		t.Fatal("publish 1.1.0", code)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-vagrant-restarted")
	add("acme/hello (virtualbox, 1.1.0")
	add("acme/hello (virtualbox, 1.0.0", "--box-version", "1.0.0")
	if code, raw := f.hosted("GET", path("1.1.0", "virtualbox"), nil); code != 200 || !bytes.Equal(raw, newer) {
		t.Fatal("the restarted daemon served other bytes", code)
	}
	if code, _ := f.hosted("PUT", path("1.2.0", "libvirt"), newer); code != 400 {
		t.Fatal("a box was accepted under another provider after restart", code)
	}
}
