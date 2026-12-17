//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock ansible-galaxy against a real cratectld process: a collection
// upload cut off midway leaves no version; after a full publication the
// daemon is killed and restarted, and stock ansible-galaxy installs both
// versions with their files, while republishing a version is refused.
func TestAnsibleSurviveDaemonRestartAndInterruptedUpload(t *testing.T) {
	galaxyCLI, err := exec.LookPath("ansible-galaxy")
	if err != nil {
		t.Fatal("stock ansible-galaxy is required; integration never silently skips", err)
	}
	const tenant, repo = "ansible-process", "collections"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-ansible")
	if code, out := f.request("POST", "/api/v1/repositories", "ansible-process-repository", map[string]any{"name": repo, "format": "ansible", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Ansible repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "ansible-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, []byte(body), 0o600) != nil {
			t.Fatal("write", path, err)
		}
	}
	runs := 0
	run := func(dir, token string, args ...string) (string, error) {
		t.Helper()
		runs++
		config := filepath.Join(private, "config", strconv.Itoa(runs)+".cfg")
		write(config, "[galaxy]\nserver_list = cratectl\n\n[galaxy_server.cratectl]\nurl = "+reclaimPublicURL+"/ansible/"+repo+"/\ntoken = "+token+"\n")
		var out bytes.Buffer
		cmd := exec.Command(galaxyCLI, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(galaxyCLI) + ":/usr/bin:/bin", "HOME=" + private, "ANSIBLE_CONFIG=" + config,
			"ANSIBLE_HOME=" + filepath.Join(private, "ansible-home"), "ANSIBLE_LOCAL_TEMP=" + filepath.Join(private, "tmp"),
			"ANSIBLE_GALAXY_DISPLAY_PROGRESS=false", "ANSIBLE_NOCOLOR=1", "NO_PROXY=*", "no_proxy=*", "LC_ALL=C.UTF-8"}
		err := cmd.Run()
		return out.String(), err
	}
	build := func(version, text string) string {
		t.Helper()
		dir := filepath.Join(private, "work", "words-"+version)
		write(filepath.Join(dir, "galaxy.yml"), "namespace: demo\nname: words\nversion: "+version+"\nreadme: README.md\nauthors:\n  - cratectl\nlicense:\n  - MIT\ndescription: cratectl restart proof\ndependencies: {}\n")
		write(filepath.Join(dir, "README.md"), "# demo.words\n")
		write(filepath.Join(dir, "meta", "runtime.yml"), "requires_ansible: '>=2.15.0'\n")
		write(filepath.Join(dir, "files", "words.txt"), text)
		out := filepath.Join(private, "work", "built-"+version+"-"+crypt.Digest([]byte(text))[:8])
		if output, err := run(dir, f.admin, "collection", "build", "--output-path", out); err != nil {
			t.Fatal("build", version, err, output)
		}
		return filepath.Join(out, galaxy.FileName("demo", "words", version))
	}
	if out, err := run(private, f.admin, "collection", "publish", build("1.0.0", "hello\n")); err != nil {
		t.Fatal("publish 1.0.0", err, out)
	}

	// An upload cut off midway leaves no version.
	second := build("1.1.0", "hello again\n")
	data, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /ansible/%s/v3/artifacts/collections/ HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Token %s\r\nContent-Type: multipart/form-data; boundary=cut\r\nContent-Length: %d\r\n\r\n--cut\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\nContent-Type: application/octet-stream\r\n\r\n",
		repo, f.admin, len(data)+4096, filepath.Base(second))
	conn.Write(data[:len(data)/2])
	conn.Close()
	if code, _ := f.hosted("GET", "/ansible/"+repo+"/"+galaxy.Directory+filepath.Base(second), nil); code != 404 {
		t.Fatal("an interrupted upload made an artifact visible", code)
	}

	// A full publication, then the daemon restarts.
	if out, err := run(private, f.admin, "collection", "publish", second); err != nil {
		t.Fatal("publish 1.1.0", err, out)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-ansible-restarted")
	for _, v := range [][2]string{{"1.0.0", "hello\n"}, {"1.1.0", "hello again\n"}} {
		dest := filepath.Join(private, "installed-"+v[0])
		if out, err := run(private, reader, "collection", "install", "-p", dest, "demo.words:=="+v[0]); err != nil {
			t.Fatal("install after restart", v[0], err, out)
		}
		root := filepath.Join(dest, "ansible_collections", "demo", "words")
		got, err := os.ReadFile(filepath.Join(root, "files", "words.txt"))
		var manifest struct {
			Info struct{ Version string } `json:"collection_info"`
		}
		raw, _ := os.ReadFile(filepath.Join(root, "MANIFEST.json"))
		if err != nil || string(got) != v[1] || json.Unmarshal(raw, &manifest) != nil || manifest.Info.Version != v[0] {
			t.Fatal("installed collection after restart", v[0], err, string(got))
		}
	}
	if out, err := run(private, f.admin, "collection", "publish", build("1.1.0", "replaced\n")); err == nil {
		t.Fatal("a published version was replaced after restart", out)
	}
}
