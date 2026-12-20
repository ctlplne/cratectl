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
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// Stock conan against a real cratectld process: an upload of a recipe file
// cut off midway leaves no revision of that version; after a full upload the
// daemon is killed and restarted, and stock conan installs both versions
// with their packaged files, and the same package through a group as
// before the restart.
func TestConanSurviveDaemonRestartAndInterruptedUpload(t *testing.T) {
	conan, err := exec.LookPath("conan")
	if err != nil {
		t.Fatal("stock conan is required; integration never silently skips", err)
	}
	const tenant, repo = "conan-process", "conan"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-conan")
	if code, out := f.request("POST", "/api/v1/repositories", "conan-process-repository", map[string]any{"name": repo, "format": "conan", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Conan repository", string(out))
	}
	if code, out := f.request("POST", "/api/v1/repositories", "conan-process-group", map[string]any{"name": "conan-all", "format": "conan", "mode": "group",
		"settings": map[string]any{"members": []string{repo}}}); code != 0 {
		t.Fatal("create the Conan group", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "conan-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil || os.WriteFile(path, []byte(body), 0o600) != nil {
			t.Fatal("write", path, err)
		}
	}
	type client struct{ home, token string }
	newClient := func(name, token string) client {
		c := client{home: filepath.Join(private, name), token: token}
		write(filepath.Join(c.home, "profiles", "default"), "[settings]\nos=Linux\narch=x86_64\n")
		write(filepath.Join(c.home, "global.conf"), "core:non_interactive=True\n")
		return c
	}
	run := func(c client, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(conan, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{"PATH=" + filepath.Dir(conan) + ":/usr/bin:/bin", "HOME=" + private, "CONAN_HOME=" + c.home, "NO_PROXY=*", "no_proxy=*",
			"NO_COLOR=1", "CONAN_LOGIN_USERNAME=cratectl", "CONAN_PASSWORD=" + c.token}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(c client, dir string, args ...string) string {
		t.Helper()
		out, err := run(c, dir, args...)
		if err != nil {
			t.Fatal("conan", args, err, out)
		}
		return out
	}
	publisher, consumer := newClient("publisher", f.admin), newClient("consumer", reader)
	// Group consumers resolve through the group alone, each with its own
	// cache: one before the restart, one after it.
	groupBefore, groupAfter := newClient("group-before", reader), newClient("group-after", reader)
	for _, c := range []client{groupBefore, groupAfter} {
		must(c, private, "remote", "add", "conan-all", reclaimPublicURL+"/conan/conan-all")
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
	}
	for _, c := range []client{publisher, consumer} {
		must(c, private, "remote", "add", repo, reclaimPublicURL+"/conan/"+repo)
		if out, err := run(c, private, "remote", "remove", "conancenter"); err != nil && !strings.Contains(out, "not found") {
			t.Fatal("remove default remote", err, out)
		}
	}
	recipe := func(version, text string) string {
		dir := filepath.Join(private, "recipes", "words-"+version)
		write(filepath.Join(dir, "conanfile.py"), `from conan import ConanFile
from conan.tools.files import save
import os

class Words(ConanFile):
    name = "words"
    version = "`+version+`"

    def package(self):
        save(self, os.path.join(self.package_folder, "share", "words.txt"), "`+text+`\n")
`)
		return dir
	}
	must(publisher, recipe("1.0", "hello 1.0"), "create", ".")
	must(publisher, private, "upload", "words/1.0", "-r", repo, "--confirm")

	// A recipe file upload cut off midway leaves no revision of 1.1.
	must(publisher, recipe("1.1", "hello 1.1"), "create", ".")
	var listed map[string]map[string]map[string]map[string]any
	if err := json.Unmarshal([]byte(must(publisher, private, "list", "words/1.1#*", "--format=json")), &listed); err != nil {
		t.Fatal("conan list", err)
	}
	revision := ""
	for rrev := range listed["Local Cache"]["words/1.1"]["revisions"] {
		revision = rrev
	}
	if len(revision) != 32 {
		t.Fatal("local recipe revision", listed)
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT /conan/%s/v2/conans/words/1.1/_/_/revisions/%s/files/conanfile.py HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Length: 4096\r\n\r\nfrom conan import ConanFile\n", repo, revision, f.admin)
	conn.Close()
	if out, err := run(consumer, private, "list", "words/1.1#*", "-r", repo); err == nil && strings.Contains(out, revision) {
		t.Fatal("an interrupted upload made a revision visible", out)
	}

	// A full upload; the group serves it; then the daemon restarts.
	must(publisher, private, "upload", "words/1.1", "-r", repo, "--confirm")
	deployThroughGroup := func(c client, name string) string {
		t.Helper()
		folder := filepath.Join(private, "group-deploy-"+name)
		if out, err := run(c, private, "install", "--requires=words/1.1", "-r", "conan-all", "--deployer=full_deploy", "--deployer-folder="+folder); err != nil {
			t.Fatal("install through the group", name, err, out)
		}
		got, err := os.ReadFile(filepath.Join(folder, "full_deploy", "host", "words", "1.1", "share", "words.txt"))
		if err != nil {
			t.Fatal("deployed file through the group", name, err)
		}
		return string(got)
	}
	if got := deployThroughGroup(groupBefore, "before"); got != "hello 1.1\n" {
		t.Fatal("the group before the restart", got)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-conan-restarted")
	for _, v := range []string{"1.0", "1.1"} {
		folder := filepath.Join(private, "deploy-"+v)
		if out, err := run(consumer, private, "install", "--requires=words/"+v, "-r", repo, "--deployer=full_deploy", "--deployer-folder="+folder); err != nil {
			t.Fatal("install after restart", v, err, out)
		}
		got, err := os.ReadFile(filepath.Join(folder, "full_deploy", "host", "words", v, "share", "words.txt"))
		if err != nil || string(got) != "hello "+v+"\n" {
			t.Fatal("deployed file after restart", v, err, string(got))
		}
	}
	// A fresh client resolves the same package through the group after the
	// restart.
	if got := deployThroughGroup(groupAfter, "after"); got != "hello 1.1\n" {
		t.Fatal("the group after the restart", got)
	}
}
