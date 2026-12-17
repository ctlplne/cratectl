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

// Stock git and git-lfs against a real cratectld process: an object upload
// cut off midway is not downloadable; after a full push the daemon is killed
// and restarted, and a reader's clone smudges every object with exact bytes.
func TestGitLFSSurviveDaemonRestartAndInterruptedTransfer(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	lfs, err := exec.LookPath("git-lfs")
	if err != nil {
		t.Fatal("stock git-lfs is required; integration never silently skips", err)
	}
	const tenant, repo = "lfs-process", "assets"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-lfs")
	if code, out := f.request("POST", "/api/v1/repositories", "lfs-process-repository", map[string]any{"name": repo, "format": "git-lfs", "mode": "hosted"}); code != 0 {
		t.Fatal("create the Git LFS repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "lfs-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	endpoint := reclaimPublicURL + "/lfs/" + repo
	private := t.TempDir()
	pathEnv := "PATH=" + filepath.Dir(git) + ":" + filepath.Dir(lfs) + ":/usr/bin:/bin"
	configs := map[string]string{}
	for actor, token := range map[string]string{"writer": f.admin, "reader": reader} {
		config := filepath.Join(private, actor+".gitconfig")
		body := "[user]\n\tname = cratectl " + actor + "\n\temail = " + actor + "@example.test\n[init]\n\tdefaultBranch = main\n" +
			"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n" +
			gitLFSFixtureHelper(t, config, token)
		if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		configs[actor] = config
	}
	run := func(actor, dir string, args ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		cmd.Env = []string{pathEnv, "HOME=" + private, "TMPDIR=" + private, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + configs[actor],
			"GIT_TERMINAL_PROMPT=0", "NO_PROXY=*", "no_proxy=*"}
		err := cmd.Run()
		return out.String(), err
	}
	must := func(actor, dir string, args ...string) string {
		t.Helper()
		out, err := run(actor, dir, args...)
		if err != nil {
			t.Fatal("git", args, err, out)
		}
		return out
	}
	remote := filepath.Join(private, "remote.git")
	must("writer", private, "init", "--bare", "--quiet", remote)
	work := filepath.Join(private, "work")
	must("writer", private, "init", "--quiet", work)
	must("writer", work, "lfs", "install", "--local")
	must("writer", work, "lfs", "track", "*.bin")
	if err := os.WriteFile(filepath.Join(work, ".lfsconfig"), []byte("[lfs]\n\turl = "+endpoint+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := func(label string, size int) []byte {
		return bytes.Repeat([]byte(label+"\n"), size/(len(label)+1)+1)[:size]
	}
	model, texture := content("model v1", 300<<10), content("texture", 70<<10)
	if err := os.WriteFile(filepath.Join(work, "model.bin"), model, 0o600); err != nil {
		t.Fatal(err)
	}
	must("writer", work, "add", ".gitattributes", ".lfsconfig", "model.bin")
	must("writer", work, "commit", "--quiet", "-m", "model")
	must("writer", work, "remote", "add", "origin", remote)
	must("writer", work, "push", "--quiet", "origin", "main")

	// An object upload cut off midway is not downloadable.
	oid := crypt.Digest(texture)
	batch := func(operation string) []byte {
		body, _ := json.Marshal(map[string]any{"operation": operation, "transfers": []string{"basic"}, "objects": []map[string]any{{"oid": oid, "size": len(texture)}}})
		code, raw := f.hosted("POST", "/lfs/"+repo+"/objects/batch", body)
		if code != 200 {
			t.Fatal("batch", operation, code, string(raw))
		}
		return raw
	}
	var actions struct {
		Objects []struct {
			Actions map[string]struct{ Href string }
		}
	}
	if json.Unmarshal(batch("upload"), &actions) != nil || len(actions.Objects) != 1 || actions.Objects[0].Actions["upload"].Href == "" {
		t.Fatal("upload action")
	}
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "PUT %s HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n",
		strings.TrimPrefix(actions.Objects[0].Actions["upload"].Href, reclaimPublicURL), f.admin, len(texture))
	conn.Write(texture[:len(texture)/2])
	conn.Close()
	var download struct {
		Objects []struct {
			Actions map[string]any
			Error   *struct{ Code int }
		}
	}
	if json.Unmarshal(batch("download"), &download) != nil || len(download.Objects) != 1 || download.Objects[0].Error == nil || download.Objects[0].Actions["download"] != nil {
		t.Fatal("an interrupted object upload became downloadable")
	}

	// A full push, then the daemon restarts; a reader's clone smudges both.
	if err := os.WriteFile(filepath.Join(work, "texture.bin"), texture, 0o600); err != nil {
		t.Fatal(err)
	}
	must("writer", work, "add", "texture.bin")
	must("writer", work, "commit", "--quiet", "-m", "texture")
	must("writer", work, "push", "--quiet", "origin", "main")
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-lfs-restarted")
	clone := filepath.Join(private, "clone")
	must("reader", private, "clone", "--quiet", remote, clone)
	for name, want := range map[string][]byte{"model.bin": model, "texture.bin": texture} {
		if got, err := os.ReadFile(filepath.Join(clone, name)); err != nil || !bytes.Equal(got, want) {
			t.Fatal("cloned object after restart", name, err)
		}
	}
}
