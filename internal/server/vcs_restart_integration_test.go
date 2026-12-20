//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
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
	"ctlplne.dev/cratectl/internal/vcs"
)

// Stock git against a real cratectld process: a tag push cut off midway
// creates no tag; after a full push the daemon is killed and restarted, and
// stock git clones the pushed release with its exact tree and history, while
// moving a released tag is still refused.
func TestVCSSurviveDaemonRestartAndInterruptedPush(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal("stock git is required; integration never silently skips", err)
	}
	const tenant, repo = "vcs-process", "tools"
	f := newReclaimProcesses(t, tenant)
	serve := f.serve("cratectld-vcs")
	if code, out := f.request("POST", "/api/v1/repositories", "vcs-process-repository", map[string]any{"name": repo, "format": "vcs", "mode": "hosted"}); code != 0 {
		t.Fatal("create the VCS repository", string(out))
	}
	reader, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(context.Background(), f.database.OwnerDSN, tenant, "vcs-reader", "reader", reader, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	home := func(token string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".netrc"), []byte("machine 127.0.0.1 login git password "+token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	writer, consumer := home(f.admin), home(reader)
	run := func(home, dir string, want bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "credential.helper=", "-c", "commit.gpgsign=false",
			"-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + home, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != want {
			t.Fatal("git", args, err, string(out))
		}
		return string(out)
	}
	work := t.TempDir()
	run(writer, work, true, "init", "-q")
	commit := func(body, message string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(work, "src"), 0o700); err != nil || os.WriteFile(filepath.Join(work, "src", "tool.sh"), []byte(body), 0o600) != nil {
			t.Fatal("write", err)
		}
		run(writer, work, true, "add", "-A")
		run(writer, work, true, "commit", "-q", "-m", message)
		return strings.TrimSpace(run(writer, work, true, "rev-parse", "HEAD"))
	}
	remote := reclaimPublicURL + "/vcs/" + repo + "/team/tool.git"
	first := commit("echo 1.0.0\n", "release 1.0.0")
	run(writer, work, true, "tag", "-a", "v1.0.0", "-m", "Release 1.0.0")
	run(writer, work, true, "push", "-q", remote, "v1.0.0")

	// A push of a new tag cut off midway through its pack creates nothing.
	second := commit("echo 1.1.0\n", "release 1.1.0")
	pack := exec.Command(git, "pack-objects", "--revs", "--stdout", "-q")
	pack.Dir, pack.Stdin = work, strings.NewReader(second+"\n^"+first+"\n")
	pack.Env = []string{"PATH=" + filepath.Dir(git) + ":/usr/bin:/bin", "HOME=" + writer, "GIT_CONFIG_NOSYSTEM=1"}
	packed, err := pack.Output()
	if err != nil || !bytes.HasPrefix(packed, []byte("PACK")) {
		t.Fatal("git pack-objects", err)
	}
	command := vcs.ZeroID + " " + second + " refs/tags/v9.9.9\x00report-status\n"
	body := append([]byte(fmt.Sprintf("%04x%s0000", len(command)+4, command)), packed...)
	conn, err := net.Dial("tcp", strings.TrimPrefix(reclaimPublicURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /vcs/%s/team/tool.git/git-receive-pack HTTP/1.1\r\nHost: 127.0.0.1:38443\r\nAuthorization: Bearer %s\r\nContent-Type: application/x-git-receive-pack-request\r\nContent-Length: %d\r\n\r\n",
		repo, f.admin, len(body))
	conn.Write(body[:len(body)-len(packed)/2])
	conn.Close()
	if out := run(consumer, t.TempDir(), true, "ls-remote", remote); strings.Contains(out, "v9.9.9") || !strings.Contains(out, "refs/tags/v1.0.0") {
		t.Fatal("an interrupted push created a tag", out)
	}

	// A full push, then the daemon restarts.
	run(writer, work, true, "tag", "-a", "v1.1.0", "-m", "Release 1.1.0")
	run(writer, work, true, "push", "-q", remote, "v1.1.0")
	_ = serve.Process.Kill()
	_ = serve.Wait()
	f.serve("cratectld-vcs-restarted")
	clone := filepath.Join(t.TempDir(), "clone")
	run(consumer, t.TempDir(), true, "clone", "-q", "--branch", "v1.1.0", remote, clone)
	run(consumer, clone, true, "fsck", "--strict", "--no-dangling")
	if got, _ := os.ReadFile(filepath.Join(clone, "src", "tool.sh")); string(got) != "echo 1.1.0\n" {
		t.Fatal("clone after restart", string(got))
	}
	if got := strings.TrimSpace(run(consumer, clone, true, "rev-parse", "HEAD")); got != second {
		t.Fatal("the restarted daemon served another commit", got, second)
	}
	if got := strings.Fields(run(consumer, clone, true, "rev-list", "--count", "HEAD")); len(got) != 1 || got[0] != "2" {
		t.Fatal("history after restart", got)
	}
	if out := run(consumer, t.TempDir(), true, "ls-remote", remote); strings.Contains(out, "v9.9.9") {
		t.Fatal("the interrupted push's tag appeared after restart", out)
	}
	// A released tag stays immutable after the restart.
	run(writer, work, true, "tag", "-f", "v1.0.0", "HEAD")
	if out := run(writer, work, false, "push", "-f", remote, "v1.0.0"); !strings.Contains(out, "immutable") {
		t.Fatal("a moved tag after restart", out)
	}
}
