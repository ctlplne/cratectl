//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Stock ORAS pushes an artifact and tags it at a source tenant; a replica in
// another tenant pulls its blobs, its manifest (re-parsed from the bytes) and
// its tags, and stock ORAS pulls the artifact by either tag from the replica
// with the source's exact bytes. The replica refuses pushes, and a source
// denial of the manifest makes a fresh pull fail.
func TestReplicationPullsOCIArtifactsAndTagsWithStockORAS(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	p, done := newReplicationPair(t, "oci-replica")
	defer done()
	const repo = "images"
	p.repositories(repo, "oci")
	host := strings.TrimPrefix(p.base, "http://")
	private := t.TempDir()
	runs := 0
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cmd := exec.Command(oras, append(args, "--plain-http", "--username", "token", "--password", token)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, "docker"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &out
		err := cmd.Run()
		return out.String(), err
	}
	version, _ := exec.Command(oras, "version").Output()
	t.Logf("stock oras %s", strings.TrimSpace(strings.SplitN(string(version), "\n", 2)[0]))
	payload := bytes.Repeat([]byte("replicated OCI artifact\n"), 3000)
	if err := os.WriteFile(filepath.Join(private, "payload.txt"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	reference := func(tag string) string { return host + "/" + repo + "/app:" + tag }
	if out, err := run(p.sourceOwner, private, "push", reference("1.0"), "payload.txt:text/plain"); err != nil {
		t.Fatal("oras push", err, out)
	}
	if out, err := run(p.sourceOwner, private, "tag", reference("1.0"), "stable"); err != nil {
		t.Fatal("oras tag", err, out)
	}
	if got := p.replicate(repo); got["copied"] != 3 || got["tags"] != 2 {
		t.Fatal("first pass", got)
	}
	pulls := 0
	pull := func(tag string) (string, string, error) {
		pulls++
		dir := filepath.Join(private, "pull", strconv.Itoa(pulls))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		out, err := run(p.replicaReader, dir, "pull", reference(tag))
		return dir, out, err
	}
	for _, tag := range []string{"1.0", "stable"} {
		dir, out, err := pull(tag)
		if err != nil {
			t.Fatal("oras pull from the replica", tag, err, out)
		}
		if got, err := os.ReadFile(filepath.Join(dir, "payload.txt")); err != nil || !bytes.Equal(got, payload) {
			t.Fatal("replica artifact differs", tag, err)
		}
	}
	if out, err := run(p.replicaAdmin, private, "push", reference("2.0"), "payload.txt:text/plain"); err == nil {
		t.Fatal("push to a replica accepted", out)
	}

	// A source denial of the manifest withdraws it from the replica.
	denied := false
	for path, digest := range p.artifacts(repo) {
		if strings.Contains(path, "/manifests/sha256:") {
			p.deny(repo, path, digest)
			denied = true
		}
	}
	if !denied {
		t.Fatal("source holds no manifest", p.artifacts(repo))
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := pull("stable"); err == nil {
		t.Fatal("pulled a manifest withdrawn at the source", out)
	}
}
