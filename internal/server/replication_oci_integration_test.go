//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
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
	replicationOCIJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsOCIArtifactsAndTagsWithStockORAS(t *testing.T) {
	replicationOCIJourney(t, true)
}

func replicationOCIJourney(t *testing.T, installations bool) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	oras := filepath.Join(root, ".cache/bin/oras")
	if _, err := os.Stat(oras); err != nil {
		t.Fatal("the project's pinned stock ORAS 1.3.6 is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "oci-replica", false, installations)
	defer done()
	const repo = "images"
	p.repositories(repo, "oci")
	host, replicaHost := strings.TrimPrefix(p.base, "http://"), strings.TrimPrefix(p.rbase, "http://")
	private := t.TempDir()
	runs := 0
	run := func(token, dir string, args ...string) (string, error) {
		t.Helper()
		runs++
		home := filepath.Join(private, "home", strconv.Itoa(runs))
		if err := os.MkdirAll(home, 0700); err != nil {
			t.Fatal(err)
		}
		// Output is stdout alone on success, for parsing; both on failure.
		var out, diagnostics bytes.Buffer
		cmd := exec.Command(oras, append(args, "--plain-http", "--username", "token", "--password", token)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + home, "DOCKER_CONFIG=" + filepath.Join(home, "docker"), "NO_PROXY=*", "no_proxy=*"}
		cmd.Dir, cmd.Stdout, cmd.Stderr = dir, &out, &diagnostics
		if err := cmd.Run(); err != nil {
			return out.String() + diagnostics.String(), err
		}
		return out.String(), nil
	}
	version, _ := exec.Command(oras, "version").Output()
	t.Logf("stock oras %s", strings.TrimSpace(strings.SplitN(string(version), "\n", 2)[0]))
	payload := bytes.Repeat([]byte("replicated OCI artifact\n"), 3000)
	if err := os.WriteFile(filepath.Join(private, "payload.txt"), payload, 0600); err != nil {
		t.Fatal(err)
	}
	// Sources are pushed to the source's address; consumers read the
	// replica's.
	reference := func(tag string) string { return host + "/" + repo + "/app:" + tag }
	replicaReference := func(tag string) string { return replicaHost + "/" + repo + "/app:" + tag }
	if out, err := run(p.sourceOwner, private, "push", reference("1.0"), "payload.txt:text/plain"); err != nil {
		t.Fatal("oras push", err, out)
	}
	if out, err := run(p.sourceOwner, private, "tag", reference("1.0"), "stable"); err != nil {
		t.Fatal("oras tag", err, out)
	}
	// A second version, an index naming both, and a referrer: an SBOM
	// attached to 1.0 with its subject.
	if err := os.WriteFile(filepath.Join(private, "other.txt"), []byte("replicated OCI artifact, second version\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(p.sourceOwner, private, "push", reference("1.1"), "other.txt:text/plain"); err != nil {
		t.Fatal("oras push 1.1", err, out)
	}
	if out, err := run(p.sourceOwner, private, "manifest", "index", "create", host+"/"+repo+"/app:multi", "1.0", "1.1"); err != nil {
		t.Fatal("oras manifest index create", err, out)
	}
	sbom := []byte(`{"spdxVersion":"SPDX-2.3","name":"app 1.0"}`)
	if err := os.WriteFile(filepath.Join(private, "sbom.json"), sbom, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(p.sourceOwner, private, "attach", "--artifact-type", "application/vnd.cratectl.sbom", reference("1.0"), "sbom.json:application/json"); err != nil {
		t.Fatal("oras attach", err, out)
	}
	digestOf := func(token, ref string) string {
		t.Helper()
		out, err := run(token, private, "resolve", ref)
		if err != nil || !strings.HasPrefix(strings.TrimSpace(out), "sha256:") {
			t.Fatal("oras resolve", ref, err, out)
		}
		return strings.TrimSpace(out)
	}
	sourceIndex, _ := run(p.sourceOwner, private, "manifest", "fetch", reference("multi"))
	if got := p.replicate(repo); got["copied"] != float64(len(p.artifacts(repo))) || got["tags"] != 4 {
		t.Fatal("first pass", got, len(p.artifacts(repo)))
	}
	pulls := 0
	pull := func(tag string) (string, string, error) {
		pulls++
		dir := filepath.Join(private, "pull", strconv.Itoa(pulls))
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		out, err := run(p.replicaReader, dir, "pull", replicaReference(tag))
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
	// The index arrives byte for byte, and the referrer is discoverable
	// from its subject and pulls with the source's bytes.
	if replicaIndex, err := run(p.replicaReader, private, "manifest", "fetch", replicaReference("multi")); err != nil || replicaIndex != sourceIndex ||
		!strings.Contains(replicaIndex, digestOf(p.replicaReader, replicaReference("1.0"))) || !strings.Contains(replicaIndex, digestOf(p.replicaReader, replicaReference("1.1"))) {
		t.Fatal("index from the replica", err, replicaIndex)
	}
	discovered, err := run(p.replicaReader, private, "discover", "--format", "json", replicaReference("1.0"))
	var referrers struct {
		Referrers []struct {
			Digest       string `json:"digest"`
			ArtifactType string `json:"artifactType"`
		} `json:"referrers"`
	}
	if err != nil || json.Unmarshal([]byte(discovered), &referrers) != nil || len(referrers.Referrers) != 1 || referrers.Referrers[0].ArtifactType != "application/vnd.cratectl.sbom" {
		t.Fatal("referrers from the replica", err, discovered)
	}
	dir := filepath.Join(private, "pull", "referrer")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if out, err := run(p.replicaReader, dir, "pull", replicaHost+"/"+repo+"/app@"+referrers.Referrers[0].Digest); err != nil {
		t.Fatal("pull the referrer from the replica", err, out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "sbom.json")); err != nil || !bytes.Equal(got, sbom) {
		t.Fatal("replica referrer differs", err)
	}
	if out, err := run(p.replicaAdmin, private, "push", replicaReference("2.0"), "payload.txt:text/plain"); err == nil {
		t.Fatal("push to a replica accepted", out)
	}

	// A source denial of 1.0's manifest withdraws it from the replica.
	stable := digestOf(p.sourceOwner, reference("1.0"))
	denied := false
	for path, digest := range p.artifacts(repo) {
		if strings.HasSuffix(path, "/manifests/"+stable) {
			p.deny(repo, path, digest)
			denied = true
		}
	}
	if !denied {
		t.Fatal("source holds no manifest for 1.0", p.artifacts(repo))
	}
	if got := p.replicate(repo); got["withdrawn"] < 1 {
		t.Fatal("denial pass", got)
	}
	if _, out, err := pull("stable"); err == nil {
		t.Fatal("pulled a manifest withdrawn at the source", out)
	}
}
