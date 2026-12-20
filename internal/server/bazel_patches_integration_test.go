//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"ctlplne.dev/cratectl/internal/bazelreg"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
)

// A hosted Bazel registry serves module patches (ADR 0211). A writer
// uploads two patches for greet 1.0.0, then its archive with patch_strip 1,
// which seals them; source.json names each patch's integrity, and stock
// Bazel builds greet with both patches applied in name order, from the
// hosted registry, a group over it and a replica in another tenant.
// Republishing a patch with the same bytes is accepted and with other bytes
// refused; a patch that is not a diff, one touching MODULE.bazel, a bad
// patch_strip and a patch for the published version are refused. A denial of
// one patch withholds the version's source, failing fresh builds at the
// source and, after a pass, at the replica.
func TestBazelHostedPatchesWithStockBazel(t *testing.T) {
	p, done := newReplicationPair(t, "bazel-patch-replica")
	defer done()
	const repo, group = "bzlpatch", "bzlpatch-group"
	p.repositories(repo, store.BazelFormat)
	mavenRepositories(t, p.s, p.source, store.Repository{Name: group, Format: store.BazelFormat, Mode: "group", Access: "tenant",
		Settings: store.RepositorySettings{Members: []string{repo}}})
	f := newUnpublishedBazelFixture(t, p, repo, "")
	reader := provisionReader(t, p, "bazel-patch-reader")
	c := bazelreg.Coordinate{Name: "greet", Version: "1.0.0"}
	patches := map[string]string{
		"0001-louder.patch": "--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1 @@\n-Hello from a governed Bazel registry\n+Hello from a patched Bazel registry\n",
		"0002-more.patch":   "--- a/greeting.txt\n+++ b/greeting.txt\n@@ -1 +1,2 @@\n Hello from a patched Bazel registry\n+Patched twice, in name order\n",
	}
	const patched = "Hello from a patched Bazel registry\nPatched twice, in name order\n"
	put := func(path string, body string) string {
		t.Helper()
		code, _ := f.request(p.sourceOwner, "PUT", f.registry+path, []byte(body))
		return code
	}
	first := bazelreg.PatchPath(c, "0001-louder.patch")
	for _, want := range []string{"201", "201"} {
		if code := put(first, patches["0001-louder.patch"]); code != want {
			t.Fatal("upload the first patch", code)
		}
	}
	if code := put(first, patches["0002-more.patch"]); code != "409" {
		t.Fatal("other bytes for an uploaded patch", code)
	}
	for name, body := range map[string]string{"not-a-diff.patch": "Hello\n",
		"module.patch": "--- a/MODULE.bazel\n+++ b/MODULE.bazel\n@@ -1 +1 @@\n-module(name = \"greet\", version = \"1.0.0\")\n+module(name = \"greet\", version = \"1.0.0\", compatibility_level = 1)\n"} {
		if code := put(bazelreg.PatchPath(c, name), body); code != "400" {
			t.Fatal("an unacceptable patch", name, code)
		}
	}
	if code := put(bazelreg.PatchPath(c, "0002-more.patch"), patches["0002-more.patch"]); code != "201" {
		t.Fatal("upload the second patch", code)
	}
	if code, _ := f.request(p.sourceOwner, "PUT", f.registry+f.archive+"?patch_strip=one", f.greet); code != "400" {
		t.Fatal("a bad patch_strip", code)
	}
	if code, _ := f.request(p.sourceOwner, "PUT", f.registry+f.archive+"?patch_strip=1", f.greet); code != "201" {
		t.Fatal("publish the archive", code)
	}
	if code := put(bazelreg.PatchPath(c, "0003-late.patch"), patches["0002-more.patch"]); code != "409" {
		t.Fatal("a patch for a published version", code)
	}

	// source.json seals both patches, and stock Bazel applies them.
	code, body := f.request(reader, "GET", f.registry+"modules/greet/1.0.0/source.json", nil)
	var source bazelreg.Source
	if code != "200" || json.Unmarshal([]byte(body), &source) != nil || source.PatchStrip != 1 || len(source.Patches) != 2 {
		t.Fatal("source.json", code, body)
	}
	for name, patch := range patches {
		if want, _ := bazelreg.Integrity(crypt.Digest([]byte(patch))); source.Patches[name] != want {
			t.Fatal("sealed integrity", name, source.Patches[name], want)
		}
		if code, served := f.request(reader, "GET", f.registry+bazelreg.PatchPath(c, name), nil); code != "200" || served != patch {
			t.Fatal("served patch", name, code)
		}
	}
	if got, err := f.build(reader); err != nil || got != patched {
		t.Fatal("bazel build with hosted patches", err, got)
	}
	through := *f
	through.registry, through.repositoryCache = p.base+"/bazel/"+group+"/", filepath.Join(f.private, "group-cache")
	if got, err := through.build(reader); err != nil || got != patched {
		t.Fatal("bazel build through a group", err, got)
	}
	if got := p.replicate(repo); got["copied"] != 3 {
		t.Fatal("first pass copies the archive and both patches", got)
	}
	replica := *f
	replica.registry, replica.repositoryCache = p.rbase+"/bazel/"+repo+"/", filepath.Join(f.private, "replica-cache")
	if got, err := replica.build(p.replicaReader); err != nil || got != patched {
		t.Fatal("bazel build from a replica", err, got)
	}

	// A denied patch withholds the version's source.
	second := bazelreg.PatchPath(c, "0002-more.patch")
	p.deny(repo, second, crypt.Digest([]byte(patches["0002-more.patch"])))
	for _, file := range []string{"modules/greet/1.0.0/source.json", second, first} {
		if code, _ := f.request(reader, "GET", f.registry+file, nil); code == "200" {
			t.Fatal("served while a sealed patch is denied", file)
		}
	}
	fresh := *f
	fresh.repositoryCache = filepath.Join(f.private, "fresh-cache")
	if out, err := fresh.build(reader); err == nil {
		t.Fatal("built a version whose patch is denied", out)
	}
	if got := p.replicate(repo); got["withdrawn"] != 1 {
		t.Fatal("denial pass", got)
	}
	replica.repositoryCache = filepath.Join(f.private, "replica-fresh-cache")
	if out, err := replica.build(p.replicaReader); err == nil {
		t.Fatal("built a version whose patch was withdrawn from the replica", out)
	}
}
