// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"
)

func TestGitLFSGroupOwnersAreExactObjectIDs(t *testing.T) {
	oid := strings.Repeat("ab", 32)
	group := Repository{Name: "assets", Format: GitLFSFormat, Mode: "group", Settings: RepositorySettings{
		Members: []string{"local", "mirror"}, NamespaceOwners: map[string]string{oid + "/": "mirror"},
	}}
	if err := ValidateRepository(&group); err != nil {
		t.Fatal(err)
	}
	if sources := MembersForPath(group, oid+"/"); len(sources) != 1 || sources[0] != "mirror" {
		t.Fatal(sources)
	}
	for _, invalid := range []string{oid[:4] + "/", strings.ToUpper(oid) + "/", "objects/", "main/", oid} {
		group.Settings.NamespaceOwners = map[string]string{invalid: "mirror"}
		if err := ValidateRepository(&group); err == nil {
			t.Errorf("accepted owner key %q", invalid)
		}
	}
}

func TestGitLFSZeroLifetimeNeedsVerifiedGeneration(t *testing.T) {
	repo := Repository{Name: "origin", Format: GitLFSFormat, Mode: "proxy", SourceRevision: 5}
	path := GitLFSObjectPath(strings.Repeat("ab", 32))
	r := Retrieval{Repository: repo.Name, Path: path, SourceRevision: 5, Generation: 2, ValidationGeneration: 2, ValidationRoot: path, State: "ready", LastStatus: 200}
	if !r.GitLFSVerifiedObject(repo) {
		t.Fatal("current immutable binding rejected")
	}
	for _, change := range []func(*Retrieval){
		func(r *Retrieval) { r.Generation++ },
		func(r *Retrieval) { r.ValidationRoot = "other" },
		func(r *Retrieval) { r.SourceRevision++ },
		func(r *Retrieval) { r.State = "negative" },
		func(r *Retrieval) { r.State = "failed" },
		func(r *Retrieval) { r.LastStatus = 410 },
	} {
		changed := r
		change(&changed)
		if changed.GitLFSVerifiedObject(repo) {
			t.Fatal("accepted invalid binding", changed)
		}
	}
	repo.Settings.Cache.FreshSeconds = 10
	if r.GitLFSVerifiedObject(repo) {
		t.Fatal("bypassed configured refresh interval")
	}
}

func TestGitLFSObjectsAreAddressedByTheirExactDigest(t *testing.T) {
	oid := strings.Repeat("ab", 32)
	if got := GitLFSObjectPath(oid); got != "objects/ab/ab/"+oid {
		t.Fatal(got)
	}
	valid := Artifact{Path: GitLFSObjectPath(oid), Digest: oid, Size: 12, MediaType: GitLFSMedia}
	if got, err := ValidateGitLFSArtifact(valid); err != nil || got != oid {
		t.Fatal("valid object", got, err)
	}
	for _, stored := range []string{"{}", "null", " {} "} {
		a := valid
		a.Metadata = []byte(stored)
		if _, err := ValidateGitLFSArtifact(a); err != nil {
			t.Fatal("stored empty metadata", stored, err)
		}
	}
	other := strings.Repeat("cd", 32)
	for label, change := range map[string]func(*Artifact){
		"path of another object": func(a *Artifact) { a.Path = GitLFSObjectPath(other) },
		"flat path":              func(a *Artifact) { a.Path = "objects/" + oid },
		"uppercase digest":       func(a *Artifact) { a.Digest = strings.ToUpper(oid); a.Path = GitLFSObjectPath(a.Digest) },
		"short digest":           func(a *Artifact) { a.Digest = oid[:63] },
		"media type":             func(a *Artifact) { a.MediaType = "application/zip" },
		"empty object":           func(a *Artifact) { a.Size = 0 },
		"metadata":               func(a *Artifact) { a.Metadata = []byte(`{"oid":"x"}`) },
	} {
		a := valid
		change(&a)
		if _, err := ValidateGitLFSArtifact(a); err != ErrConflict {
			t.Fatal(label, "accepted", err)
		}
	}
	for _, oid := range []string{"", strings.Repeat("g", 64), strings.Repeat("a", 65), strings.Repeat("A", 64)} {
		if ValidGitLFSOID(oid) {
			t.Fatal("accepted object ID", oid)
		}
	}
}
