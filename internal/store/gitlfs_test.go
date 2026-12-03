// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strings"
	"testing"
)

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
