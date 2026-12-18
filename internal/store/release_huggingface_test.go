// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"errors"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/hfhub"
)

// A Hugging Face release entry names a revision or its commit; objects,
// tags and paths of other repositories are not revisions.
func TestHFReleaseEntriesNameRevisionsAndCommits(t *testing.T) {
	prefix, entry, rest, ok := hfReleaseEntry("hf/models/acme/tiny/revision/main")
	if !ok || prefix != "hf/models/acme/tiny/" || entry != "revision" || rest != "main" {
		t.Fatal("revision path", prefix, entry, rest, ok)
	}
	if prefix, entry, _, ok := hfReleaseEntry("hf/datasets/acme/corpus/commits/" + strings.Repeat("a", 40) + ".json"); !ok || entry != "commits" || hfReleaseRepo(prefix) != "datasets/acme/corpus" {
		t.Fatal("dataset commit path", prefix, entry, ok)
	}
	for _, p := range []string{"hf/models/acme", "hf/spaces/acme/tiny/revision/main", "hf/models/acme/..x/revision/main", "pypi/models/acme/tiny/revision/main"} {
		if _, _, _, ok := hfReleaseEntry(p); ok {
			t.Fatal("accepted", p)
		}
	}
	data, id, err := hfhub.Encode(hfhub.Commit{Format: 1, Type: "model", Repo: "acme/tiny", Branch: "main", Author: "builder", Summary: "first", Created: "2026-12-18T00:00:00Z",
		Files: []hfhub.File{{Path: "config.json", SHA256: strings.Repeat("b", 64), Size: 2, BlobID: strings.Repeat("c", 40)}}})
	if err != nil {
		t.Fatal(err)
	}
	commit := Artifact{Path: HFCommitPath("hf/models/acme/tiny/", id), Digest: crypt.Digest(data), Size: int64(len(data)), MediaType: HFCommitMedia, Metadata: data}
	prefix, c, err := hfReleaseCommit(commit)
	if err != nil || prefix != "hf/models/acme/tiny/" || len(c.Files) != 1 || c.Files[0].SHA256 != strings.Repeat("b", 64) {
		t.Fatal("commit", prefix, c, err)
	}
	for _, a := range []Artifact{
		{Path: HFObjectPath("hf/models/acme/tiny/", strings.Repeat("b", 64)), Digest: strings.Repeat("b", 64), Size: 2, MediaType: HFObjectMedia},
		{Path: HFTagPath("hf/models/acme/tiny/", "v1"), MediaType: HFTagMedia},
	} {
		if _, _, err := hfReleaseCommit(a); !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), "is not a revision") {
			t.Fatal("accepted a non-revision entry", a.Path, err)
		}
	}
	// A commit stored under another repository's path is refused.
	moved := commit
	moved.Path = HFCommitPath("hf/models/acme/other/", id)
	if _, _, err := hfReleaseCommit(moved); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted a commit under another repository", err)
	}
}
