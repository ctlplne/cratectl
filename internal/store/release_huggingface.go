// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"fmt"
	"strings"

	"ctlplne.dev/cratectl/internal/hfhub"
	"github.com/jackc/pgx/v5"
)

// A Hugging Face release entry is one revision of a hosted model or dataset
// repository: its commit, named as hf/TYPE/NAMESPACE/NAME/commits/ID.json or
// as hf/TYPE/NAMESPACE/NAME/revision/REVISION (a branch, tag or commit ID),
// which resolves to the commit when the release is created. The release
// records the commit and every object it names, one revision per
// repository. Promotion carries the revision, not its branch's history: the
// commit keeps its ID, and so names its parent, but earlier commits are not
// copied (ADR 0178).

// hfReleaseEntry splits a path of a Hub repository into the repository's
// stored prefix, the kind of entry (objects, commits, tags or revision) and
// the rest of the path.
func hfReleaseEntry(p string) (prefix, entry, rest string, ok bool) {
	parts := strings.SplitN(p, "/", 6)
	if len(parts) != 6 || parts[0] != "hf" {
		return "", "", "", false
	}
	kind := map[string]string{"models": "model", "datasets": "dataset"}[parts[1]]
	prefix, ok = HFPrefix(kind, parts[2]+"/"+parts[3])
	return prefix, parts[4], parts[5], ok
}

// hfReleaseRepo names a Hub repository by its stored prefix, such as
// models/acme/tiny.
func hfReleaseRepo(prefix string) string {
	return strings.TrimSuffix(strings.TrimPrefix(prefix, "hf/"), "/")
}

// hfReleasePathInTx resolves a named revision to its commit's path, as a
// reader of the repository would resolve it under current policy. Other
// paths are kept.
func hfReleasePathInTx(ctx context.Context, tx pgx.Tx, r Repository, p string) (string, error) {
	prefix, entry, revision, ok := hfReleaseEntry(p)
	if !ok || entry != "revision" {
		return p, nil
	}
	rev, err := hfRevision(ctx, tx, r, prefix, revision, r.RequireReview)
	if err != nil {
		return "", err
	}
	return HFCommitPath(prefix, rev.ID), nil
}

// hfReleaseCommit reads a named release entry as a Hub commit; any other
// entry of a Hub repository is refused.
func hfReleaseCommit(a Artifact) (string, hfhub.Commit, error) {
	prefix, entry, _, ok := hfReleaseEntry(a.Path)
	if !ok || entry != "commits" {
		return "", hfhub.Commit{}, fmt.Errorf("%w: %s is not a revision; name a Hugging Face revision as hf/TYPE/NAMESPACE/NAME/revision/REVISION or its commit as hf/TYPE/NAMESPACE/NAME/commits/ID.json", ErrConflict, a.Path)
	}
	c, _, err := ValidateHFCommitArtifact(prefix, a)
	if err != nil {
		return "", hfhub.Commit{}, fmt.Errorf("%w: %s is not a Hugging Face commit", ErrConflict, a.Path)
	}
	return prefix, c, nil
}
