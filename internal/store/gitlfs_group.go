// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// GitLFSSelection is either an authorized object or the first proxy whose
// answer is needed. Only grant redemption may perform network I/O.
type GitLFSSelection struct {
	Source     Repository
	Artifact   Artifact
	Fetch      bool
	Refresh    bool
	Generation int64
}

// GitLFSGroupSelect checks membership, ownership and object policy together.
// A lower member needs a definite absence at every preceding member. A
// remote deletion, a policy refusal and a failed lookup never count as one.
func (s *Store) GitLFSGroupSelect(ctx context.Context, i Identity, name, oid string, revision int64, admissions []NativeAdmission) (GitLFSSelection, error) {
	var selected GitLFSSelection
	if !ValidGitLFSOID(oid) {
		return selected, ErrConflict
	}
	path := GitLFSObjectPath(oid)
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		group, sources, err := groupInTx(ctx, tx, i, name, GitLFSFormat, revision, true)
		if err != nil {
			return err
		}
		for _, member := range MembersForPath(group, oid+"/") {
			source, ok := sources[member]
			if !ok {
				return ErrConflict
			}
			budget := newGraphBudget()
			budget.sqlMetadataBytes = 64
			a, err := readArtifact(ctx, tx, member, path, group.RequireReview || source.RequireReview, budget)
			if err == nil {
				if len(a.Metadata) == 0 {
					return ErrMetadataLimit
				}
				if _, err := ValidateGitLFSArtifact(a); err != nil {
					return err
				}
				selected = GitLFSSelection{Source: source, Artifact: a}
				if source.Mode == "hosted" {
					return nil
				}
			} else if !errors.Is(err, ErrNotFound) {
				return err
			} else if source.Mode == "hosted" {
				continue
			}
			state, err := nativeCatalogRetrieval(ctx, tx, member, path)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			current := err == nil && state.SourceRevision == source.SourceRevision &&
				(state.Fresh() || nativeGenerationAdmitted(state, admissions, false))
			if selected.Artifact.Digest != "" {
				// A verified copy still requires a ready proxy binding. The
				// normal proxy path renews expired bindings without network I/O.
				selected.Fetch = !(current || state.GitLFSVerifiedObject(source)) || state.State != "ready" || a.SourceRevision != source.SourceRevision
				selected.Generation = state.Generation
				return nil
			}
			if current && state.State == "negative" {
				if state.LastStatus == 410 {
					return ErrDeleted
				}
				if state.LastStatus == 404 && state.ValidationRoot == path && state.ValidationGeneration == state.Generation {
					continue
				}
				// A pre-group cache entry cannot distinguish 404 from 410.
				selected = GitLFSSelection{Source: source, Fetch: true, Refresh: true}
				return nil
			}
			selected = GitLFSSelection{Source: source, Fetch: true}
			return nil
		}
		return ErrNotFound
	})
	return selected, err
}
