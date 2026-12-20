// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"slices"
	"strings"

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

// ErrGitLFSMemberUnavailable reports a proxy member whose remote failed and
// which a group may not pass over, because it would withhold an object on
// arrival or has denied this one (ADR 0228).
var ErrGitLFSMemberUnavailable = errors.New("a Git LFS group member that may not be passed over is unavailable")

// GitLFSGroupSelect checks membership, ownership and object policy together.
// A lower member needs a definite absence at every preceding member. A
// remote deletion and a policy refusal never count as one. A failed lookup
// counts only in a group with git_lfs_failover, for a proxy member the caller
// names as unavailable, its remote having failed during this transfer, that
// holds no copy of the object and would serve any verified object on
// arrival: an object ID names its exact bytes, so another host's copy is the
// same object (ADR 0228).
func (s *Store) GitLFSGroupSelect(ctx context.Context, i Identity, name, oid string, revision int64, admissions []NativeAdmission, unavailable []string) (GitLFSSelection, error) {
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
		selected, err = gitLFSGroupObject(ctx, tx, group, sources, path, admissions, unavailable)
		return err
	})
	return selected, err
}

// gitLFSGroupObject uses the caller's snapshot so a page can apply the same
// selection as a transfer without opening a transaction for every object.
func gitLFSGroupObject(ctx context.Context, tx pgx.Tx, group Repository, sources map[string]Repository, path string, admissions []NativeAdmission, unavailable []string) (GitLFSSelection, error) {
	var selected GitLFSSelection
	oid := path[strings.LastIndexByte(path, '/')+1:]
	if !ValidGitLFSOID(oid) || GitLFSObjectPath(oid) != path {
		return selected, ErrNotFound
	}
	for _, member := range MembersForPath(group, oid+"/") {
		source, ok := sources[member]
		if !ok {
			return GitLFSSelection{}, ErrConflict
		}
		budget := newGraphBudget()
		budget.sqlMetadataBytes = 64
		a, err := readArtifact(ctx, tx, member, path, group.RequireReview || source.RequireReview, budget)
		if err == nil {
			if len(a.Metadata) == 0 {
				return GitLFSSelection{}, ErrMetadataLimit
			}
			if _, err := ValidateGitLFSArtifact(a); err != nil {
				return GitLFSSelection{}, err
			}
			selected = GitLFSSelection{Source: source, Artifact: a}
			if source.Mode == "hosted" {
				return selected, nil
			}
		} else if !errors.Is(err, ErrNotFound) {
			return GitLFSSelection{}, err
		} else if source.Mode == "hosted" {
			continue
		} else if slices.Contains(unavailable, member) {
			if !group.Settings.GitLFSFailover {
				return GitLFSSelection{}, ErrGitLFSMemberUnavailable
			}
			if err := gitLFSPassable(ctx, tx, source, oid); err != nil {
				return GitLFSSelection{}, err
			}
			continue
		}
		state, err := nativeCatalogRetrieval(ctx, tx, member, path)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return GitLFSSelection{}, err
		}
		current := err == nil && state.SourceRevision == source.SourceRevision &&
			(state.Fresh() || nativeGenerationAdmitted(state, admissions, false))
		if selected.Artifact.Digest != "" {
			// A verified copy still requires a ready proxy binding. The
			// normal proxy path renews expired bindings without network I/O.
			selected.Fetch = !(current || state.GitLFSVerifiedObject(source)) || state.State != "ready" || a.SourceRevision != source.SourceRevision
			selected.Generation = state.Generation
			return selected, nil
		}
		if current && state.State == "negative" {
			if state.LastStatus == 410 {
				return GitLFSSelection{}, ErrDeleted
			}
			if state.LastStatus == 404 && state.ValidationRoot == path && state.ValidationGeneration == state.Generation {
				continue
			}
			// A pre-group cache entry cannot distinguish 404 from 410.
			selected = GitLFSSelection{Source: source, Fetch: true, Refresh: true}
			return selected, nil
		}
		selected = GitLFSSelection{Source: source, Fetch: true}
		return selected, nil
	}
	return GitLFSSelection{}, ErrNotFound
}

// gitLFSPassable admits passing over a proxy member whose remote failed. It
// must be one that would serve any verified object on arrival, without
// review or a signature or vulnerability policy that could withhold it, and
// must not have denied this object's bytes, so that failing over never
// releases what the member would have withheld (ADR 0228).
func gitLFSPassable(ctx context.Context, tx pgx.Tx, source Repository, oid string) error {
	if source.Mode != "proxy" || source.RequireReview || source.Settings.SignaturePolicy != nil || source.Settings.VulnerabilityPolicy != nil {
		return ErrGitLFSMemberUnavailable
	}
	var denied bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.content_decisions WHERE repository=$1 AND digest=$2 AND decision<>'allowed')`, source.Name, oid).Scan(&denied); err != nil {
		return err
	}
	if denied {
		return ErrGitLFSMemberUnavailable
	}
	return nil
}

// Search and inspection do not fill or renew proxies. An unresolved member
// hides the path until a transfer establishes the current binding.
func gitLFSGroupReference(ctx context.Context, tx pgx.Tx, group Repository, sources map[string]Repository, path string) (Artifact, error) {
	selected, err := gitLFSGroupObject(ctx, tx, group, sources, path, nil, nil)
	if err != nil {
		return Artifact{}, err
	}
	if selected.Fetch {
		return Artifact{}, ErrNotFound
	}
	return selected.Artifact, nil
}
