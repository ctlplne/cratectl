// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"path"

	"ctlplne.dev/cratectl/internal/store"
)

// resolveGitLFSGroup consults one cold proxy at a time and repeats selection
// after every fill. Never reuse a direct proxy result as group authorization.
// In a group with git_lfs_failover, a proxy whose remote fails is named
// unavailable, and selection passes over it to the next member where the
// store admits that (ADR 0228); otherwise, or when no later member holds the
// object, the remote's failure is the answer.
func (s *Server) resolveGitLFSGroup(ctx context.Context, i store.Identity, group store.Repository, p string) (resolvedArtifact, error) {
	oid := path.Base(p)
	if !store.ValidGitLFSOID(oid) || store.GitLFSObjectPath(oid) != p {
		return resolvedArtifact{}, store.ErrNotFound
	}
	result := resolvedArtifact{groups: []string{group.Name}, groupRevisions: map[string]int64{group.Name: group.SourceRevision}}
	fetched := make(map[string]string)
	var failure error
	for {
		selected, err := s.DB.GitLFSGroupSelect(ctx, i, group.Name, oid, group.SourceRevision, result.admissions, result.gitLFSUnavailable)
		if failure != nil && (errors.Is(err, store.ErrGitLFSMemberUnavailable) || errors.Is(err, store.ErrNotFound)) {
			return resolvedArtifact{}, failure
		}
		if err != nil {
			return resolvedArtifact{}, err
		}
		name := selected.Source.Name
		if !selected.Fetch {
			result.source, result.artifact = selected.Source, selected.Artifact
			if selected.Source.Mode == "proxy" {
				// Hashing may outlast the cache TTL. The final check still
				// requires a ready binding for these exact bytes.
				result.admissions = append(result.admissions, store.NativeAdmission{Repository: name, Path: p, Generation: selected.Generation})
				result.cache = "hit"
				if status := fetched[name]; status != "" {
					result.cache = status
				}
			}
			return result, nil
		}
		// Each member can be filled at most once per transfer. A concurrent
		// change that invalidates that proof requires a new request.
		if _, tried := fetched[name]; tried || len(fetched) >= len(group.Settings.Members) {
			return resolvedArtifact{}, store.ErrSourceChanged
		}
		fill, err := s.resolveProxy(ctx, i, selected.Source, p, selected.Refresh)
		if group.Settings.GitLFSFailover && (errors.Is(err, errUpstream) || errors.Is(err, errUpstreamIntegrity)) {
			if failure == nil {
				failure = err
			}
			fetched[name] = "unavailable"
			result.gitLFSUnavailable = append(result.gitLFSUnavailable, name)
			continue
		}
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return resolvedArtifact{}, err
		}
		fetched[name] = fill.cache
		result.admissions = append(result.admissions, fill.admissions...)
	}
}
