// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/vcs"
)

// maxClosureBytes bounds the stored bytes one VCS tag's closure may read.
const maxClosureBytes = 1 << 30

// releaseVCSClosures derives the closure of each VCS tag a release request
// names: every object the tag reaches, up to its whole history, read as the
// caller under current policy and checked against its git name (ADR 0183).
// CreateRelease checks the objects again in its transaction and records
// them with the release.
func (s *Server) releaseVCSClosures(ctx context.Context, i store.Identity, requested []store.ReleaseArtifact) ([]store.ReleaseArtifact, error) {
	out := slices.Clone(requested)
	for n, a := range out {
		name, rest, ok := vcs.Split(a.Path)
		if !ok {
			continue
		}
		if _, isTag := vcs.TagName(rest); !isTag {
			continue
		}
		repo, err := s.DB.Repository(ctx, i, a.Repository)
		if err != nil || repo.Format != store.VCSFormat {
			continue
		}
		// CreateRelease reports a tag the caller cannot read.
		tag, err := s.DB.Artifact(ctx, i, a.Repository, a.Path)
		var m store.VCSResource
		if err != nil || json.Unmarshal(tag.Metadata, &m) != nil || !vcs.ValidID(m.ObjectID) {
			continue
		}
		if out[n].ClosureObjects, err = s.vcsClosure(ctx, i, a.Repository, name, m.ObjectID, m.ObjectType); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// vcsClosure walks from a stored object through every object it reaches,
// a batch at a time. Each object must be consumable, match its name and
// have the kind its reference requires. The walk is bounded like a push.
func (s *Server) vcsClosure(ctx context.Context, i store.Identity, repo, name, tip, kind string) ([]store.ReleaseArtifact, error) {
	type pending struct{ id, kind string }
	frontier := []pending{{tip, kind}}
	seen := map[string]bool{tip: true}
	out := []store.ReleaseArtifact{}
	var total int64
	for len(frontier) > 0 {
		batch := frontier[:min(len(frontier), 4096)]
		frontier = frontier[len(batch):]
		ids := make([]string, len(batch))
		for n, p := range batch {
			ids[n] = p.id
		}
		stored, err := s.DB.VCSObjects(ctx, i, repo, name, ids)
		if err != nil {
			return nil, err
		}
		for _, p := range batch {
			a, ok := stored[p.id]
			if !ok {
				return nil, fmt.Errorf("%w: object %s, which the tag reaches, is missing or not consumable", store.ErrConflict, p.id)
			}
			if total += a.Size; total > maxClosureBytes {
				return nil, fmt.Errorf("%w: the tag's objects exceed %d bytes", store.ErrConflict, maxClosureBytes)
			}
			raw, err := s.readArtifactBytes(ctx, i, a, vcs.MaxObjectBytes+1<<20)
			if err != nil {
				return nil, err
			}
			got, err := vcs.Check(p.id, raw)
			if err != nil || (p.kind != "" && got != p.kind) {
				return nil, fmt.Errorf("%w: object %s does not match its name or reference", store.ErrConflict, p.id)
			}
			_, content, err := vcs.Decode(raw)
			if err != nil {
				return nil, err
			}
			links, err := vcs.Links(got, content)
			if err != nil {
				return nil, fmt.Errorf("%w: object %s is malformed", store.ErrConflict, p.id)
			}
			for _, l := range links {
				if seen[l.ID] {
					continue
				}
				if len(seen) >= store.MaxReleaseClosureObjects {
					return nil, fmt.Errorf("%w: the tag reaches more than %d objects", store.ErrConflict, store.MaxReleaseClosureObjects)
				}
				seen[l.ID] = true
				frontier = append(frontier, pending{l.ID, l.Kind})
			}
			out = append(out, store.ReleaseArtifact{Repository: repo, Path: a.Path, Digest: a.Digest, Size: a.Size})
		}
	}
	return out, nil
}
