// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/vcs"
	"github.com/jackc/pgx/v5"
)

// VCS repositories (ADR 0152) hold git repositories' release tags and the
// loose objects they reach. A hosted repository takes pushed tags, which
// are immutable; a proxy mirrors an upstream repository's objects on
// demand. Each tag is a reference artifact that lifecycle, policy, search
// and replication act on; objects are content-addressed and shared.
const (
	VCSFormat       = "vcs"
	VCSObjectMedia  = "application/x-git-loose-object"
	VCSRefMedia     = "application/x-git-ref"
	VCSRefsMedia    = "application/vnd.cratectl.git-refs+json"
	vcsMetadataSize = 4 << 10
)

// VCSResource is a stored VCS file's metadata.
type VCSResource struct {
	Kind       string `json:"vcs_kind"`
	Repository string `json:"git_repository"`
	ObjectID   string `json:"object_id"`
	ObjectType string `json:"object_type"`
	Tag        string `json:"tag,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Validated  bool   `json:"vcs_validated"`
}

// VCSTag is one tag of a hosted repository.
type VCSTag struct {
	Tag, ObjectID, ObjectType, Commit string
	Created                           time.Time
}

// VCSMirror carries the other objects a VCS proxy fetched with the one it
// was asked for; they are committed with it.
type VCSMirror struct{ Objects []Artifact }

func vcsKind(kind string) bool {
	return kind == "blob" || kind == "tree" || kind == "commit" || kind == "tag"
}

// ValidateVCSArtifact checks a stored VCS object or tag reference.
func ValidateVCSArtifact(a Artifact) error {
	var m VCSResource
	if !uploadDigest.MatchString(a.Digest) || a.Size < 1 || len(a.Metadata) > vcsMetadataSize || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || !vcs.ValidID(m.ObjectID) {
		return ErrConflict
	}
	name, rest, ok := vcs.Split(a.Path)
	if !ok || m.Repository != name {
		return ErrConflict
	}
	if id, ok := vcs.ObjectID(rest); ok {
		if m.Kind != "object" || m.ObjectID != id || !vcsKind(m.ObjectType) || a.MediaType != VCSObjectMedia || a.Size > vcs.MaxObjectBytes+1<<20 {
			return ErrConflict
		}
		return nil
	}
	if tag, ok := vcs.TagName(rest); ok {
		if m.Kind != "tag" || m.Tag != tag || a.MediaType != VCSRefMedia || a.Size != 41 || !vcs.ValidID(m.Commit) ||
			(m.ObjectType != "commit" && m.ObjectType != "tag") || (m.ObjectType == "commit" && m.Commit != m.ObjectID) {
			return ErrConflict
		}
		return nil
	}
	return ErrConflict
}

// ValidateVCSProxyArtifact checks a VCS proxy's cached file: an upstream
// repository's refs or a mirrored object.
func ValidateVCSProxyArtifact(a Artifact) error {
	_, rest, ok := vcs.Split(a.Path)
	if ok && rest == "info/refs" {
		if !uploadDigest.MatchString(a.Digest) || a.Size < 2 || a.Size > 4<<20 || a.MediaType != VCSRefsMedia {
			return ErrConflict
		}
		return nil
	}
	if _, object := vcs.ObjectID(rest); ok && object {
		return ValidateVCSArtifact(a)
	}
	return ErrConflict
}

// PublishVCS commits one push: the new objects its tags reach and the tags
// themselves, together. Objects already stored are kept as they are; a tag
// already stored with another target is a conflict.
func (s *Store) PublishVCS(ctx context.Context, i Identity, repo, name string, objects, tags []Artifact) error {
	if len(tags) == 0 || len(objects) > vcs.MaxObjects {
		return ErrConflict
	}
	for _, a := range append(append([]Artifact{}, objects...), tags...) {
		if err := ValidateVCSArtifact(a); err != nil || !strings.HasPrefix(a.Path, name+".git/") {
			return ErrConflict
		}
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "vcs.tags.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != VCSFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		paths := make([]string, len(objects))
		for n, o := range objects {
			paths[n] = o.Path
		}
		rows, err := tx.Query(ctx, `SELECT path FROM cratectl.artifacts WHERE repository=$1 AND path=ANY($2)`, repo, paths)
		if err != nil {
			return nil, 0, err
		}
		existing, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, 0, err
		}
		have := map[string]bool{}
		for _, p := range existing {
			have[p] = true
		}
		insert := []Artifact{}
		for _, o := range objects {
			if !have[o.Path] {
				insert = append(insert, o)
			}
		}
		names := []string{}
		for _, t := range tags {
			_, rest, _ := vcs.Split(t.Path)
			tag, _ := vcs.TagName(rest)
			names = append(names, tag)
		}
		if err := InsertArtifacts(ctx, tx, i, repo, append(insert, tags...)); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "git_repository": name, "tags": names, "objects": len(insert)}, 201, nil
	})
	return err
}

// VCSTags lists a hosted repository's tags. With consumable, only tags
// that are not deleted, denied or awaiting review are listed.
func (s *Store) VCSTags(ctx context.Context, i Identity, repo, name string, consumable bool) ([]VCSTag, error) {
	out := []VCSTag{}
	if !vcs.ValidName(name) {
		return nil, ErrNotFound
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != VCSFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT path,metadata,created_at FROM cratectl.artifacts WHERE repository=$1 AND starts_with(path,$2) AND media_type=$3 ORDER BY path LIMIT $4`, repo, name+".git/refs/tags/", VCSRefMedia, vcs.MaxRefs+1)
		if err != nil {
			return err
		}
		type row struct {
			path     string
			metadata []byte
			created  time.Time
		}
		found, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var v row
			return v, r.Scan(&v.path, &v.metadata, &v.created)
		})
		if err != nil {
			return err
		}
		if len(found) > vcs.MaxRefs {
			return ErrMetadataLimit
		}
		for _, f := range found {
			metadata := f.metadata
			if consumable {
				budget := repositoryReadBudget(r)
				budget.sqlMetadataBytes = vcsMetadataSize
				a, err := readArtifact(ctx, tx, repo, f.path, r.RequireReview, budget)
				if err != nil {
					// Deleted, denied or unreviewed tags are not offered.
					if errors.Is(err, ErrNotFound) || errors.Is(err, ErrDeleted) || errors.Is(err, ErrDenied) {
						continue
					}
					return err
				}
				if ValidateVCSArtifact(a) != nil {
					continue
				}
				metadata = a.Metadata
			}
			var m VCSResource
			if json.Unmarshal(metadata, &m) != nil || m.Kind != "tag" || m.Repository != name {
				continue
			}
			out = append(out, VCSTag{Tag: m.Tag, ObjectID: m.ObjectID, ObjectType: m.ObjectType, Commit: m.Commit, Created: f.created})
		}
		return nil
	})
	sort.Slice(out, func(a, b int) bool { return out[a].Tag < out[b].Tag })
	return out, err
}

// VCSObjectKinds reports which of ids a repository holds, undeleted, and
// their kinds.
func (s *Store) VCSObjectKinds(ctx context.Context, i Identity, repo, name string, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ids) > 2*vcs.MaxObjects {
		return nil, ErrMetadataLimit
	}
	paths := make([]string, 0, len(ids))
	for _, id := range ids {
		if vcs.ValidID(id) {
			paths = append(paths, vcs.ObjectPath(name, id))
		}
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != VCSFormat {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT a.metadata->>'object_id',a.metadata->>'object_type' FROM cratectl.artifacts a WHERE a.repository=$1 AND a.path=ANY($2) AND a.media_type=$3
 AND NOT EXISTS(SELECT 1 FROM cratectl.artifact_lifecycle l WHERE l.repository=a.repository AND l.path=a.path AND l.deleted)`, repo, paths, VCSObjectMedia)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, kind *string
			if err := rows.Scan(&id, &kind); err != nil {
				return err
			}
			if id != nil && kind != nil && vcsKind(*kind) {
				out[*id] = *kind
			}
		}
		return rows.Err()
	})
	return out, err
}

// completeVCSMirror stores the other objects a proxy fill fetched, each
// with a ready retrieval record bound to the fill that admitted it. A
// record another fill already holds is left to that fill.
func completeVCSMirror(ctx context.Context, tx pgx.Tx, i Identity, repo Repository, lease Retrieval, result RetrievalResult, sequence int64) error {
	mirror := result.VCS
	name, _, ok := vcs.Split(lease.Path)
	if repo.Format != VCSFormat || !ok || len(mirror.Objects) > vcs.MaxObjects {
		return ErrConflict
	}
	inserted := []Artifact{}
	for _, a := range mirror.Objects {
		if ValidateVCSProxyArtifact(a) != nil || !strings.HasPrefix(a.Path, name+".git/objects/") || a.Path == lease.Path {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `INSERT INTO cratectl.artifacts(tenant,repository,path,digest,size,media_type,metadata,source_revision) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
			i.Tenant, repo.Name, a.Path, a.Digest, a.Size, a.MediaType, a.Metadata, lease.SourceRevision)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			inserted = append(inserted, a)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO cratectl.retrievals(tenant,repository,path,generation,lease_token,lease_until,state,fresh_until,stale_until,etag,modified,last_status,last_error,source_fresh_seconds,source_stale_seconds,changed_at,validation_root,validation_generation,change_sequence,source_revision)
 VALUES($1,$2,$3,1,'','epoch','ready',clock_timestamp()+make_interval(secs=>$4),clock_timestamp()+make_interval(secs=>($4+$5)),'','',200,'',$4,$5,clock_timestamp(),$6,$7,$8,$9) ON CONFLICT(tenant,repository,path) DO NOTHING`,
			i.Tenant, repo.Name, a.Path, result.FreshSeconds, result.StaleSeconds, lease.Path, lease.Generation, sequence, lease.SourceRevision); err != nil {
			return err
		}
	}
	return enqueueIntegrity(ctx, tx, i, repo.Name, inserted)
}
