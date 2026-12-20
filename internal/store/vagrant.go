// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"

	"ctlplne.dev/cratectl/internal/vagrant"
	"github.com/jackc/pgx/v5"
)

// Hosted and group Vagrant box repositories (ADR 0129) store box files at
// ORG/BOX/VERSION/PROVIDER.box and serve each ORG/BOX catalog from current
// references.
const (
	VagrantFormat = "vagrant"
	VagrantMedia  = "application/vnd.vagrant.box"
)

// VagrantBox is a stored box file's metadata.
type VagrantBox struct {
	Provider  string `json:"provider"`
	Validated bool   `json:"vagrant_validated"`
}

// ValidateVagrantArtifact checks a stored box reference.
func ValidateVagrantArtifact(a Artifact) error {
	c, ok := vagrant.ParsePath(a.Path)
	var m VagrantBox
	if !ok || a.MediaType != VagrantMedia || a.Size < 1 || a.Size > vagrant.MaxBoxBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > 1024 || json.Unmarshal(a.Metadata, &m) != nil || !m.Validated || m.Provider != c.Provider {
		return ErrConflict
	}
	return nil
}

// PublishVagrant commits one immutable box file to a hosted repository.
func (s *Store) PublishVagrant(ctx context.Context, i Identity, repo string, a Artifact) error {
	if err := ValidateVagrantArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "vagrant.box.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != VagrantFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// VagrantFiles lists ORG/BOX's consumable box files in a hosted repository
// or, member by member, a group.
func (s *Store) VagrantFiles(ctx context.Context, i Identity, repo, org, box string, groupRevision int64, limit int) ([]vagrant.File, error) {
	out := []vagrant.File{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != VagrantFormat {
			return ErrConflict
		}
		sources, reviews := []string{r.Name}, []bool{r.RequireReview}
		if r.Mode == "group" {
			g, members, err := hostedGroupInTx(ctx, tx, i, repo, VagrantFormat, groupRevision)
			if err != nil {
				return err
			}
			sources, reviews = g.Settings.Members, nil
			for _, m := range g.Settings.Members {
				reviews = append(reviews, g.RequireReview || members[m].RequireReview)
			}
		} else if r.Mode != "hosted" {
			return ErrConflict
		}
		for n, source := range sources {
			// A box file an earlier member holds, in any state, is that
			// member's: a lower member never lists its own copy of it.
			rows, err := tx.Query(ctx, `SELECT a.path,a.digest,a.size,a.media_type,a.metadata FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.media_type=$2 AND starts_with(a.path,$5) AND NOT COALESCE(nl.deleted,false) AND octet_length(a.metadata::text)<=1024
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')`+heldByEarlierMember(6)+` ORDER BY a.path COLLATE "C" LIMIT $4`,
				source, VagrantMedia, reviews[n], limit+1, org+"/"+box+"/", sources[:n])
			if err != nil {
				return err
			}
			for rows.Next() {
				var a Artifact
				if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Metadata); err != nil {
					rows.Close()
					return err
				}
				if err := ValidateVagrantArtifact(a); err != nil {
					rows.Close()
					return err
				}
				c, _ := vagrant.ParsePath(a.Path)
				if len(out) >= limit {
					rows.Close()
					return ErrMetadataLimit
				}
				out = append(out, vagrant.File{Coordinate: c, SHA256: a.Digest})
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// VagrantGroupBox reads a box file from the first group member holding it;
// a withheld copy there fails closed.
func (s *Store) VagrantGroupBox(ctx context.Context, i Identity, group, path string, groupRevision int64) (Artifact, Repository, error) {
	return s.groupMemberArtifact(ctx, i, group, VagrantFormat, path, groupRevision, 1024, ValidateVagrantArtifact)
}
