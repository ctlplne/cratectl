// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"time"

	"ctlplne.dev/cratectl/internal/galaxy"
	"github.com/jackc/pgx/v5"
)

// AnsibleRole is the registry view of one hosted role version, checked as an
// installable archive without running it.
type AnsibleRole struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Validated bool   `json:"validated"`
}

// AnsibleRoleEntry is one consumable role version.
type AnsibleRoleEntry struct {
	Role    AnsibleRole
	Digest  string
	Size    int64
	Created time.Time
}

// ValidateAnsibleRoleArtifact accepts a stored role archive.
func ValidateAnsibleRoleArtifact(a Artifact) (AnsibleRole, error) {
	var role AnsibleRole
	namespace, name, version, ok := galaxy.ParseRolePath(a.Path)
	if !ok || a.MediaType != AnsibleCollectionMedia || a.Size < 1 || a.Size > galaxy.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > 1024 || json.Unmarshal(a.Metadata, &role) != nil || !role.Validated ||
		role.Namespace != namespace || role.Name != name || role.Version != version {
		return AnsibleRole{}, ErrConflict
	}
	return role, nil
}

// PublishAnsibleRole commits one inspected role archive through the mutation
// journal. A version never changes: identical bytes are accepted again and
// different bytes conflict.
func (s *Store) PublishAnsibleRole(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateAnsibleRoleArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "ansible.role.published", func(tx pgx.Tx) (any, int, error) {
		r, err := repositoryInTx(ctx, tx, i, repo, "write")
		if err != nil {
			return nil, 0, err
		}
		if r.Format != AnsibleFormat || r.Mode != "hosted" {
			return nil, 0, ErrConflict
		}
		if err := InsertArtifacts(ctx, tx, i, repo, []Artifact{a}); err != nil {
			return nil, 0, err
		}
		return map[string]any{"repository": repo, "path": a.Path, "digest": a.Digest, "size": a.Size}, 201, nil
	})
	return err
}

// AnsibleRoleVersions lists one role's consumable versions in one snapshot;
// denied, deleted and unapproved archives are omitted.
func (s *Store) AnsibleRoleVersions(ctx context.Context, i Identity, repo, namespace, name string, limit int) ([]AnsibleRoleEntry, error) {
	if limit < 1 || !galaxy.ValidName(namespace) || !galaxy.ValidRoleName(name) {
		return nil, ErrNotFound
	}
	limit = min(limit, 10000)
	var entries []AnsibleRoleEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != AnsibleFormat || r.Mode != "hosted" {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=1024 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, AnsibleCollectionMedia, r.RequireReview,
			galaxy.RoleDirectory+namespace+"/"+name+"/", limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for count := 0; rows.Next(); count++ {
			if count == limit {
				return ErrMetadataLimit
			}
			var a Artifact
			var created time.Time
			if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
				return err
			}
			role, err := ValidateAnsibleRoleArtifact(a)
			if err != nil {
				return err
			}
			entries = append(entries, AnsibleRoleEntry{Role: role, Digest: a.Digest, Size: a.Size, Created: created})
		}
		return rows.Err()
	})
	return entries, err
}
