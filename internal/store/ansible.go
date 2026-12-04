// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json/v2"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/galaxy"
	"github.com/jackc/pgx/v5"
)

const AnsibleFormat = "ansible"
const AnsibleCollectionMedia = "application/gzip"
const ansibleMetadataLimit = 32 << 10

// AnsibleCollection is the registry view of one collection artifact: the
// identity and dependencies its MANIFEST.json declares, checked against its
// files without running any content.
type AnsibleCollection struct {
	galaxy.Collection `json:",inline"`
	Validated         bool `json:"validated"`
}

// AnsibleEntry is one current, consumable collection version.
type AnsibleEntry struct {
	Collection AnsibleCollection
	Digest     string
	Size       int64
	Created    time.Time
}

func ValidateAnsibleArtifact(a Artifact) (AnsibleCollection, error) {
	var c AnsibleCollection
	namespace, name, version, ok := galaxy.ParseArtifactPath(a.Path)
	if !ok || a.MediaType != AnsibleCollectionMedia || a.Size < 1 || a.Size > galaxy.MaxArchiveBytes || !uploadDigest.MatchString(a.Digest) ||
		len(a.Metadata) > ansibleMetadataLimit || json.Unmarshal(a.Metadata, &c) != nil || !c.Validated ||
		c.Namespace != namespace || c.Name != name || c.Version != version {
		return AnsibleCollection{}, ErrConflict
	}
	return c, nil
}

// PublishAnsibleCollection commits one inspected collection artifact through
// the mutation journal. A version never changes: identical bytes are accepted
// again and different bytes conflict.
func (s *Store) PublishAnsibleCollection(ctx context.Context, i Identity, repo string, a Artifact) error {
	if _, err := ValidateAnsibleArtifact(a); err != nil {
		return err
	}
	_, err := s.MutateRepository(ctx, i, repo, "", "", "ansible.collection.published", func(tx pgx.Tx) (any, int, error) {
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

// AnsibleCollections lists the current collection versions under a stored
// path prefix that the caller may consume, in one snapshot: denied, deleted
// and unapproved bytes are omitted.
func (s *Store) AnsibleCollections(ctx context.Context, i Identity, repo, prefix string, limit int) ([]AnsibleEntry, error) {
	if limit < 1 || !strings.HasPrefix(prefix, galaxy.Directory) {
		return nil, ErrMetadataLimit
	}
	var entries []AnsibleEntry
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Format != AnsibleFormat || r.Mode != "hosted" {
			return ErrConflict
		}
		entries, err = ansibleCollectionsInTx(ctx, tx, repo, r.RequireReview, prefix, limit)
		return err
	})
	return entries, err
}

// ansibleCollectionsInTx lists one hosted repository's consumable versions
// under a stored path prefix. With review only allowed bytes are listed.
func ansibleCollectionsInTx(ctx context.Context, tx pgx.Tx, repo string, review bool, prefix string, limit int) ([]AnsibleEntry, error) {
	if limit < 1 || !strings.HasPrefix(prefix, galaxy.Directory) {
		return nil, ErrMetadataLimit
	}
	limit = min(limit, 50000)
	rows, err := tx.Query(ctx, `SELECT left(a.path,400),left(a.digest,65),a.size,left(a.media_type,100),a.created_at,
CASE WHEN octet_length(a.metadata::text)<=$6 THEN a.metadata ELSE NULL END
FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
WHERE a.repository=$1 AND a.media_type=$2 AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
 AND starts_with(a.path,$4) ORDER BY a.path COLLATE "C" LIMIT $5`, repo, AnsibleCollectionMedia, review, prefix, limit+1, ansibleMetadataLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var entries []AnsibleEntry
	for count := 0; rows.Next(); count++ {
		if count == limit {
			return nil, ErrMetadataLimit
		}
		var a Artifact
		var created time.Time
		if err := rows.Scan(&a.Path, &a.Digest, &a.Size, &a.MediaType, &created, &a.Metadata); err != nil {
			return nil, err
		}
		c, err := ValidateAnsibleArtifact(a)
		if err != nil {
			return nil, err
		}
		entries = append(entries, AnsibleEntry{Collection: c, Digest: a.Digest, Size: a.Size, Created: created})
	}
	return entries, rows.Err()
}
