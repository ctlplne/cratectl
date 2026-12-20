// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"github.com/jackc/pgx/v5"
)

// groupArchives names, for each format whose groups are replication sources
// (ADR 0202), the directory and media type of the release archives its hosted
// members hold: the only files a group serves from a member.
var groupArchives = map[string]struct{ directory, media string }{
	PubFormat:      {pubpkg.ArchiveDirectory, PubArchiveMedia},
	AnsibleFormat:  {galaxy.Directory, AnsibleCollectionMedia},
	SwiftFormat:    {swiftpkg.ArchiveDirectory, SwiftMedia},
	RubyGemsFormat: {rubygem.GemDirectory, RubyGemsMedia},
}

// groupArchiveKey is the ownership key of an archive path in a group of the
// format: every archive of one package shares it. A RubyGems file name does
// not settle its gem name, so each RubyGems archive is its own key.
func groupArchiveKey(format, path string) (string, bool) {
	switch format {
	case RubyGemsFormat:
		_, ok := strings.CutPrefix(path, rubygem.GemDirectory)
		return path, ok
	case PubFormat:
		name, _, ok := pubpkg.ParseArchivePath(path)
		return name + "/", ok
	case AnsibleFormat:
		namespace, name, _, ok := galaxy.ParseArtifactPath(path)
		return AnsibleGroupKey(namespace, name), ok
	case SwiftFormat:
		id, _, ok := swiftpkg.ParseArchivePath(path)
		return SwiftGroupKey(id), ok
	}
	return "", false
}

// groupArchiveOwner returns the hosted member that owns the package of an
// archive path in a Pub, Ansible, Swift or RubyGems group, by the group's own
// rules: an explicit namespace owner, or else the first hosted member
// retaining any release of the package.
func groupArchiveOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, path string) (string, error) {
	switch group.Format {
	case PubFormat:
		if name, _, ok := pubpkg.ParseArchivePath(path); ok {
			return pubGroupOwner(ctx, tx, i, group, sources, name)
		}
	case AnsibleFormat:
		if namespace, name, _, ok := galaxy.ParseArtifactPath(path); ok {
			return ansibleGroupOwner(ctx, tx, i, group, sources, namespace, name)
		}
	case SwiftFormat:
		if id, _, ok := swiftpkg.ParseArchivePath(path); ok {
			return swiftGroupOwner(ctx, tx, i, group, sources, id)
		}
	case RubyGemsFormat:
		return rubyGemsArchiveOwner(ctx, tx, i, group, sources, path)
	}
	return "", ErrNotFound
}

// groupFeedQuery reads, after a path, the next archives of a group's hosted
// members in path order, then member order: each member's first rows by its
// own path index, merged.
const groupFeedQuery = `SELECT x.member,x.path,x.digest,x.size,x.media_type,x.metadata,x.created_at,x.decision,x.deleted,x.origin
FROM unnest($1::text[]) WITH ORDINALITY m(name,ord) CROSS JOIN LATERAL (
 SELECT a.repository AS member,left(a.path,2049) AS path,left(a.digest,65) AS digest,a.size AS size,left(a.media_type,257) AS media_type,
  CASE WHEN octet_length(a.metadata::text)<=$4 THEN a.metadata ELSE NULL END AS metadata,a.created_at AS created_at,
  COALESCE(d.decision,a.decision) AS decision,COALESCE(nl.deleted,false) AS deleted,COALESCE(e.origin,'[]'::jsonb) AS origin
 FROM cratectl.artifacts a ` + decisionJoin + nativeLifecycleJoin + `
 LEFT JOIN cratectl.replication_entries e ON (e.tenant,e.repository,e.path)=(a.tenant,a.repository,a.path)
 WHERE a.repository=m.name AND starts_with(a.path,$5) AND a.media_type=$6 AND a.path COLLATE "C" > $2 COLLATE "C"
 ORDER BY a.path COLLATE "C" LIMIT $3) x
ORDER BY x.path COLLATE "C", m.ord LIMIT $3`

type groupFeedRow struct {
	member, path, digest, mediaType, decision string
	size                                      int64
	metadata                                  json.RawMessage
	created                                   time.Time
	deleted                                   bool
	origin                                    []byte
}

// groupFeed lists one page of a Pub, Ansible, Swift or RubyGems group's replication
// feed (ADR 0202): its hosted members' archives in path order, each listed
// only from the member that owns its package, under the group's and that
// member's review, decisions and lifecycle. An archive a member holds of a
// package another member owns is never listed, so a replica receives exactly
// the bytes the group serves. Proxy members' caches replicate from the
// proxies themselves (ADR 0197).
func groupFeed(ctx context.Context, tx pgx.Tx, i Identity, group Repository, after string, limit int) ([]ReplicationEntry, bool, error) {
	archives := groupArchives[group.Format]
	if archives.media == "" || len(group.Settings.Members) < 1 || len(group.Settings.Members) > 32 {
		return nil, false, ErrConflict
	}
	sources := make(map[string]Repository, len(group.Settings.Members))
	var hosted []string
	for _, name := range group.Settings.Members {
		source, err := repositoryInTx(ctx, tx, i, name, "read")
		if err != nil {
			return nil, false, err
		}
		if source.Format != group.Format || source.Mode != "hosted" && source.Mode != "proxy" {
			return nil, false, ErrConflict
		}
		sources[name] = source
		if source.Mode == "hosted" {
			hosted = append(hosted, name)
		}
	}
	// A path appears at most once in each hosted member, so a batch larger
	// than the members always ends past at least one whole path.
	batch := limit + 1 + len(hosted)
	owners := map[string]string{}
	out := []ReplicationEntry{}
	cursor := after
	for {
		rows, err := tx.Query(ctx, groupFeedQuery, hosted, cursor, batch, replicationMetadataLimit, archives.directory, archives.media)
		if err != nil {
			return nil, false, err
		}
		var page []groupFeedRow
		for rows.Next() {
			var row groupFeedRow
			if err := rows.Scan(&row.member, &row.path, &row.digest, &row.size, &row.mediaType, &row.metadata, &row.created, &row.decision, &row.deleted, &row.origin); err != nil {
				rows.Close()
				return nil, false, err
			}
			page = append(page, row)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, false, err
		}
		full := len(page) == batch
		if full {
			// The last path may continue in members this batch did not
			// reach: read it whole with the next batch.
			last := page[len(page)-1].path
			for len(page) > 0 && page[len(page)-1].path == last {
				page = page[:len(page)-1]
			}
			if len(page) == 0 {
				return nil, false, ErrConflict
			}
		}
		for _, row := range page {
			cursor = row.path
			key, ok := groupArchiveKey(group.Format, row.path)
			if !ok {
				continue
			}
			owner, known := owners[key]
			if !known {
				if owner, err = groupArchiveOwner(ctx, tx, i, group, sources, row.path); errors.Is(err, ErrNotFound) {
					owner, err = "", nil
				}
				if err != nil {
					return nil, false, err
				}
				owners[key] = owner
			}
			if row.member != owner {
				continue
			}
			if len(out) == limit {
				return out, true, nil
			}
			e := ReplicationEntry{Path: row.path, Digest: row.digest, Size: row.size, MediaType: row.mediaType, Metadata: row.metadata}
			if json.Unmarshal(row.origin, &e.Origin) != nil || len(e.Origin) > ReplicationOriginHops {
				return nil, false, ErrConflict
			}
			if err := settleReplicationEntry(&e, row.created, row.decision, row.deleted, group.RequireReview || sources[owner].RequireReview, nil); err != nil {
				return nil, false, err
			}
			out = append(out, e)
		}
		if !full {
			return out, false, nil
		}
	}
}

// GroupReplicaArtifact reads one archive of a Pub, Ansible, Swift or RubyGems group by
// its hosted path, for a replica's fetch (ADR 0202): from the hosted member
// that owns its package, under the group's and that member's current review
// and policy, at the group's revision.
func (s *Store) GroupReplicaArtifact(ctx context.Context, i Identity, group Repository, path string) (Artifact, Repository, error) {
	if group.Mode != "group" || groupArchives[group.Format].media == "" {
		return Artifact{}, Repository{}, ErrConflict
	}
	var file Artifact
	var selected Repository
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		current, sources, err := groupInTx(ctx, tx, i, group.Name, group.Format, group.SourceRevision, true)
		if err != nil {
			return err
		}
		owner, err := groupArchiveOwner(ctx, tx, i, current, sources, path)
		if err != nil {
			return err
		}
		selected = sources[owner]
		budget := repositoryReadBudget(selected)
		switch current.Format {
		case PubFormat:
			budget.sqlMetadataBytes = pubMetadataLimit
		case AnsibleFormat:
			budget.sqlMetadataBytes = ansibleMetadataLimit
		case SwiftFormat:
			budget.sqlMetadataBytes = swiftMetadataLimit
		case RubyGemsFormat:
			budget.sqlMetadataBytes = rubyGemsMetadataLimit
		}
		file, err = readArtifact(ctx, tx, owner, path, current.RequireReview || selected.RequireReview, budget)
		if err != nil {
			return err
		}
		switch current.Format {
		case PubFormat:
			_, err = ValidatePubArtifact(file)
		case AnsibleFormat:
			_, err = ValidateAnsibleArtifact(file)
		case SwiftFormat:
			_, err = ValidateSwiftArtifact(file)
		case RubyGemsFormat:
			_, err = ValidateRubyGemArtifact(file)
		}
		return err
	})
	return file, selected, err
}
