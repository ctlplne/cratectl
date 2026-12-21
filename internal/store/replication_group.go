// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/conanpkg"
	"ctlplne.dev/cratectl/internal/galaxy"
	"ctlplne.dev/cratectl/internal/pubpkg"
	"ctlplne.dev/cratectl/internal/rubygem"
	"ctlplne.dev/cratectl/internal/swiftpkg"
	"github.com/jackc/pgx/v5"
)

// groupArchives bounds a group feed to the file types and directory
// served from its hosted members (ADR 0202).
var groupArchives = map[string]struct {
	directory string
	media     []string
}{
	PubFormat:      {pubpkg.ArchiveDirectory, []string{PubArchiveMedia}},
	AnsibleFormat:  {galaxy.Directory, []string{AnsibleCollectionMedia}},
	SwiftFormat:    {swiftpkg.ArchiveDirectory, []string{SwiftMedia}},
	RubyGemsFormat: {rubygem.GemDirectory, []string{RubyGemsMedia}},
	ConanFormat:    {conanpkg.Directory, conanMediaTypes},
}

// groupArchiveKey is the ownership key of an archive path in a group of the
// format: every archive of one package shares it. A RubyGems file name does
// not settle its gem name, so each RubyGems archive is its own key.
func groupArchiveKey(format, path string) (string, bool) {
	switch format {
	case ConanFormat:
		l, ok := conanpkg.ParsePath(path)
		return ConanGroupKey(l.Reference.Name), ok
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

// groupArchiveOwner selects the explicit namespace owner or the first
// hosted member retaining the package, using the format's native rules.
func groupArchiveOwner(ctx context.Context, tx pgx.Tx, i Identity, group Repository, sources map[string]Repository, path string) (string, error) {
	switch group.Format {
	case ConanFormat:
		if l, ok := conanpkg.ParsePath(path); ok {
			return conanGroupOwner(ctx, tx, i, group, sources, l.Reference.Name)
		}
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
 WHERE a.repository=m.name AND starts_with(a.path,$5) AND a.media_type=ANY($6) AND a.path COLLATE "C" > $2 COLLATE "C"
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

// groupFeed lists one page of a group's replication
// feed (ADR 0202): its hosted members' files in path order, each listed
// only from the member that owns its package, under the group's and that
// member's review, decisions and lifecycle. A file a member holds of a
// package another member owns is never listed, so a replica receives exactly
// the bytes the group serves. Proxy members' caches replicate from the
// proxies themselves (ADR 0197).
func groupFeed(ctx context.Context, tx pgx.Tx, i Identity, group Repository, after string, limit int) ([]ReplicationEntry, bool, error) {
	archives := groupArchives[group.Format]
	if len(archives.media) == 0 || len(group.Settings.Members) < 1 || len(group.Settings.Members) > 32 {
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
	out := []ReplicationEntry{}
	// Validate each owner's selected Conan revisions together, including
	// dependencies outside this page. Never advertise files of a revision
	// that the native API would withhold.
	conan := map[string][]int{}
	finish := func(more bool) ([]ReplicationEntry, bool, error) {
		for owner, positions := range conan {
			paths := make([]string, len(positions))
			for n, pos := range positions {
				paths[n] = out[pos].Path
			}
			visible, err := conanGroupPage(ctx, tx, owner, group.RequireReview || sources[owner].RequireReview, paths)
			if err != nil {
				return nil, false, err
			}
			for _, pos := range positions {
				e := &out[pos]
				if visible[e.Path] != e.Digest {
					*e = ReplicationEntry{Path: e.Path, Origin: e.Origin, State: "withdrawn", Reason: "policy"}
				}
			}
		}
		return out, more, nil
	}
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
		// Batches containing only shadowed paths must not grow the
		// ownership cache without bound.
		owners := map[string]string{}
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
				return finish(true)
			}
			e := ReplicationEntry{Path: row.path, Digest: row.digest, Size: row.size, MediaType: row.mediaType, Metadata: row.metadata}
			if json.Unmarshal(row.origin, &e.Origin) != nil || len(e.Origin) > ReplicationOriginHops {
				return nil, false, ErrConflict
			}
			if err := settleReplicationEntry(&e, row.created, row.decision, row.deleted, group.RequireReview || sources[owner].RequireReview, nil); err != nil {
				return nil, false, err
			}
			if group.Format == ConanFormat && e.State == "present" {
				conan[owner] = append(conan[owner], len(out))
			}
			out = append(out, e)
		}
		if !full {
			return finish(false)
		}
	}
}

// GroupReplicaArtifact reads one file of a group by
// its hosted path, for a replica's fetch (ADR 0202): from the hosted member
// that owns its package, under the group's and that member's current review
// and policy, at the group's revision.
func (s *Store) GroupReplicaArtifact(ctx context.Context, i Identity, group Repository, path string) (Artifact, Repository, error) {
	if group.Mode != "group" || len(groupArchives[group.Format].media) == 0 {
		return Artifact{}, Repository{}, ErrConflict
	}
	if group.Format == ConanFormat {
		return s.ConanGroupArtifact(ctx, i, group.Name, path, group.SourceRevision)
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
