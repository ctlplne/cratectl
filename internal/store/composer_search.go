// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/composer"
	"github.com/jackc/pgx/v5"
)

type ComposerSearchHit struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// ComposerSearch returns one visible reference per package. The newest
// matching retained version supplies the description for text search.
func (s *Store) ComposerSearch(ctx context.Context, i Identity, endpoint Repository, query, pattern string, budget int, byteLimit int64) ([]ComposerSearchHit, error) {
	terms := strings.Fields(strings.ToLower(query))
	if len(query) > 256 || len(terms) > 16 || len(pattern) > 512 || (len(terms) == 0) == (pattern == "") ||
		budget < 1 || byteLimit < 1 {
		return nil, ErrMetadataLimit
	}
	budget = min(budget, 10000)
	byteLimit = min(byteLimit, 8<<20)
	repo := endpoint.Name
	hits := []ComposerSearchHit{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.SourceRevision != endpoint.SourceRevision || r.Mode != endpoint.Mode {
			return ErrSourceChanged
		}
		if r.Format == "composer" && (r.Mode == "proxy" || r.Mode == "group") {
			hits, err = composerCachedDiscovery(ctx, tx, i, r, terms, pattern, budget, byteLimit)
			return err
		}
		if r.Format != "composer" || r.Mode != "hosted" {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `WITH visible AS (
 SELECT left(a.path,261) AS path, left(a.metadata#>>'{package,name}',215) AS name,
 left(a.metadata#>>'{package,version}',37) AS version,
 COALESCE(left(a.metadata#>>'{package,description}',513),'') AS description, a.created_at
 FROM cratectl.artifacts a `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.repository=$1 AND a.media_type=$2 AND starts_with(a.path,'dist/')
 AND a.metadata->>'archive_validated'='true' AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT $3::boolean OR COALESCE(d.decision,a.decision)='allowed')
), matched AS (
 SELECT DISTINCT ON (name COLLATE "C") path,name,version,description FROM visible
 WHERE ($4<>'' AND name COLLATE "C" LIKE $4)
    OR ($4='' AND NOT EXISTS (SELECT 1 FROM unnest($5::text[]) AS term
       WHERE strpos(lower((name||' '||description) COLLATE "C"),term)=0))
 ORDER BY name COLLATE "C",created_at DESC,path COLLATE "C"
)
SELECT path,name,version,description FROM matched ORDER BY name COLLATE "C" LIMIT $6`,
			repo, ComposerMedia, r.RequireReview, pattern, terms, budget+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if len(hits) >= budget {
				return ErrMetadataLimit
			}
			var path, version string
			var hit ComposerSearchHit
			if err := rows.Scan(&path, &hit.Name, &version, &hit.Description); err != nil {
				return err
			}
			coordinate, valid := composer.ParseDistribution(path)
			if !valid || coordinate.Name != hit.Name || coordinate.Version != version {
				return ErrConflict
			}
			byteLimit -= int64(len(hit.Name) + len(hit.Description))
			if byteLimit < 0 {
				return ErrMetadataLimit
			}
			hits = append(hits, hit)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if pattern == "" {
		ranking := strings.ToLower(query)
		slices.SortFunc(hits, func(a, b ComposerSearchHit) int {
			if rank := cmp.Compare(searchRank(a.Name, ranking), searchRank(b.Name, ranking)); rank != 0 {
				return rank
			}
			return cmp.Compare(a.Name, b.Name)
		})
	}
	return hits, nil
}

type composerSearchCandidate struct {
	member, path string
	hit          ComposerSearchHit
}

// A local match is only a candidate. A different member may own the name,
// even if its files are denied, retired or absent from the text matches.
func composerCachedDiscovery(ctx context.Context, tx pgx.Tx, i Identity, endpoint Repository, terms []string, pattern string, limit int, bytes int64) ([]ComposerSearchHit, error) {
	members := endpoint.Settings.Members
	if endpoint.Mode == "proxy" {
		members = []string{endpoint.Name}
	}
	rows, err := tx.Query(ctx, `WITH visible AS (
 SELECT a.repository,left(a.path,384) AS path,left(a.metadata#>>'{package,name}',215) AS name,
 COALESCE(left(a.metadata#>>'{package,description}',513),'') AS description,a.created_at
 FROM cratectl.artifacts a
 JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository)
 LEFT JOIN cratectl.repository_grants g ON (g.tenant,g.repository,g.actor)=(a.tenant,a.repository,$3)
 LEFT JOIN cratectl.retrievals c ON (c.tenant,c.repository,c.path,c.source_revision)=(a.tenant,a.repository,a.path,r.source_revision)
 `+decisionJoin+nativeLifecycleJoin+`
 WHERE a.tenant=$1 AND a.repository=ANY($2::text[]) AND ($4 OR r.access='tenant' OR g.can_read)
 AND a.media_type=$5 AND a.metadata->>'archive_validated'='true' AND NOT COALESCE(nl.deleted,false)
 AND COALESCE(d.decision,a.decision)<>'denied' AND (NOT (r.require_review OR $6) OR COALESCE(d.decision,a.decision)='allowed')
 AND ((r.mode='hosted' AND starts_with(a.path,'dist/')) OR
      (r.mode='proxy' AND a.source_revision=r.source_revision AND c.state='ready' AND c.fresh_until>clock_timestamp()))
)
SELECT repository,path,name,description FROM visible
WHERE ($7<>'' AND name COLLATE "C" LIKE $7) OR
 ($7='' AND NOT EXISTS (SELECT 1 FROM unnest($8::text[]) AS term WHERE strpos(lower((name||' '||description) COLLATE "C"),term)=0))
ORDER BY name COLLATE "C",created_at DESC,path COLLATE "C",repository COLLATE "C" LIMIT $9`,
		i.Tenant, members, i.Actor, i.Role == "admin", ComposerMedia, endpoint.RequireReview, pattern, terms, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	const maxNames = 256
	var names []string
	byName := map[string][]composerSearchCandidate{}
	for n := 0; rows.Next(); n++ {
		if n >= limit {
			return nil, ErrMetadataLimit
		}
		var c composerSearchCandidate
		if err := rows.Scan(&c.member, &c.path, &c.hit.Name, &c.hit.Description); err != nil {
			return nil, err
		}
		if !composer.ValidName(c.hit.Name) {
			return nil, ErrConflict
		}
		bytes -= int64(len(c.path) + len(c.member) + len(c.hit.Name) + len(c.hit.Description))
		if bytes < 0 {
			return nil, ErrMetadataLimit
		}
		if _, ok := byName[c.hit.Name]; !ok {
			if len(names) >= maxNames {
				return nil, ErrMetadataLimit
			}
			names = append(names, c.hit.Name)
		}
		byName[c.hit.Name] = append(byName[c.hit.Name], c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	hits := make([]ComposerSearchHit, 0, len(names))
	for _, name := range names {
		hit, err := composerDiscoverName(ctx, tx, i, endpoint, name, byName[name], &limit, &bytes)
		if nativeSearchSourceUnavailable(err) || errors.Is(err, ErrDeleted) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if hit.Name != "" {
			hits = append(hits, hit)
		}
	}
	return hits, nil
}

type composerSearchCatalog struct {
	source  Repository
	entries map[string]composer.RemoteDistribution
}

func composerDiscoverName(ctx context.Context, tx pgx.Tx, i Identity, endpoint Repository, name string, candidates []composerSearchCandidate, versions *int, remaining *int64) (ComposerSearchHit, error) {
	if endpoint.Mode == "group" {
		owner, err := composerSourceInTx(ctx, tx, i, endpoint, name)
		if err == nil {
			for _, c := range candidates {
				if c.member != owner.Name {
					continue
				}
				coord, ok := composer.ParseDistribution(c.path)
				if !ok || coord.Name != name {
					return ComposerSearchHit{}, ErrConflict
				}
				return c.hit, nil
			}
			return ComposerSearchHit{}, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return ComposerSearchHit{}, err
		}
	}
	_, members, err := nativeRepositories(ctx, tx, i, endpoint.Name, name, "composer")
	if err != nil {
		return ComposerSearchHit{}, err
	}
	// Stable releases and development branches have separate catalogs.
	catalogs := map[bool]composerSearchCatalog{}
	for _, c := range candidates {
		coord, _, pin, ok := ParseComposerProxyLocator(c.path)
		if !ok {
			// A hosted archive outside this namespace is not a proxy candidate.
			continue
		}
		if coord.Name != name {
			return ComposerSearchHit{}, ErrConflict
		}
		dev := coord.Development()
		catalog, seen := catalogs[dev]
		if !seen {
			catalog, err = composerDiscoveryCatalog(ctx, tx, members, name, dev, versions, remaining)
			if err != nil {
				return ComposerSearchHit{}, err
			}
			catalogs[dev] = catalog
		}
		entry, ok := catalog.entries[c.path]
		if !ok || c.member != catalog.source.Name {
			continue
		}
		budget := repositoryReadBudget(catalog.source)
		budget.sqlMetadataBytes = min(*remaining, composerMetadataBytes)
		if budget.sqlMetadataBytes <= 0 {
			return ComposerSearchHit{}, ErrMetadataLimit
		}
		archive, err := readArtifact(ctx, tx, c.member, c.path, endpoint.RequireReview || catalog.source.RequireReview, budget)
		if err != nil {
			return ComposerSearchHit{}, err
		}
		*remaining -= int64(len(archive.Metadata))
		pkg, err := decodeComposerPackage(archive)
		if err != nil {
			return ComposerSearchHit{}, err
		}
		if !composerArchiveMatches(entry, pkg, pin) {
			continue
		}
		return c.hit, nil
	}
	return ComposerSearchHit{}, nil
}

// A later proxy can answer only when earlier ones have fresh negative
// evidence. Unknown, failed and stale catalogs cannot grant precedence.
func composerDiscoveryCatalog(ctx context.Context, tx pgx.Tx, members []Repository, name string, dev bool, versions *int, remaining *int64) (composerSearchCatalog, error) {
	var out composerSearchCatalog
	for _, r := range members {
		if r.Mode != "proxy" {
			continue
		}
		state, err := nativeCatalogRetrieval(ctx, tx, r.Name, ComposerCatalogPath(name, dev))
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return out, err
		}
		if state.SourceRevision != r.SourceRevision || !state.Fresh() {
			break
		}
		if state.State == "negative" {
			continue
		}
		if state.State != "ready" {
			break
		}
		if *versions <= 0 || *remaining <= 0 {
			return out, ErrMetadataLimit
		}
		a, catalog, err := composerReadCatalog(ctx, tx, r, name, dev, 10000, *remaining, nil)
		if nativeSearchSourceUnavailable(err) || errors.Is(err, ErrDeleted) || errors.Is(err, ErrSourceChanged) {
			break
		}
		if err != nil {
			return out, err
		}
		*remaining -= int64(len(a.Metadata))
		*versions -= len(catalog.Distributions)
		if *versions < 0 || *remaining < 0 {
			return out, ErrMetadataLimit
		}
		out.source = r
		out.entries = make(map[string]composer.RemoteDistribution, len(catalog.Distributions))
		for _, entry := range catalog.Distributions {
			path, _, pin := ComposerEntryLocator(entry)
			if !pin || r.Settings.ComposerFirstFetchPins {
				out.entries[path] = entry
			}
		}
		break
	}
	return out, nil
}
