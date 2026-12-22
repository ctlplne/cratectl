// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Package search finds artifacts by the package and version their format's
// validated metadata names, across every hosted and proxy repository the
// caller can read, under the same rules as path search. Each format's rows
// are those its retention units count as versions (ADR 0155); name and
// version are read from the same metadata the format's native views use.

// packageSearchField is one format's package name and version expressions
// over the artifacts alias a. normalize maps a requested name to the form
// name compares with.
type packageSearchField struct {
	name, version string
	normalize     func(string) string
	// A proxy may store its admitted package metadata under a different
	// path from a hosted release. This predicate never selects hosted rows.
	proxyWhere string
}

var pythonNameSeparators = regexp.MustCompile(`[-_.]+`)

var packageSearchFields = map[string]packageSearchField{
	"npm":              {name: `a.metadata->>'name'`, version: `a.metadata->>'version'`},
	"pypi":             {name: `lower(regexp_replace(a.metadata->>'name','[-_.]+','-','g'))`, version: `a.metadata->>'version'`, normalize: func(n string) string { return pythonNameSeparators.ReplaceAllString(strings.ToLower(n), "-") }},
	"go":               {name: `a.metadata->>'module'`, version: `a.metadata->>'version'`},
	"composer":         {name: `lower(a.metadata->'package'->>'name')`, version: `a.metadata->'package'->>'version'`, normalize: strings.ToLower},
	"nuget":            {name: `a.metadata->>'id_key'`, version: `a.metadata->>'version_key'`, normalize: strings.ToLower},
	"cran":             {name: `a.metadata->'description'->>'Package'`, version: `a.metadata->'description'->>'Version'`},
	"conda":            {name: `a.metadata->'package'->>'name'`, version: `a.metadata->'package'->>'version'`},
	PubFormat:          {name: `a.metadata->>'name'`, version: `a.metadata->>'version'`},
	HelmFormat:         {name: `a.metadata->'chart'->>'name'`, version: `a.metadata->'chart'->>'version'`},
	RubyGemsFormat:     {name: `a.metadata->'spec'->>'name'`, version: `a.metadata->'spec'->>'version'`},
	HexFormat:          {name: `a.metadata->>'name'`, version: `a.metadata->>'version'`},
	LuaRocksFormat:     {name: `a.metadata->>'package'`, version: `a.metadata->>'version'`},
	SwiftFormat:        {name: `lower(a.metadata->>'id')`, version: `a.metadata->>'version'`, normalize: strings.ToLower},
	AgentPluginsFormat: {name: `a.metadata->>'name'`, version: `a.metadata->>'version'`},
	VSIXFormat:         {name: `a.metadata->>'id'`, version: `a.metadata->>'version'`},
	JetBrainsFormat:    {name: `a.metadata->>'id'`, version: `a.metadata->>'version'`},
	NGCFormat:          {name: `concat_ws('/',a.metadata->>'org',a.metadata->>'team',a.metadata->>'name')`, version: `a.metadata->>'version'`},
	MLFormat:           {name: `a.metadata->>'name'`, version: `a.metadata->>'version'`},
	SkillsFormat:       {name: `a.metadata->>'slug'`, version: `a.metadata->>'version'`},
	AnsibleFormat:      {name: `(a.metadata->>'namespace')||'.'||(a.metadata->>'name')`, version: `a.metadata->>'version'`},
	CocoaPodsFormat: {
		name:       `CASE WHEN r.mode='proxy' THEN split_part(a.path,'/',3) ELSE split_part(a.path,'/',2) END`,
		version:    `CASE WHEN r.mode='proxy' THEN left(split_part(a.path,'/',4),-5) ELSE split_part(a.path,'/',3) END`,
		proxyWhere: `a.media_type='` + PodSpecMedia + `' AND starts_with(a.path,'` + podProxySpecs + `') AND right(a.path,5)='.json'`,
	},
}

// PackageSearchFormats lists the formats package search covers.
func PackageSearchFormats() []string {
	out := make([]string, 0, len(packageSearchFields))
	for format := range packageSearchFields {
		out = append(out, format)
	}
	slices.Sort(out)
	return out
}

// SearchPackages finds artifacts of a named package, optionally of one
// version and format and carrying a property, after the key, ordered by
// repository and path. next is the key to resume after, or "".
func (s *Store) SearchPackages(ctx context.Context, i Identity, name, version, format, propertyKey, propertyValue, after string, limit int) ([]Artifact, string, error) {
	out := []Artifact{}
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if name == "" || len(name) > 256 || len(version) > 128 || strings.ContainsRune(name+version, 0) || propertyKey != "" && !ValidLabelKey(propertyKey) ||
		limit < 1 || limit > MaxSearchLimit || len(after) > 4200 {
		return out, "", ErrConflict
	}
	formats := PackageSearchFormats()
	if format != "" {
		if _, ok := packageSearchFields[format]; !ok {
			return out, "", ErrConflict
		}
		formats = []string{format}
	}
	afterRepo, afterPath, _ := strings.Cut(after, "\x00")
	next := ""
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		access, err := searchAccessInTx(ctx, tx, i)
		if err != nil {
			return err
		}
		var candidates []Artifact
		for _, f := range formats {
			field, units := packageSearchFields[f], retentionUnitsByFormat[f]
			if field.proxyWhere != "" {
				units.where = `(r.mode='hosted' AND (` + units.where + `)) OR (r.mode='proxy' AND (` + field.proxyWhere + `))`
			}
			want := name
			if field.normalize != nil {
				want = field.normalize(name)
			}
			rows, err := tx.Query(ctx, `SELECT a.repository,a.path,a.digest,a.size,a.media_type,COALESCE(d.decision,a.decision),a.created_at FROM cratectl.artifacts a
 JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository) `+decisionJoin+nativeLifecycleJoin+`
 WHERE (`+access+`)
 AND r.format=$3 AND r.mode IN ('hosted','proxy') AND NOT COALESCE(nl.deleted,false) AND COALESCE(d.decision,a.decision)<>'denied'
 AND (NOT r.require_review OR COALESCE(d.decision,a.decision)='allowed') AND (r.mode<>'proxy' OR a.source_revision=r.source_revision)
 AND (a.repository COLLATE "C",a.path COLLATE "C") > ($4 COLLATE "C",$5 COLLATE "C")
 AND (`+units.where+`) AND (`+field.name+`)=$6 AND ($7='' OR (`+field.version+`)=$7)
 AND ($8='' OR EXISTS(SELECT 1 FROM cratectl.artifact_properties ap WHERE (ap.tenant,ap.repository,ap.path)=(a.tenant,a.repository,a.path) AND ap.key=$8 AND ap.value=$9))
 ORDER BY a.repository COLLATE "C",a.path COLLATE "C" LIMIT $10`, i.Role == "admin", i.Actor, f, afterRepo, afterPath, want, version, propertyKey, propertyValue, limit+1)
			if err != nil {
				return err
			}
			for rows.Next() {
				var a Artifact
				if err := rows.Scan(&a.Repository, &a.Path, &a.Digest, &a.Size, &a.MediaType, &a.Decision, &a.Created); err != nil {
					rows.Close()
					return err
				}
				candidates = append(candidates, a)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		// Every format's page is ordered; their merge is cut to one page.
		slices.SortFunc(candidates, func(x, y Artifact) int { return strings.Compare(SearchKey(x), SearchKey(y)) })
		if len(candidates) > limit {
			candidates = candidates[:limit]
			next = SearchKey(candidates[len(candidates)-1])
		}
		out, err = admitSearchResults(ctx, tx, i, candidates)
		return err
	})
	return out, next, err
}

// admitSearchResults admits each candidate's repository once more with its
// full read rules, so suspended or removed repositories and revoked grants
// hide results, and checks an OCI manifest's graph. Where only a path
// selector admits the caller, each path is admitted by itself.
func admitSearchResults(ctx context.Context, tx pgx.Tx, i Identity, candidates []Artifact) ([]Artifact, error) {
	out := []Artifact{}
	admitted := map[string]*Repository{}
	for _, a := range candidates {
		r, seen := admitted[a.Repository]
		if !seen {
			repo, err := repositoryInTx(ctx, tx, i, a.Repository, "read")
			if errors.Is(err, ErrDenied) {
				selected := i
				selected.Path = a.Path
				if repo, err = repositoryInTx(ctx, tx, selected, a.Repository, "read"); err == nil {
					a.MetadataOmitted = true
					out = append(out, a)
				}
				if err == nil || errors.Is(err, ErrDenied) {
					continue
				}
			}
			switch {
			case err == nil:
				r = &repo
			case errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrRepositorySuspended) || errors.Is(err, ErrRepositoryRemoved):
			default:
				return nil, err
			}
			admitted[a.Repository] = r
		}
		if r == nil {
			continue
		}
		if isManifest(a.MediaType) {
			if _, err := readArtifact(ctx, tx, a.Repository, a.Path, r.RequireReview, repositoryReadBudget(*r)); err != nil {
				if errors.Is(err, ErrDenied) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrOCIUnvalidated) || errors.Is(err, ErrDeleted) || errors.Is(err, ErrSourceChanged) {
					continue
				}
				return nil, err
			}
		}
		a.MetadataOmitted = true
		out = append(out, a)
	}
	return out, nil
}
