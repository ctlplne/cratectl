// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"regexp"

	"github.com/jackc/pgx/v5"
)

// maxGroupPageScanned bounds the member paths one group page examines.
const maxGroupPageScanned = 1000

// groupArtifactPage lists the references a generic, Maven or Git LFS group would serve
// for each matching path, in path order. Candidate paths come from readable
// members; each is then resolved through the live pull order from local state
// only, as a read would choose it. A path whose preferred member could still
// fetch different bytes, or that resolves to a denied or deleted reference,
// is omitted rather than attributed to a lower member.
func groupArtifactPage(ctx context.Context, tx pgx.Tx, i Identity, group Repository, prefix string, req ListRequest) ([]Artifact, ListWindow, error) {
	out := []Artifact{}
	window := ListWindow{}
	if group.Format != "generic" && group.Format != "maven" && group.Format != GitLFSFormat {
		return out, window, nil
	}
	sources := map[string]Repository{}
	scanLimit := maxGroupPageScanned
	if group.Format == GitLFSFormat {
		// Even an exact object owner requires access to every configured
		// member. Check this before reading any paths or issuing a cursor.
		var err error
		group, sources, err = groupInTx(ctx, tx, i, group.Name, GitLFSFormat, group.SourceRevision, true)
		if err != nil {
			return out, window, err
		}
		// Bound the total number of member probes even for a sparse group.
		scanLimit /= len(group.Settings.Members)
	}
	match, e := regexp.Compile(literalSearch(req.Query))
	if e != nil {
		return out, window, ErrConflict
	}
	compare, order := ">", "ASC"
	if req.Before {
		compare, order = "<", "DESC"
	}
	rows, e := tx.Query(ctx, `SELECT DISTINCT a.path COLLATE "C" AS path FROM cratectl.artifacts a JOIN cratectl.repositories r ON (r.tenant,r.name)=(a.tenant,a.repository)
 LEFT JOIN cratectl.repository_grants g ON (g.tenant,g.repository,g.actor)=(a.tenant,a.repository,$3)
 WHERE a.repository=ANY($1::text[]) AND r.format=$2 AND r.mode IN ('hosted','proxy') AND ($4::boolean OR r.access='tenant' OR g.can_read)
 AND starts_with(a.path,$5) AND a.path COLLATE "C" `+compare+` $6 COLLATE "C" AND octet_length(a.path)<=2048
 ORDER BY path `+order+` LIMIT $7`, group.Settings.Members, group.Format, i.Actor, i.Role == "admin", prefix, req.Key, scanLimit+1)
	if e != nil {
		return out, window, e
	}
	paths, e := pgx.CollectRows(rows, pgx.RowTo[string])
	if e != nil {
		return out, window, e
	}
	bytes := 0
	for n, path := range paths {
		if n == scanLimit || len(out) == req.Limit {
			window.More = true
			break
		}
		if window.First == "" {
			window.First = path
		}
		window.Last = path
		budget := req.metadataBudget()
		var a Artifact
		if group.Format == GitLFSFormat {
			a, e = gitLFSGroupReference(ctx, tx, group, sources, path)
		} else {
			a, e = groupCatalogArtifact(ctx, tx, i, group, path, sources)
		}
		switch {
		case nativeSearchSourceUnavailable(e) || errors.Is(e, ErrDeleted) || errors.Is(e, errNativeSearchCatalog) || errors.Is(e, ErrSourceChanged) || errors.Is(e, ErrOCIUnvalidated):
			continue
		case e != nil:
			return out, window, e
		}
		if !match.MatchString(a.Path + " " + a.Digest) {
			continue
		}
		if req.Summary {
			a.Metadata = []byte(`{}`)
			a.MetadataOmitted = true
		}
		// A SQL metadata cap may have withheld the full record. Never
		// report a truncated first item as a complete page.
		if a.Metadata == nil || len(a.Metadata) > budget-bytes {
			if len(out) == 0 {
				return nil, ListWindow{}, ErrMetadataLimit
			}
			window.Last = out[len(out)-1].Path
			window.More = true
			break
		}
		bytes += len(a.Metadata)
		out = append(out, a)
	}
	if req.Before {
		for l, r := 0, len(out)-1; l < r; l, r = l+1, r-1 {
			out[l], out[r] = out[r], out[l]
		}
		window.First, window.Last = window.Last, window.First
	}
	return out, window, nil
}
