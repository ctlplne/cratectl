// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"path"
	"slices"
	"strings"

	"ctlplne.dev/cratectl/internal/csel"
	"github.com/jackc/pgx/v5"
)

// MaxPathSelectors bounds one actor's selectors on one repository.
const MaxPathSelectors = 32

// PathSelector grants an actor read, and optionally write, access to the
// paths of a restricted repository that a selector matches: a selector ending
// in "/" matches every path below that directory, any other selector matches
// one exact path. Selected access works only through path-addressed requests
// and requests for one package from npm, PyPI, OCI, Go, Cargo, NuGet, Composer,
// Conan, Hugging Face or Terraform clients; listings, search and the other
// formats' package indexes stay hidden.
type PathSelector struct {
	Selector string `json:"selector"`
	Write    bool   `json:"write"`
}

// ExpressionSelector prefixes a content selector expression (ADR 0176), as
// in csel:format == "maven" and coordinate.groupId == "com.acme".
const ExpressionSelector = "csel:"

// selectorAttributes are the attributes an expression selector may compare:
// the repository's format, the path with a leading "/", and a Maven
// artifact's coordinates.
var selectorAttributes = map[string]bool{"format": true, "path": true, "coordinate.groupId": true, "coordinate.artifactId": true, "coordinate.version": true}

// ValidSelector accepts a relative directory prefix ending in "/", one
// relative path, without dot segments or control characters, or a content
// selector expression after "csel:".
func ValidSelector(selector string) bool {
	if expression, ok := strings.CutPrefix(selector, ExpressionSelector); ok {
		_, err := csel.Parse(expression, selectorAttributes)
		return err == nil && len(selector) <= 1024
	}
	if selector == "" || len(selector) > 1024 || strings.HasPrefix(selector, "/") || strings.ContainsAny(selector, "\\\x00\r\n*?[") {
		return false
	}
	trimmed := strings.TrimSuffix(selector, "/")
	return trimmed != "" && path.Clean(trimmed) == trimmed && trimmed != "." && trimmed != ".." && !strings.HasPrefix(trimmed, "../")
}

func selectorMatches(format, selector, p string) bool {
	if expression, ok := strings.CutPrefix(selector, ExpressionSelector); ok {
		e, err := csel.Parse(expression, selectorAttributes)
		return err == nil && e.Match(contentAttributes(format, p))
	}
	if strings.HasSuffix(selector, "/") {
		return strings.HasPrefix(p, selector)
	}
	return p == selector
}

// contentAttributes are a path's attributes for expression selectors. A
// Maven path names its coordinates when its file belongs to a version
// directory (including timestamped snapshots) or is the artifact's or a
// snapshot version's maven-metadata.xml; other paths have none.
func contentAttributes(format, p string) map[string]string {
	values := map[string]string{"format": format, "path": "/" + p}
	if format != "maven" {
		return values
	}
	segments := strings.Split(p, "/")
	n := len(segments)
	file := segments[n-1]
	version := func(artifact, version string) bool {
		if base, snapshot := strings.CutSuffix(version, "-SNAPSHOT"); snapshot && strings.HasPrefix(file, artifact+"-"+base+"-") {
			return true
		}
		return strings.HasPrefix(file, artifact+"-"+version)
	}
	switch {
	case n >= 4 && (version(segments[n-3], segments[n-2]) || strings.HasPrefix(file, "maven-metadata.xml") && strings.HasSuffix(segments[n-2], "-SNAPSHOT")):
		values["coordinate.groupId"] = strings.Join(segments[:n-3], ".")
		values["coordinate.artifactId"] = segments[n-3]
		values["coordinate.version"] = segments[n-2]
	case n >= 3 && strings.HasPrefix(file, "maven-metadata.xml"):
		values["coordinate.groupId"] = strings.Join(segments[:n-2], ".")
		values["coordinate.artifactId"] = segments[n-2]
	}
	return values
}

// UnnamedUpload is the path of an upload whose request does not name what it
// publishes until its body is read. A writer with any writable selector may
// send the body; whoever reads it must set the named path before publishing.
// No selector matches this one.
const UnnamedUpload = "\x00upload"

// ServiceDocument is the path of a client's first request to a repository, for
// a document that holds the repository's addresses and names no package. A
// reader with any selector may read it. No selector matches this path.
const ServiceDocument = "\x00service"

func pathGrantInTx(ctx context.Context, tx pgx.Tx, i Identity, format, repo, action string) error {
	switch i.Path {
	case "":
		return ErrDenied
	case ServiceDocument:
		var selected bool
		if action != "write" {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.repository_path_grants WHERE repository=$1 AND actor=$2)`, repo, i.Actor).Scan(&selected); err != nil {
				return err
			}
		}
		if !selected {
			return ErrDenied
		}
		return nil
	case UnnamedUpload:
		var writable bool
		if i.CanWrite() {
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.repository_path_grants WHERE repository=$1 AND actor=$2 AND can_write)`, repo, i.Actor).Scan(&writable); err != nil {
				return err
			}
		}
		if !writable {
			return ErrDenied
		}
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT selector,can_write FROM cratectl.repository_path_grants WHERE repository=$1 AND actor=$2 LIMIT $3`, repo, i.Actor, MaxPathSelectors)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var selector string
		var write bool
		if err := rows.Scan(&selector, &write); err != nil {
			return err
		}
		if selectorMatches(format, selector, i.Path) && (action != "write" || write) {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return ErrDenied
}

// PathGrants lists an actor's selectors on a repository; administrators and
// the repository's owners only.
func (s *Store) PathGrants(ctx context.Context, i Identity, repo, actor string) ([]PathSelector, error) {
	out := []PathSelector{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if err := mayManageGrantsInTx(ctx, tx, i, repo); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT selector,can_write FROM cratectl.repository_path_grants WHERE repository=$1 AND actor=$2 ORDER BY selector COLLATE "C"`, repo, actor)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g PathSelector
			if err := rows.Scan(&g.Selector, &g.Write); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// ActorSelector is one selector of one actor.
type ActorSelector struct {
	Actor string `json:"actor"`
	PathSelector
}

// AllPathGrants lists every actor's selectors on a repository, after the actor and
// the selector of an earlier answer; administrators and the repository's owners
// only.
func (s *Store) AllPathGrants(ctx context.Context, i Identity, repo string, after ActorSelector, limit int) ([]ActorSelector, bool, error) {
	out, more := []ActorSelector{}, false
	if limit < 1 || limit > MaxGrantPage {
		return out, false, ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if err := mayManageGrantsInTx(ctx, tx, i, repo); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT actor,selector,can_write FROM cratectl.repository_path_grants
 WHERE repository=$1 AND (actor COLLATE "C",selector COLLATE "C")>($2 COLLATE "C",$3 COLLATE "C") ORDER BY actor COLLATE "C",selector COLLATE "C" LIMIT $4`, repo, after.Actor, after.Selector, limit+1)
		if err != nil {
			return err
		}
		var g ActorSelector
		_, err = pgx.ForEachRow(rows, []any{&g.Actor, &g.Selector, &g.Write}, func() error {
			if more = len(out) == limit; !more {
				out = append(out, g)
			}
			return nil
		})
		return err
	})
	return out, more, err
}

// SetPathGrants replaces an actor's selectors on a repository; administrators
// and the repository's owners only. An empty list revokes selected access.
func (s *Store) SetPathGrants(ctx context.Context, i Identity, repo, actor string, selectors []PathSelector) error {
	if !Name.MatchString(actor) || len(selectors) > MaxPathSelectors {
		return ErrConflict
	}
	seen := []string{}
	for _, g := range selectors {
		if !ValidSelector(g.Selector) || slices.Contains(seen, g.Selector) {
			return ErrConflict
		}
		seen = append(seen, g.Selector)
	}
	authorize := func(tx pgx.Tx) error { return mayManageGrantsInTx(ctx, tx, i, repo) }
	_, err := s.mutateIntentChecked(ctx, i, "", "", "repository.path_grants.changed", true, authorize, func(tx pgx.Tx) (any, int, error) {
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.repository_path_grants WHERE repository=$1 AND actor=$2`, repo, actor); err != nil {
			return nil, 0, err
		}
		for _, g := range selectors {
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_path_grants(tenant,repository,actor,selector,can_write) VALUES($1,$2,$3,$4,$5)`, i.Tenant, repo, actor, g.Selector, g.Write); err != nil {
				return nil, 0, err
			}
		}
		return map[string]any{"repository": repo, "actor": actor, "selectors": selectors}, 200, nil
	})
	return err
}

// MutateOwnedRepository is Mutate for a change that a repository's owner may
// make as well as an administrator. Ownership is checked in the change's own
// transaction, before a repeated request is answered: an owner removed since
// the request began changes nothing.
func (s *Store) MutateOwnedRepository(ctx context.Context, i Identity, repo, key, fingerprint, kind string, fn func(pgx.Tx) (any, int, error)) (Result, error) {
	return s.mutateIntentChecked(ctx, i, key, fingerprint, kind, true, func(tx pgx.Tx) error {
		owner, err := ownsRepositoryInTx(ctx, tx, i, repo)
		if err == nil && !owner {
			err = ErrDenied
		}
		return err
	}, fn)
}

func mayManageGrantsInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) error {
	if i.Role == "admin" {
		_, err := repositoryRecordInTx(ctx, tx, i, repo, "read")
		return err
	}
	owner, err := ownsRepositoryInTx(ctx, tx, i, repo)
	if err != nil {
		return err
	}
	if !owner {
		return ErrDenied
	}
	return nil
}
