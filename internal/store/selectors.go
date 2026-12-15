// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"path"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// MaxPathSelectors bounds one actor's selectors on one repository.
const MaxPathSelectors = 32

// PathSelector grants an actor read, and optionally write, access to the
// paths of a restricted repository that a selector matches: a selector ending
// in "/" matches every path below that directory, any other selector matches
// one exact path. Selected access works only through path-addressed requests;
// listings, search and package indexes stay hidden.
type PathSelector struct {
	Selector string `json:"selector"`
	Write    bool   `json:"write"`
}

// ValidSelector accepts a relative directory prefix ending in "/" or one
// relative path, without dot segments or control characters.
func ValidSelector(selector string) bool {
	if selector == "" || len(selector) > 1024 || strings.HasPrefix(selector, "/") || strings.ContainsAny(selector, "\\\x00\r\n*?[") {
		return false
	}
	trimmed := strings.TrimSuffix(selector, "/")
	return trimmed != "" && path.Clean(trimmed) == trimmed && trimmed != "." && trimmed != ".." && !strings.HasPrefix(trimmed, "../")
}

func selectorMatches(selector, p string) bool {
	if strings.HasSuffix(selector, "/") {
		return strings.HasPrefix(p, selector)
	}
	return p == selector
}

func pathGrantInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, action string) error {
	if i.Path == "" {
		return ErrDenied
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
		if selectorMatches(selector, i.Path) && (action != "write" || write) {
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
	_, err := s.Mutate(ctx, i, "", "", "repository.path_grants.changed", func(tx pgx.Tx) (any, int, error) {
		if err := mayManageGrantsInTx(ctx, tx, i, repo); err != nil {
			return nil, 0, err
		}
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
