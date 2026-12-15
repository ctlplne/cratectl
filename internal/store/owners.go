// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"slices"

	"github.com/jackc/pgx/v5"
)

// MaxOwners bounds a repository's owners.
const MaxOwners = 32

// Repository owners are actors a tenant administrator delegates a
// repository's grants, review policy and labels to. Ownership adds no read or
// write access to content: an owner's role and grants still govern that.

// RepositoryOwners lists a repository's owners for a reader of it.
func (s *Store) RepositoryOwners(ctx context.Context, i Identity, repo string) ([]string, error) {
	owners := []string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT actor FROM cratectl.repository_owners WHERE repository=$1 ORDER BY actor`, repo)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var actor string
			if err := rows.Scan(&actor); err != nil {
				return err
			}
			owners = append(owners, actor)
		}
		return rows.Err()
	})
	return owners, err
}

// SetRepositoryOwners replaces a repository's owners; administrators only.
func (s *Store) SetRepositoryOwners(ctx context.Context, i Identity, repo string, owners []string) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if len(owners) > MaxOwners {
		return ErrConflict
	}
	for _, actor := range owners {
		if !Name.MatchString(actor) {
			return ErrConflict
		}
	}
	unique := slices.Clone(owners)
	slices.Sort(unique)
	unique = slices.Compact(unique)
	_, err := s.Mutate(ctx, i, "", "", "repository.owners.changed", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.repository_owners WHERE repository=$1`, repo); err != nil {
			return nil, 0, err
		}
		for _, actor := range unique {
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_owners(tenant,repository,actor) VALUES($1,$2,$3)`, i.Tenant, repo, actor); err != nil {
				return nil, 0, err
			}
		}
		return map[string]any{"repository": repo, "owners": unique}, 200, nil
	})
	return err
}

// IsRepositoryOwner reports whether the caller owns a repository.
func (s *Store) IsRepositoryOwner(ctx context.Context, i Identity, repo string) (bool, error) {
	owner := false
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		owner, err = ownsRepositoryInTx(ctx, tx, i, repo)
		return err
	})
	return owner, err
}

func ownsRepositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (bool, error) {
	var owner bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.repository_owners WHERE repository=$1 AND actor=$2)`, repo, i.Actor).Scan(&owner)
	return owner, err
}
