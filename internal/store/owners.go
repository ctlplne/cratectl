// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// MaxOwners bounds a repository's owners, and separately its owner teams.
const MaxOwners = 32

// Repository owners are actors a tenant administrator delegates a
// repository's grants, review policy and labels to. Ownership adds no read or
// write access to content: an owner's role and grants still govern that.
// Owner teams are SCIM groups: an active account that is a member of an
// owner team's group owns the repository while it stays one (ADR 0169).

// validTeam accepts a SCIM group name as a team.
func validTeam(team string) bool {
	return team != "" && len(team) <= 1024 && printable(team, 1024)
}

// RepositoryOwnerTeams lists a repository's owner teams, by their lowercase
// group names, for a reader of it.
func (s *Store) RepositoryOwnerTeams(ctx context.Context, i Identity, repo string) ([]string, error) {
	teams := []string{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT team_key FROM cratectl.repository_owner_teams WHERE repository=$1 ORDER BY team_key`, repo)
		if err != nil {
			return err
		}
		teams, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return teams, err
}

// SetRepositoryOwnerTeams replaces a repository's owner teams;
// administrators only.
func (s *Store) SetRepositoryOwnerTeams(ctx context.Context, i Identity, repo string, teams []string) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	if len(teams) > MaxOwners {
		return ErrConflict
	}
	unique := make([]string, 0, len(teams))
	for _, team := range teams {
		if !validTeam(team) {
			return ErrConflict
		}
		unique = append(unique, strings.ToLower(team))
	}
	slices.Sort(unique)
	unique = slices.Compact(unique)
	_, err := s.Mutate(ctx, i, "", "", "repository.owner_teams.changed", func(tx pgx.Tx) (any, int, error) {
		if _, err := repositoryInTx(ctx, tx, i, repo, "read"); err != nil {
			return nil, 0, err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cratectl.repository_owner_teams WHERE repository=$1`, repo); err != nil {
			return nil, 0, err
		}
		for _, team := range unique {
			if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_owner_teams(tenant,repository,team_key) VALUES($1,$2,$3)`, i.Tenant, repo, team); err != nil {
				return nil, 0, err
			}
		}
		return map[string]any{"repository": repo, "teams": unique}, 200, nil
	})
	return err
}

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

// ownsRepositoryInTx reports whether the caller owns a repository directly
// or as an active member of an owner team's SCIM group.
func ownsRepositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string) (bool, error) {
	var owner bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.repository_owners WHERE repository=$1 AND actor=$2)
 OR EXISTS(SELECT 1 FROM cratectl.repository_owner_teams t
  JOIN cratectl.scim_resources g ON g.tenant=t.tenant AND g.kind='Group' AND g.name_key=t.team_key
  JOIN cratectl.scim_resources u ON u.tenant=t.tenant AND u.kind='User' AND u.name_key=$2 AND COALESCE((u.document->>'active')::boolean,true)
  WHERE t.repository=$1 AND g.document->'members' @> jsonb_build_array(jsonb_build_object('value',u.id)))`, repo, i.Actor).Scan(&owner)
	return owner, err
}
