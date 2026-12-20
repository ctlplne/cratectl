// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// heldByEarlierMember is a SQL condition on the artifact alias a: no earlier
// member of a group holds the same path, in any decision, review or
// lifecycle state. The first member holding a path owns it: a denied,
// unreviewed or retired copy still retains the path, so a lower member never
// substitutes its own copy through the group (ADR 0094). The parameter
// names the earlier members as a text array; an empty array excludes
// nothing.
func heldByEarlierMember(param int) string {
	return ` AND NOT EXISTS (SELECT 1 FROM cratectl.artifacts h WHERE h.tenant=a.tenant AND h.repository=ANY($` + strconv.Itoa(param) +
		`::text[]) AND h.path=a.path AND h.media_type=a.media_type)`
}

// retainsInTx reports whether a repository holds any artifact of a media
// type under a path prefix, in any decision, review or lifecycle state.
func retainsInTx(ctx context.Context, tx pgx.Tx, i Identity, repo, prefix, media string) (bool, error) {
	var retains bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.artifacts
WHERE tenant=$1 AND repository=$2 AND starts_with(path,$3) AND media_type=$4)`, i.Tenant, repo, prefix, media).Scan(&retains)
	return retains, err
}

// Retains reports whether a hosted repository the requester may read holds
// any artifact of a media type under a path prefix, in any decision, review
// or lifecycle state. Groups that resolve a name from its first holding
// member use it, so that a member whose versions are all withheld still
// owns the name rather than releasing it to a lower member (ADR 0094).
func (s *Store) Retains(ctx context.Context, i Identity, repo, prefix, media string) (bool, error) {
	var retains bool
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := repositoryInTx(ctx, tx, i, repo, "read")
		if err != nil {
			return err
		}
		if r.Mode != "hosted" {
			return ErrConflict
		}
		retains, err = retainsInTx(ctx, tx, i, repo, prefix, media)
		return err
	})
	return retains, err
}
