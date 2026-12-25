// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
)

// MaxGrantPage bounds one answer of RepositoryGrants.
const MaxGrantPage = 1000

// Grant is the access of one actor, or of one team, to a restricted repository.
// A team is a SCIM group: its active members have the access for as long as the
// identity provider lists them (ADR 0263).
type Grant struct {
	Actor string `json:"actor,omitempty"`
	Team  string `json:"team,omitempty"`
	Read  bool   `json:"read"`
	Write bool   `json:"write"`
}

// teamMark stands before the lowercase name of a team where the name of an actor
// would be. No actor's name begins with it.
const teamMark = "@"

func (g Grant) Valid() bool {
	return (Name.MatchString(g.Actor) && g.Team == "" || g.Actor == "" && validTeam(g.Team)) && (g.Read || !g.Write)
}

func (g Grant) key() string {
	if g.Team != "" {
		return teamMark + strings.ToLower(g.Team)
	}
	return g.Actor
}

// granted is the SQL condition that a grant g belongs to the actor in a
// parameter, or to a team that the actor is an active member of.
func granted(actor string) string {
	return `(g.actor=` + actor + ` OR left(g.actor,1)='` + teamMark + `' AND EXISTS(SELECT 1 FROM cratectl.scim_resources team
 JOIN cratectl.scim_resources member ON member.tenant=team.tenant AND member.kind='User' AND member.name_key=` + actor + ` AND COALESCE((member.document->>'active')::boolean,true)
 WHERE team.tenant=g.tenant AND team.kind='Group' AND team.name_key=substr(g.actor,2) AND team.document->'members' @> jsonb_build_array(jsonb_build_object('value',member.id))))`
}

// readableBy is the SQL condition that a grant lets the actor in a parameter read
// the repository r.
func readableBy(actor string) string {
	return `EXISTS(SELECT 1 FROM cratectl.repository_grants g WHERE (g.tenant,g.repository)=(r.tenant,r.name) AND g.can_read AND ` + granted(actor) + `)`
}

// SetRepositoryGrant gives access or, with neither right, takes it away. The
// caller has authorized the change.
func SetRepositoryGrant(ctx context.Context, tx pgx.Tx, i Identity, repo string, g Grant) (any, error) {
	if !g.Valid() {
		return nil, ErrConflict
	}
	g.Team = strings.ToLower(g.Team)
	if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_grants(tenant,repository,actor,can_read,can_write) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(tenant,repository,actor) DO UPDATE SET can_read=excluded.can_read,can_write=excluded.can_write`, i.Tenant, repo, g.key(), g.Read, g.Write); err != nil {
		return nil, err
	}
	answer := map[string]any{"repository": repo, "read": g.Read, "write": g.Write}
	if g.Team != "" {
		answer["team"] = g.Team
	} else {
		answer["actor"] = g.Actor
	}
	return answer, nil
}

// RepositoryGrants lists who has access to a repository, actors before teams and
// each by name, after the key of an earlier answer. Administrators and the
// repository's owners may see it.
func (s *Store) RepositoryGrants(ctx context.Context, i Identity, repo, after string, limit int) ([]Grant, string, error) {
	out, next := []Grant{}, ""
	if limit < 1 || limit > MaxGrantPage || len(after) > 1025 {
		return out, "", ErrConflict
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if err := mayManageGrantsInTx(ctx, tx, i, repo); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT actor,can_read,can_write FROM cratectl.repository_grants
 WHERE repository=$1 AND can_read AND (left(actor,1)=$2,actor COLLATE "C")>(left($3,1)=$2,$3 COLLATE "C") ORDER BY left(actor,1)=$2,actor COLLATE "C" LIMIT $4`, repo, teamMark, after, limit+1)
		if err != nil {
			return err
		}
		var key string
		var g Grant
		_, err = pgx.ForEachRow(rows, []any{&key, &g.Read, &g.Write}, func() error {
			if len(out) == limit {
				next = out[limit-1].key()
				return nil
			}
			g.Actor, g.Team = key, ""
			if team, ok := strings.CutPrefix(key, teamMark); ok {
				g.Actor, g.Team = "", team
			}
			out = append(out, g)
			return nil
		})
		return err
	})
	return out, next, err
}
