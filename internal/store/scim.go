// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/scim"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SCIMResource is one provisioned User or Group (ADR 0123).
type SCIMResource struct {
	Kind, ID, Name   string
	Document         scim.Document
	Revision         int64
	Created, Updated time.Time
	Groups           []SCIMRef // a User's groups
	MemberNames      map[string]string
}

// SCIMRef names a related resource.
type SCIMRef struct{ ID, Name string }

// SCIMMaxScan bounds the resources one filtered listing evaluates.
const SCIMMaxScan = 20000

var actorName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

var errSCIMUnique = &scim.Error{Status: 409, Type: "uniqueness", Detail: "a resource with that name already exists"}

func scimKind(name string) (scim.Kind, error) {
	for _, k := range scim.Kinds {
		if k.Name == name {
			return k, nil
		}
	}
	return scim.Kind{}, ErrNotFound
}

func scimName(k scim.Kind, d scim.Document) string {
	s, _ := d[k.Key].(string)
	return strings.TrimSpace(s)
}

func newSCIMID() (string, error) {
	token, err := crypt.Token()
	if err != nil {
		return "", err
	}
	return crypt.Digest([]byte(token))[:32], nil
}

func scimLoad(ctx context.Context, tx pgx.Tx, kind, id string, lock bool) (SCIMResource, error) {
	r := SCIMResource{Kind: kind}
	q := `SELECT id,name,document,revision,created_at,updated_at FROM cratectl.scim_resources WHERE kind=$1 AND id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	var raw []byte
	err := tx.QueryRow(ctx, q, kind, id).Scan(&r.ID, &r.Name, &raw, &r.Revision, &r.Created, &r.Updated)
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	return r, json.Unmarshal(raw, &r.Document)
}

// scimDecorate adds each User's groups.
func scimDecorate(ctx context.Context, tx pgx.Tx, rs []SCIMResource) error {
	for n := range rs {
		r := &rs[n]
		if r.Kind == "User" {
			rows, err := tx.Query(ctx, `SELECT id,name FROM cratectl.scim_resources WHERE kind='Group' AND document->'members' @> jsonb_build_array(jsonb_build_object('value',$1::text)) ORDER BY name_key LIMIT 10000`, r.ID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var g SCIMRef
				if err = rows.Scan(&g.ID, &g.Name); err != nil {
					rows.Close()
					return err
				}
				r.Groups = append(r.Groups, g)
			}
			rows.Close()
			if err = rows.Err(); err != nil {
				return err
			}
		}
	}
	return nil
}

func memberIDs(d scim.Document) []string {
	members, _ := d["members"].([]any)
	out := make([]string, 0, len(members))
	for _, m := range members {
		if v, ok := m.(map[string]any)["value"].(string); ok {
			out = append(out, v)
		}
	}
	return out
}

// scimCheckMembers requires every member to be a provisioned account.
func scimCheckMembers(ctx context.Context, tx pgx.Tx, d scim.Document) error {
	ids := memberIDs(d)
	if len(ids) == 0 {
		return nil
	}
	var found int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.scim_resources WHERE kind='User' AND id=ANY($1)`, ids).Scan(&found); err != nil {
		return err
	}
	if found != len(ids) {
		return &scim.Error{Status: 400, Type: "invalidValue", Detail: "every member must be a provisioned account id"}
	}
	return nil
}

var scimRanks = map[string]int{"none": 0, "reader": 1, "writer": 2, "admin": 3}

// scimReconcile revokes the named accounts' credentials above the role their
// state and groups still grant. Only names that are valid cratectl actors can
// hold credentials, so other names need nothing.
func scimReconcile(ctx context.Context, tx pgx.Tx, i Identity, names []string) error {
	sort.Strings(names)
	done := map[string]bool{}
	for _, name := range names {
		actor := strings.ToLower(name)
		if done[actor] || !actorName.MatchString(actor) {
			continue
		}
		done[actor] = true
		role, err := scimEffectiveRole(ctx, tx, actor)
		if err != nil {
			return err
		}
		if role == "" {
			continue
		}
		if _, err = tx.Exec(ctx, `SELECT cratectl.scim_revoke_actor($1,$2,$3)`, i.CredentialHash, actor, role); err != nil {
			return err
		}
	}
	return nil
}

// scimEffectiveRole is "" for an actor no SCIM account manages, "none" for a
// deactivated or unmapped account, and otherwise the highest mapped role.
func scimEffectiveRole(ctx context.Context, tx pgx.Tx, actor string) (string, error) {
	var id string
	var active bool
	err := tx.QueryRow(ctx, `SELECT id,COALESCE((document->>'active')::boolean,true) FROM cratectl.scim_resources WHERE kind='User' AND name_key=$1`, actor).Scan(&id, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !active {
		return "none", nil
	}
	role := "none"
	rows, err := tx.Query(ctx, `SELECT m.role FROM cratectl.scim_resources g JOIN cratectl.scim_role_mappings m ON m.tenant=g.tenant AND m.group_key=g.name_key
 WHERE g.kind='Group' AND g.document->'members' @> jsonb_build_array(jsonb_build_object('value',$1::text))`, id)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var r string
		if err = rows.Scan(&r); err != nil {
			return "", err
		}
		if scimRanks[r] > scimRanks[role] {
			role = r
		}
	}
	return role, rows.Err()
}

// scimAccountRole returns the role a SCIM-managed actor may hold, or "" when
// SCIM does not manage the actor. Credential issuance consults it.
func scimAccountRole(ctx context.Context, tx pgx.Tx, actor string) (string, error) {
	return scimEffectiveRole(ctx, tx, actor)
}

func scimMembersOf(d scim.Document) map[string]bool {
	out := map[string]bool{}
	for _, id := range memberIDs(d) {
		out[id] = true
	}
	return out
}

// names of the given account ids.
func scimNames(ctx context.Context, tx pgx.Tx, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT name FROM cratectl.scim_resources WHERE kind='User' AND id=ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err = rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func scimWriteErr(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return errSCIMUnique
	}
	return err
}

// SCIMCreate provisions a resource; administrators only.
func (s *Store) SCIMCreate(ctx context.Context, i Identity, kind string, d scim.Document) (SCIMResource, error) {
	var out SCIMResource
	k, err := scimKind(kind)
	if err != nil || !scimProvisioning(i) {
		return out, ErrDenied
	}
	id, err := newSCIMID()
	if err != nil {
		return out, err
	}
	name := scimName(k, d)
	_, err = s.mutateIntent(ctx, i, "", "", "scim."+strings.ToLower(kind)+".created", false, func(tx pgx.Tx) (any, int, error) {
		if err := scimCheckMembers(ctx, tx, d); err != nil {
			return nil, 0, err
		}
		raw, _ := json.Marshal(d)
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.scim_resources(tenant,kind,id,name,name_key,document,revision) VALUES($1,$2,$3,$4,lower($4),$5,1)`,
			i.Tenant, kind, id, name, raw); err != nil {
			return nil, 0, scimWriteErr(err)
		}
		names := []string{}
		if kind == "User" {
			names = append(names, name)
		} else if names, err = scimNames(ctx, tx, memberIDs(d)); err != nil {
			return nil, 0, err
		}
		if err := scimReconcile(ctx, tx, i, names); err != nil {
			return nil, 0, err
		}
		if out, err = scimLoad(ctx, tx, kind, id, false); err != nil {
			return nil, 0, err
		}
		rs := []SCIMResource{out}
		if err := scimDecorate(ctx, tx, rs); err != nil {
			return nil, 0, err
		}
		out = rs[0]
		return map[string]any{"kind": kind, "id": id, "name": name}, 201, nil
	})
	return out, err
}

// SCIMGet reads one resource; administrators only.
func (s *Store) SCIMGet(ctx context.Context, i Identity, kind, id string) (SCIMResource, error) {
	var out SCIMResource
	if _, err := scimKind(kind); err != nil || !scimProvisioning(i) {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		r, err := scimLoad(ctx, tx, kind, id, false)
		if err != nil {
			return err
		}
		rs := []SCIMResource{r}
		if err = scimDecorate(ctx, tx, rs); err != nil {
			return err
		}
		out = rs[0]
		return nil
	})
	return out, err
}

// SCIMList returns resources in name order; an exact name filter uses the
// index, other filters evaluate at most SCIMMaxScan resources.
func (s *Store) SCIMList(ctx context.Context, i Identity, kind string, nameEquals *string) ([]SCIMResource, error) {
	out := []SCIMResource{}
	if _, err := scimKind(kind); err != nil || !scimProvisioning(i) {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		q := `SELECT id,name,document,revision,created_at,updated_at FROM cratectl.scim_resources WHERE kind=$1`
		args := []any{kind}
		if nameEquals != nil {
			q += ` AND name_key=lower($2)`
			args = append(args, *nameEquals)
		}
		rows, err := tx.Query(ctx, q+` ORDER BY name_key LIMIT `+strconv.Itoa(SCIMMaxScan+1), args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			r := SCIMResource{Kind: kind}
			var raw []byte
			if err = rows.Scan(&r.ID, &r.Name, &raw, &r.Revision, &r.Created, &r.Updated); err != nil {
				rows.Close()
				return err
			}
			if err = json.Unmarshal(raw, &r.Document); err != nil {
				rows.Close()
				return err
			}
			out = append(out, r)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
		if len(out) > SCIMMaxScan {
			return &scim.Error{Status: 400, Type: "tooMany", Detail: "narrow the listing with a name filter"}
		}
		return scimDecorate(ctx, tx, out)
	})
	return out, err
}

// SCIMUpdate replaces (PUT) or patches (PATCH) a resource; administrators
// only. The change function receives the stored document.
func (s *Store) SCIMUpdate(ctx context.Context, i Identity, kind, id string, change func(scim.Document) (scim.Document, error)) (SCIMResource, error) {
	var out SCIMResource
	k, err := scimKind(kind)
	if err != nil || !scimProvisioning(i) {
		return out, ErrDenied
	}
	_, err = s.mutateIntent(ctx, i, "", "", "scim."+strings.ToLower(kind)+".updated", false, func(tx pgx.Tx) (any, int, error) {
		old, err := scimLoad(ctx, tx, kind, id, true)
		if err != nil {
			return nil, 0, err
		}
		d, err := change(old.Document)
		if err != nil {
			return nil, 0, err
		}
		if err = scimCheckMembers(ctx, tx, d); err != nil {
			return nil, 0, err
		}
		name := scimName(k, d)
		raw, _ := json.Marshal(d)
		if _, err = tx.Exec(ctx, `UPDATE cratectl.scim_resources SET name=$3,name_key=lower($3),document=$4,revision=revision+1,updated_at=clock_timestamp() WHERE kind=$1 AND id=$2`,
			kind, id, name, raw); err != nil {
			return nil, 0, scimWriteErr(err)
		}
		names := []string{}
		if kind == "User" {
			names = append(names, old.Name, name)
		} else {
			changed := scimMembersOf(old.Document)
			for member := range scimMembersOf(d) {
				changed[member] = true
			}
			ids := make([]string, 0, len(changed))
			for member := range changed {
				ids = append(ids, member)
			}
			if names, err = scimNames(ctx, tx, ids); err != nil {
				return nil, 0, err
			}
		}
		if err = scimReconcile(ctx, tx, i, names); err != nil {
			return nil, 0, err
		}
		if out, err = scimLoad(ctx, tx, kind, id, false); err != nil {
			return nil, 0, err
		}
		rs := []SCIMResource{out}
		if err = scimDecorate(ctx, tx, rs); err != nil {
			return nil, 0, err
		}
		out = rs[0]
		return map[string]any{"kind": kind, "id": id, "name": name, "revision": out.Revision}, 200, nil
	})
	return out, err
}

// SCIMDelete deprovisions a resource; administrators only. Deleting an
// account removes it from every group and revokes its credentials.
func (s *Store) SCIMDelete(ctx context.Context, i Identity, kind, id string) error {
	if _, err := scimKind(kind); err != nil || !scimProvisioning(i) {
		return ErrDenied
	}
	_, err := s.mutateIntent(ctx, i, "", "", "scim."+strings.ToLower(kind)+".deleted", false, func(tx pgx.Tx) (any, int, error) {
		old, err := scimLoad(ctx, tx, kind, id, true)
		if err != nil {
			return nil, 0, err
		}
		if _, err = tx.Exec(ctx, `DELETE FROM cratectl.scim_resources WHERE kind=$1 AND id=$2`, kind, id); err != nil {
			return nil, 0, err
		}
		names := []string{}
		if kind == "User" {
			names = append(names, old.Name)
			// Remove the account from every group that lists it.
			if _, err = tx.Exec(ctx, `UPDATE cratectl.scim_resources g SET document=jsonb_set(g.document,'{members}',
  COALESCE((SELECT jsonb_agg(m) FROM jsonb_array_elements(g.document->'members') m WHERE m->>'value'<>$1),'[]'::jsonb)),revision=revision+1,updated_at=clock_timestamp()
 WHERE g.kind='Group' AND g.document->'members' @> jsonb_build_array(jsonb_build_object('value',$1::text))`, id); err != nil {
				return nil, 0, err
			}
		} else if names, err = scimNames(ctx, tx, memberIDs(old.Document)); err != nil {
			return nil, 0, err
		}
		if kind == "User" {
			if err = scimReconcileDeleted(ctx, tx, i, old.Name); err != nil {
				return nil, 0, err
			}
		} else if err = scimReconcile(ctx, tx, i, names); err != nil {
			return nil, 0, err
		}
		return map[string]any{"kind": kind, "id": id, "name": old.Name}, 204, nil
	})
	return err
}

// scimReconcileDeleted revokes every credential of a deleted account.
func scimReconcileDeleted(ctx context.Context, tx pgx.Tx, i Identity, name string) error {
	actor := strings.ToLower(name)
	if !actorName.MatchString(actor) {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT cratectl.scim_revoke_actor($1,$2,'none')`, i.CredentialHash, actor)
	return err
}

// SCIMRoleMappings returns group-name to role mappings; administrators only.
func (s *Store) SCIMRoleMappings(ctx context.Context, i Identity) (map[string]string, error) {
	out := map[string]string{}
	if i.Role != "admin" {
		return out, ErrDenied
	}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT group_key,role FROM cratectl.scim_role_mappings ORDER BY group_key LIMIT 1000`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g, r string
			if err = rows.Scan(&g, &r); err != nil {
				return err
			}
			out[g] = r
		}
		return rows.Err()
	})
	return out, err
}

// SetSCIMRoleMappings replaces the mappings and reconciles every account in
// a group whose mapping changed; administrators only.
func (s *Store) SetSCIMRoleMappings(ctx context.Context, i Identity, key, fingerprint string, mappings map[string]string) (Result, error) {
	if i.Role != "admin" {
		return Result{}, ErrDenied
	}
	if len(mappings) > 1000 {
		return Result{}, ErrConflict
	}
	clean := map[string]string{}
	for g, r := range mappings {
		g = strings.ToLower(strings.TrimSpace(g))
		if g == "" || len(g) > 1024 || scimRanks[r] == 0 {
			return Result{}, ErrConflict
		}
		clean[g] = r
	}
	return s.mutateIntent(ctx, i, key, fingerprint, "scim.roles.updated", false, func(tx pgx.Tx) (any, int, error) {
		old := map[string]string{}
		rows, err := tx.Query(ctx, `SELECT group_key,role FROM cratectl.scim_role_mappings`)
		if err != nil {
			return nil, 0, err
		}
		for rows.Next() {
			var g, r string
			if err = rows.Scan(&g, &r); err != nil {
				rows.Close()
				return nil, 0, err
			}
			old[g] = r
		}
		rows.Close()
		if _, err = tx.Exec(ctx, `DELETE FROM cratectl.scim_role_mappings`); err != nil {
			return nil, 0, err
		}
		changed := []string{}
		for g, r := range clean {
			if _, err = tx.Exec(ctx, `INSERT INTO cratectl.scim_role_mappings(tenant,group_key,role) VALUES($1,$2,$3)`, i.Tenant, g, r); err != nil {
				return nil, 0, err
			}
			if old[g] != r {
				changed = append(changed, g)
			}
		}
		for g := range old {
			if _, ok := clean[g]; !ok {
				changed = append(changed, g)
			}
		}
		names := []string{}
		for _, g := range changed {
			var raw []byte
			err := tx.QueryRow(ctx, `SELECT document FROM cratectl.scim_resources WHERE kind='Group' AND name_key=$1`, g).Scan(&raw)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, 0, err
			}
			var d scim.Document
			if err = json.Unmarshal(raw, &d); err != nil {
				return nil, 0, err
			}
			more, err := scimNames(ctx, tx, memberIDs(d))
			if err != nil {
				return nil, 0, err
			}
			names = append(names, more...)
		}
		if err = scimReconcile(ctx, tx, i, names); err != nil {
			return nil, 0, err
		}
		return map[string]any{"mappings": clean}, 200, nil
	})
}

// scimProvisioning reports whether i may provision SCIM accounts and groups:
// an administrator or a provisioning credential, which reaches nothing else.
func scimProvisioning(i Identity) bool {
	return i.Role == "admin" || i.Role == "provisioner"
}
