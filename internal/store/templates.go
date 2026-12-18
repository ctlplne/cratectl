// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// MaxTemplates bounds a tenant's repository templates.
const MaxTemplates = 256

// MaxTemplateGrants bounds the grants a template gives each repository.
const MaxTemplateGrants = 64

// TemplateGrant is a repository grant a template gives each repository
// created from it. Write authority requires read authority.
type TemplateGrant struct {
	Actor string `json:"actor"`
	Read  bool   `json:"read"`
	Write bool   `json:"write"`
}

// TemplateAccess is the access a template gives each repository created from
// it: grants, which matter for restricted repositories, and owners, who
// manage grants, review policy and labels without content access. Both are
// applied in the creating transaction and recorded with the creation.
type TemplateAccess struct {
	Grants []TemplateGrant `json:"grants,omitempty"`
	Owners []string        `json:"owners,omitempty"`
}

func (a TemplateAccess) valid() bool {
	if len(a.Grants) > MaxTemplateGrants || len(a.Owners) > MaxOwners {
		return false
	}
	seen := map[string]bool{}
	for _, g := range a.Grants {
		if !Name.MatchString(g.Actor) || seen[g.Actor] || !g.Read {
			return false
		}
		seen[g.Actor] = true
	}
	owners := map[string]bool{}
	for _, actor := range a.Owners {
		if !Name.MatchString(actor) || owners[actor] {
			return false
		}
		owners[actor] = true
	}
	return true
}

// ApplyTemplateAccessInTx gives a new repository its template's grants and
// owners in its creating transaction.
func ApplyTemplateAccessInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string, access TemplateAccess) error {
	if !access.valid() {
		return ErrConflict
	}
	for _, g := range access.Grants {
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_grants(tenant,repository,actor,can_read,can_write) VALUES($1,$2,$3,$4,$5)`, i.Tenant, repo, g.Actor, g.Read, g.Write); err != nil {
			return err
		}
	}
	owners := slices.Clone(access.Owners)
	slices.Sort(owners)
	for _, actor := range owners {
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_owners(tenant,repository,actor) VALUES($1,$2,$3)`, i.Tenant, repo, actor); err != nil {
			return err
		}
	}
	return nil
}

// RepositoryTemplate is a named repository definition, with labels, that
// administrators instantiate into new repositories. Changing or deleting a
// template never changes repositories already created from it.
type RepositoryTemplate struct {
	Name       string            `json:"name"`
	Definition Repository        `json:"definition"`
	Labels     map[string]string `json:"labels"`
	Access     TemplateAccess    `json:"access"`
	Revision   int64             `json:"revision"`
}

// ValidTemplate checks a template's definition as a repository and its labels.
func ValidTemplate(t RepositoryTemplate) bool {
	r := t.Definition
	r.Name = t.Name
	return Name.MatchString(t.Name) && t.Definition.Name == "" && t.Definition.SourceRevision == 0 && ValidateRepository(&r) == nil && validPairs(t.Labels, MaxLabels, maxLabelValue) &&
		t.Access.valid()
}

// SetRepositoryTemplate creates or replaces a template; administrators only.
func (s *Store) SetRepositoryTemplate(ctx context.Context, i Identity, t RepositoryTemplate) (RepositoryTemplate, error) {
	if i.Role != "admin" {
		return t, ErrDenied
	}
	if t.Labels == nil {
		t.Labels = map[string]string{}
	}
	if !ValidTemplate(t) {
		return t, ErrConflict
	}
	definition, err := json.Marshal(t.Definition)
	if err != nil {
		return t, err
	}
	labels, err := json.Marshal(t.Labels)
	if err != nil {
		return t, err
	}
	access, err := json.Marshal(t.Access)
	if err != nil {
		return t, err
	}
	_, err = s.Mutate(ctx, i, "", "", "repository.template.changed", func(tx pgx.Tx) (any, int, error) {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM cratectl.repository_templates WHERE name<>$1`, t.Name).Scan(&count); err != nil {
			return nil, 0, err
		}
		if count >= MaxTemplates {
			return nil, 0, ErrConflict
		}
		if err := tx.QueryRow(ctx, `INSERT INTO cratectl.repository_templates(tenant,name,definition,labels,access,revision) VALUES($1,$2,$3,$4,$5,1)
 ON CONFLICT(tenant,name) DO UPDATE SET definition=excluded.definition,labels=excluded.labels,access=excluded.access,revision=cratectl.repository_templates.revision+1 RETURNING revision`, i.Tenant, t.Name, definition, labels, access).Scan(&t.Revision); err != nil {
			return nil, 0, err
		}
		return t, 200, nil
	})
	return t, err
}

// RepositoryTemplateByName reads one template; administrators only.
func (s *Store) RepositoryTemplateByName(ctx context.Context, i Identity, name string) (RepositoryTemplate, error) {
	var t RepositoryTemplate
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		var err error
		t, err = templateInTx(ctx, tx, i, name)
		return err
	})
	return t, err
}

func templateInTx(ctx context.Context, tx pgx.Tx, i Identity, name string) (RepositoryTemplate, error) {
	t := RepositoryTemplate{Name: name}
	if i.Role != "admin" {
		return t, ErrDenied
	}
	var definition, labels, access []byte
	err := tx.QueryRow(ctx, `SELECT definition,labels,access,revision FROM cratectl.repository_templates WHERE name=$1`, name).Scan(&definition, &labels, &access, &t.Revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, ErrNotFound
	}
	if err != nil {
		return t, err
	}
	if json.Unmarshal(definition, &t.Definition) != nil || json.Unmarshal(labels, &t.Labels) != nil || json.Unmarshal(access, &t.Access) != nil || !t.Access.valid() {
		return t, errors.New("invalid durable repository template")
	}
	return t, nil
}

// RepositoryTemplates lists a tenant's templates; administrators only.
func (s *Store) RepositoryTemplates(ctx context.Context, i Identity) ([]RepositoryTemplate, error) {
	out := []RepositoryTemplate{}
	err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
		if i.Role != "admin" {
			return ErrDenied
		}
		rows, err := tx.Query(ctx, `SELECT name FROM cratectl.repository_templates ORDER BY name COLLATE "C" LIMIT $1`, MaxTemplates)
		if err != nil {
			return err
		}
		names := []string{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			names = append(names, name)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, name := range names {
			t, err := templateInTx(ctx, tx, i, name)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return nil
	})
	return out, err
}

// DeleteRepositoryTemplate removes a template; repositories created from it
// are unchanged.
func (s *Store) DeleteRepositoryTemplate(ctx context.Context, i Identity, name string) error {
	if i.Role != "admin" {
		return ErrDenied
	}
	_, err := s.Mutate(ctx, i, "", "", "repository.template.deleted", func(tx pgx.Tx) (any, int, error) {
		tag, err := tx.Exec(ctx, `DELETE FROM cratectl.repository_templates WHERE name=$1`, name)
		if err != nil {
			return nil, 0, err
		}
		if tag.RowsAffected() == 0 {
			return nil, 0, ErrNotFound
		}
		return map[string]any{"name": name, "deleted": true}, 200, nil
	})
	return err
}

// LabelRepositoryInTx sets a new repository's labels in its creating
// transaction.
func LabelRepositoryInTx(ctx context.Context, tx pgx.Tx, i Identity, repo string, labels map[string]string) error {
	for key, value := range labels {
		if _, err := tx.Exec(ctx, `INSERT INTO cratectl.repository_labels(tenant,repository,key,value) VALUES($1,$2,$3,$4)`, i.Tenant, repo, key, value); err != nil {
			return err
		}
	}
	return nil
}
