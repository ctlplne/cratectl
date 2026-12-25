// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// ErrChangedSince refuses a change of something that the journal shows as changed
// after the sequence that the caller knows.
var ErrChangedSince = errors.New("changed since that journal entry")

type unchangedContext struct{}

type unchanged struct {
	since   int64
	checked bool
}

// UnchangedSince makes the change under the context depend on the journal: it
// happens only if nobody has changed the same thing after sequence (ADR 0265).
func UnchangedSince(ctx context.Context, sequence int64) context.Context {
	return context.WithValue(ctx, unchangedContext{}, &unchanged{since: sequence})
}

// subjectKeys are the parts of a journal record that say what it is about.
// Changes of one kind with the same values change the same thing.
var subjectKeys = []string{"repository", "actor", "team", "name", "stage", "queue", "feed", "path"}

// settingsKinds all change a repository's settings, which one request can replace
// as a whole.
var settingsKinds = []string{"repository.configuration.changed", "repository.quota.changed", "repository.signature_policy.changed", "repository.vulnerability_policy.changed"}

// unchangedInTx checks the first change that a request journals. What else the
// request journals belongs to it.
func unchangedInTx(ctx context.Context, tx pgx.Tx, kind string, data any) error {
	u, _ := ctx.Value(unchangedContext{}).(*unchanged)
	if u == nil || u.checked {
		return nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	var record map[string]any
	_ = json.Unmarshal(raw, &record)
	subject := map[string]any{}
	for _, key := range subjectKeys {
		if value, ok := record[key].(string); ok {
			subject[key] = value
		}
	}
	kinds := []string{kind}
	if slices.Contains(settingsKinds, kind) {
		kinds = settingsKinds
	}
	var changed bool
	// An entry that the journal does not have yet belongs to another tenant or to a
	// database that was restored since.
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM cratectl.events WHERE sequence>$1 AND payload::jsonb->>'kind'=ANY($2) AND payload::jsonb->'data' @> $3)
 OR $1>COALESCE((SELECT max(sequence) FROM cratectl.events),0)`, u.since, kinds, subject).Scan(&changed); err != nil {
		return err
	}
	if changed {
		return ErrChangedSince
	}
	u.checked = true
	return nil
}
