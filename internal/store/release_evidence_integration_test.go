//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Release evidence reads its journal events through the selection indexes:
// with sequential scans disabled, both event queries plan as index scans,
// which shows their predicates and expressions match the partial indexes.
func TestReleaseEvidenceSelectsEventsThroughIndexes(t *testing.T) {
	s, ctx, i, _ := npmTestStore(t)
	for query, index := range map[string]string{
		`SELECT sequence FROM cratectl.events WHERE (payload::jsonb->>'kind') IN ` + releaseEventKinds +
			` AND ((payload::jsonb->'data')->>'name')='app' AND ((payload::jsonb->'data')->>'version')='1.0' ORDER BY sequence`: "events_release_selection",
		`SELECT sequence FROM cratectl.events WHERE (payload::jsonb->>'kind') IN ` + assessmentEventKinds +
			` AND ((payload::jsonb->'data')->>'repository')='builds' AND ((payload::jsonb->'data')->>'path')='app.tar' ORDER BY sequence DESC`: "events_assessment_selection",
	} {
		err := s.Tx(ctx, i, false, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
				return err
			}
			var plan []byte
			if err := tx.QueryRow(ctx, `EXPLAIN (FORMAT JSON) `+query).Scan(&plan); err != nil {
				return err
			}
			var decoded any
			if json.Unmarshal(plan, &decoded) != nil || !strings.Contains(string(plan), `"Index Name": "`+index+`"`) {
				t.Fatal("the evidence query does not use", index, string(plan))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
