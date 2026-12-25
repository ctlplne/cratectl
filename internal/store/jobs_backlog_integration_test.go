//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A tenant with a long history and a long backlog. Claiming a job reads one or
// two, and the capacity check of a publication reads only what waits, through
// the index for both. A lane whose jobs do not wait reads the others once.
func TestALongBacklogCostsNeitherClaimsNorPublications(t *testing.T) {
	_, s, owner, token, _ := schemaFixture(t)
	ctx := context.Background()
	i, err := s.Authenticate(ctx, token)
	if err != nil {
		t.Fatal(err)
	}
	const finished, waiting = 30000, 10000
	for _, statement := range []string{
		`INSERT INTO cratectl.events(tenant,sequence,payload,previous_hash,hash) SELECT $1,n+100,'{}','','x' FROM generate_series(1,$2::int+$3::int) n`,
		`INSERT INTO cratectl.jobs(tenant,sequence,task,queue,kind,payload,state,available_at) SELECT $1,n+100,'backlog:'||q.queue,q.queue,q.kind,'{}',CASE WHEN n<=$2::int THEN 'succeeded' ELSE 'pending' END,clock_timestamp()-interval '1 hour'+n*interval '1 ms'
 FROM generate_series(1,$2::int+$3::int) n,(VALUES('events','artifact.published'),('integrity','artifact.integrity')) q(queue,kind)`,
	} {
		if _, err := owner.Exec(ctx, statement, i.Tenant, finished, waiting); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(ctx, `ANALYZE cratectl.jobs`); err != nil {
		t.Fatal(err)
	}

	type node struct {
		Index   string  `json:"Index Name"`
		Rows    float64 `json:"Actual Rows"`
		Loops   float64 `json:"Actual Loops"`
		Removed float64 `json:"Rows Removed by Filter"`
		Plans   []node
	}
	undo := errors.New("undo")
	read := func(query, queue string) (rows float64) {
		t.Helper()
		err := s.Tx(ctx, i, true, func(tx pgx.Tx) error {
			var raw []byte
			if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, FORMAT JSON) `+query, queue).Scan(&raw); err != nil {
				return err
			}
			var plans []struct{ Plan node }
			if err := json.Unmarshal(raw, &plans); err != nil {
				return err
			}
			var walk func(node)
			walk = func(n node) {
				if len(n.Plans) == 0 {
					if n.Index != "jobs_ready_idx" {
						t.Errorf("%s reads %q: %s", queue, n.Index, raw)
					}
					rows += (n.Rows + n.Removed) * n.Loops
				}
				for _, p := range n.Plans {
					walk(p)
				}
			}
			walk(plans[0].Plan)
			return undo
		})
		if !errors.Is(err, undo) {
			t.Fatal(err)
		}
		return rows
	}
	for _, queue := range []string{"events", "integrity"} {
		if n := read(outstandingQuery, queue); n != waiting && n != waiting+1 { // the fixture's own event waits too
			t.Error("the capacity check of", queue, "reads", n, "jobs")
		}
	}
	for lane, most := range map[string]float64{ProjectionLane: 5, VerificationLane: 5, DeliveryLane: waiting + 5, StorageLane: waiting + 5, "maintenance": 5} {
		queue, jobs := laneJobs(lane)
		if n := read(claimQuery+jobs+claimOrder, queue); n > most {
			t.Error("a claim of", lane, "reads", n, "jobs")
		}
		if n := read(runningQuery+jobs, queue); n > waiting+1 {
			t.Error("the running jobs of", lane, "read", n, "jobs")
		}
	}

	begun := time.Now()
	const publications = 20
	for n := range publications {
		if _, err := s.Mutate(ctx, i, "", "", "words.changed", func(pgx.Tx) (any, int, error) { return n, 200, nil }); err != nil {
			t.Fatal(err)
		}
	}
	t.Log(publications, "changes beside", waiting, "waiting and", finished, "finished jobs took", time.Since(begun).Round(time.Millisecond))
	if strings.Count(claimQuery, outstandingJob) != 1 || strings.Count(outstandingQuery, outstandingJob) != 1 {
		t.Error("a query does not spell out the condition of its index")
	}
}
