// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"context"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	"ctlplne.dev/cratectl/internal/store"
)

// journalCheckpointInterval bounds how stale a tenant's storage checkpoint
// may become while its journal is idle, and journalCheckpointSpacing how
// often a busy journal is checkpointed (ADR 0079).
const (
	journalCheckpointInterval = time.Minute
	journalCheckpointSpacing  = time.Second
)

// journalCheckpoints records storage-side journal checkpoints for every
// identity: soon after an event projection and at least once a minute.
type journalCheckpoints struct {
	nudges chan string
}

func newJournalCheckpoints(o Options) *journalCheckpoints {
	return &journalCheckpoints{nudges: make(chan string, 4*len(o.Identities))}
}

// nudge asks for a checkpoint soon; a full channel already has one pending.
func (c *journalCheckpoints) nudge(tenant string) {
	select {
	case c.nudges <- tenant:
	default:
	}
}

func (c *journalCheckpoints) run(ctx context.Context, db *store.Store, objects *blob.Local, o Options, emit func(Notice)) {
	identities := map[string]store.WorkerIdentity{}
	for _, i := range o.Identities {
		identities[i.Tenant] = i
	}
	last := map[string]time.Time{}
	reported := map[string]string{}
	record := func(i store.WorkerIdentity) {
		last[i.Tenant] = time.Now()
		var state string
		root, e := objects.InventoryRoot(i.Tenant)
		if e == nil {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			state, e = db.RecordJournalCheckpoint(ctx, i, objects, root)
			cancel()
		}
		code := ""
		switch {
		case ctx.Err() != nil:
			return
		case e != nil:
			code = "journal_checkpoint_unavailable"
		case state == "diverged":
			code = "journal_diverged"
		}
		if code != reported[i.Tenant] {
			reported[i.Tenant] = code
			if code != "" {
				emit(Notice{Tenant: i.Tenant, Queue: "journal", State: code})
			}
		}
	}
	for _, i := range o.Identities {
		record(i)
	}
	ticker := time.NewTicker(journalCheckpointSpacing)
	defer ticker.Stop()
	pending := map[string]bool{}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case tenant := <-c.nudges:
			pending[tenant] = true
		case now := <-ticker.C:
			for _, i := range o.Identities {
				if since := now.Sub(last[i.Tenant]); pending[i.Tenant] && since >= journalCheckpointSpacing || since >= journalCheckpointInterval {
					delete(pending, i.Tenant)
					record(identities[i.Tenant])
				}
			}
		}
	}
}
