//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// A reader that observed a ready cache entry can find a sibling refresh
// started before its readback transaction runs. It must join that fill like a
// contender on a live lease, not fail the request as busy.
//
// The test holds the reader inside its observation: that transaction's
// snapshot is taken by its first statement (the schema gate), so it still
// sees the entry ready, while the sibling's lease commits before the
// readback transaction, and its snapshot, begins.
func TestProxyReadbackJoinsRefreshStartedAfterReadyObservation(t *testing.T) {
	s, d, _, i := schemaServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c, files := goOriginBytes(t)
	origin := goOriginStandIn(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		data, ok := files[strings.TrimPrefix(r.URL.Path, "/go/source/"+c.Prefix()+".")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write(data)
	}))
	repo := goCallerRepository(t, s, i, origin.URL, store.CacheSettings{FreshSeconds: 60, StaleSeconds: 60}, false)
	s.ProxyLease = 10 * time.Second
	p := c.Prefix() + ".zip"
	first, err := s.resolve(ctx, i, repo, p, false)
	if err != nil || first.cache != "filled" {
		t.Fatal("initial fill", err, first.cache)
	}

	owner, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	sibling, err := pgx.Connect(ctx, d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer sibling.Close(context.Background())
	// Hold the reader in its observation of the cache entry.
	lock, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback(context.Background())
	if _, err = lock.Exec(ctx, `LOCK TABLE cratectl.retrievals IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		resolved resolvedArtifact
		err      error
	}
	done := make(chan outcome, 1)
	go func() {
		resolved, err := s.resolve(ctx, i, repo, p, false)
		done <- outcome{resolved, err}
	}()
	for {
		var waiting bool
		if err = sibling.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE relation='cratectl.retrievals'::regclass AND NOT granted)`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case o := <-done:
			t.Fatal("reader finished without reading the artifact", o.err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	// A sibling takes a live refresh lease while the reader waits; it
	// commits before the reader's readback begins.
	tag, err := lock.Exec(ctx, `UPDATE cratectl.retrievals SET state='fetching',generation=generation+1,lease_token='sibling',lease_until=clock_timestamp()+interval '30 seconds' WHERE tenant=$1 AND repository='source' AND path=$2 AND state='ready'`, i.Tenant, p)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("sibling refresh lease", err)
	}
	if err = lock.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case o := <-done:
		t.Fatal("reader failed instead of joining the sibling refresh", o.err)
	case <-time.After(700 * time.Millisecond):
	}
	// The sibling abandons its lease; the waiting reader takes over and fills
	// the same bytes itself.
	if tag, err = sibling.Exec(ctx, `UPDATE cratectl.retrievals SET lease_until=clock_timestamp() WHERE tenant=$1 AND repository='source' AND path=$2 AND lease_token='sibling'`, i.Tenant, p); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("sibling abandonment", err)
	}
	o := <-done
	if o.err != nil || o.resolved.artifact.Digest != first.artifact.Digest || o.resolved.cache != "filled" {
		t.Fatal("reader after the sibling refresh", o.err, o.resolved.artifact.Digest, o.resolved.cache)
	}
}
