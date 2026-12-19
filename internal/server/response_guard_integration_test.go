//go:build integration && (darwin || linux)

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/spans"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// transactionCounter records a traced request's child spans.
type transactionCounter struct {
	mu    sync.Mutex
	names []string
}

func (c *transactionCounter) Record(name string, _ int, _, _ time.Time, _ bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.names = append(c.names, name)
}

func (c *transactionCounter) count(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, recorded := range c.names {
		if recorded == name {
			n++
		}
	}
	return n
}

// A plain hosted read whose bytes the verified-read cache vouched for spends
// no time hashing, so its selection at the request's source snapshot is the
// response guard's check and the guard's transaction is skipped (ADR 0199): a
// warm read takes two gated transactions, the request's own repository read
// and the selection. A read that hashes still runs the guard, and a selection
// at a stale source snapshot is refused whether or not anything was hashed.
func TestHostedReadSkipsTheGuardOnlyWhenNothingWasHashed(t *testing.T) {
	s, _, token, i := schemaServer(t)
	api := lifecycleHTTP(t, s, token)
	ctx := context.Background()
	if w := api("POST", "/api/v1/repositories", map[string]string{"name": "guarded", "format": "generic"}, "create-guarded"); w.Code != 201 {
		t.Fatal(w.Body.String())
	}
	body := []byte("guarded hosted bytes")
	if w := repairBytes(t, s, token, "PUT", "/r/guarded/file.bin", "", body); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	get := func() (int, int, []byte) {
		t.Helper()
		counter := &transactionCounter{}
		r := httptest.NewRequest("GET", "/r/guarded/file.bin", nil).WithContext(spans.With(ctx, counter))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code, counter.count("db.transaction"), w.Body.Bytes()
	}
	// A file changed within the racy window is hashed on every read.
	if code, transactions, got := get(); code != 200 || transactions != 3 || !bytes.Equal(got, body) {
		t.Fatal("a read that hashed skipped its guard", code, transactions)
	}
	time.Sleep(2100 * time.Millisecond)
	if code, transactions, _ := get(); code != 200 || transactions != 3 {
		t.Fatal("the first full check skipped its guard", code, transactions)
	}
	if code, transactions, got := get(); code != 200 || transactions != 2 || !bytes.Equal(got, body) {
		t.Fatal("a read the cache vouched for still ran the guard", code, transactions)
	}
	// The request's repository read is its source snapshot. Once the source
	// configuration has changed, a vouched read selected at the older
	// snapshot is refused rather than served without a guard.
	stale, err := s.DB.Repository(ctx, i, "guarded")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DB.Tx(ctx, i, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET source_revision=source_revision+1 WHERE name='guarded'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	counter := &transactionCounter{}
	r := httptest.NewRequest("GET", "/r/guarded/file.bin", nil).WithContext(spans.With(ctx, counter))
	w := httptest.NewRecorder()
	s.serveArtifact(w, r, i, stale, "file.bin")
	if w.Code != 503 || counter.count("db.transaction") != 1 {
		t.Fatal("a vouched read at a stale source snapshot was served", w.Code, counter.count("db.transaction"))
	}
	fresh, err := s.DB.Repository(ctx, i, "guarded")
	if err != nil || fresh.SourceRevision != stale.SourceRevision+1 {
		t.Fatal("setup: the source revision did not advance", err)
	}
	if code, transactions, got := get(); code != 200 || transactions != 2 || !bytes.Equal(got, body) {
		t.Fatal("a vouched read at the current snapshot was not served", code, transactions)
	}
	if _, err := s.resolveServed(ctx, i, stale, "file.bin", false); err != store.ErrSourceChanged {
		t.Fatal("a hosted selection at a stale snapshot was not refused", err)
	}
}
