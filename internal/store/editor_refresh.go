// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var errEditorRefreshing = errors.New("editor source revalidation in progress")

// The same editor may fetch a manifest, an archive and a dependency in
// parallel. A no-cache source can finish another successful revalidation
// between discovery and file publication. Only already admitted requests
// can follow it. Each caller must still verify the exact catalog digest
// and (for files) the binding to the original pinned bytes in this tx.
func checkEditorGeneration(ctx context.Context, tx pgx.Tx, repo Repository, path string, admissions []NativeAdmission) error {
	state, err := nativeCatalogRetrieval(ctx, tx, repo.Name, path)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSourceChanged
	}
	if err != nil {
		return err
	}
	if state.SourceRevision != repo.SourceRevision {
		return ErrSourceChanged
	}
	if state.State == "failed" && state.StalePermitted() && nativeGenerationAdmitted(state, admissions, true) {
		return nil
	}
	for _, a := range admissions {
		if a.Repository != repo.Name || a.Path != path || a.Stale || a.Generation <= 0 || a.Generation > state.Generation {
			continue
		}
		if state.State == "fetching" && state.LeaseUntil.After(state.Now) {
			return errEditorRefreshing
		}
		if state.State == "ready" && state.LastError == "" && (state.LastStatus == 200 || state.LastStatus == 304) {
			return nil
		}
	}
	return ErrSourceChanged
}

// Release the entire transaction before waiting. The other reader needs
// to commit a new generation before a fresh snapshot can see it.
func waitForEditorRefresh(ctx context.Context, attempt func() error) error {
	for n := 0; ; n++ {
		err := attempt()
		if !errors.Is(err, errEditorRefreshing) || n >= 15 {
			return err
		}
		delay := time.NewTimer(10 * time.Millisecond << min(n, 4))
		select {
		case <-ctx.Done():
			delay.Stop()
			return ctx.Err()
		case <-delay.C:
		}
	}
}

func (s *Store) editorRead(ctx context.Context, i Identity, fn func(pgx.Tx) error) error {
	err := waitForEditorRefresh(ctx, func() error { return s.Tx(ctx, i, false, fn) })
	if errors.Is(err, errEditorRefreshing) {
		return ErrBusy
	}
	return err
}

func (s *Store) CompleteEditorRetrieval(ctx context.Context, i Identity, lease Retrieval, result RetrievalResult) error {
	err := waitForEditorRefresh(ctx, func() error { return s.CompleteRetrieval(ctx, i, lease, result) })
	if !errors.Is(err, errEditorRefreshing) {
		return err
	}
	// Release the archive lease without publishing the bytes. A slow source
	// cannot tie up the tenant's fill slots indefinitely.
	if err := s.CompleteRetrieval(ctx, i, lease, RetrievalResult{Failure: "editor_refresh_timeout"}); err != nil {
		return err
	}
	return ErrBusy
}
