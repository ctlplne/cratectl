//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A change that names what its caller has read is made only if nobody has changed
// the same thing since. Changes of other things do not matter, and neither do the
// caller's own later ones if it reads again. A repository's settings, quota and
// policies are one thing. A sequence that the journal does not have is refused.
func TestAChangeDependsOnWhatItsCallerRead(t *testing.T) {
	s, ctx, admin, _, _ := retentionFixture(t)
	for _, name := range []string{"one", "two"} {
		if _, err := s.Mutate(ctx, admin, "", "", "repository.created", func(tx pgx.Tx) (any, int, error) {
			r := Repository{Name: name, Format: "generic"}
			return r, 201, CreateRepository(ctx, tx, admin, r)
		}); err != nil {
			t.Fatal(err)
		}
	}
	head := func() int64 {
		t.Helper()
		var sequence int64
		if err := s.Tx(ctx, admin, false, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT max(sequence) FROM cratectl.events`).Scan(&sequence)
		}); err != nil {
			t.Fatal(err)
		}
		return sequence
	}
	labels := func(ctx context.Context, repo, value string) error {
		return s.SetRepositoryLabels(ctx, admin, repo, map[string]string{"value": value})
	}
	grant := func(ctx context.Context, actor string) error {
		_, err := s.Mutate(ctx, admin, "", "", "repository.grant.changed", func(tx pgx.Tx) (any, int, error) {
			answer, err := SetRepositoryGrant(ctx, tx, admin, "one", Grant{Actor: actor, Read: true})
			return answer, 200, err
		})
		return err
	}
	read := head()
	since := func() context.Context { return UnchangedSince(ctx, read) }
	expect := func(want error, err error, what string) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatal(what, "gave", err, "want", want)
		}
	}
	expect(nil, labels(since(), "one", "first"), "labels that nobody changed")
	expect(ErrChangedSince, labels(since(), "one", "second"), "labels that were changed since")
	if current, err := s.RepositoryLabels(ctx, admin, "one"); err != nil || current["value"] != "first" {
		t.Fatal("a refused change was made", current, err)
	}
	expect(nil, labels(since(), "two", "first"), "labels of another repository")
	expect(nil, grant(since(), "reader"), "the first grant")
	expect(nil, grant(since(), "writer"), "a grant of somebody else")
	expect(ErrChangedSince, grant(since(), "reader"), "the same grant")
	quota := func(ctx context.Context) error {
		_, err := s.SetRepositoryQuota(ctx, admin, "one", RepositoryQuota{MaxArtifacts: 5})
		return err
	}
	expect(nil, quota(since()), "the first quota")
	expect(ErrChangedSince, quota(since()), "the same quota")
	expect(ErrChangedSince, s.SetVulnerabilityPolicy(since(), admin, "one", nil, time.Now()), "a policy after the quota, as both are settings")
	read = head()
	expect(nil, labels(since(), "one", "second"), "labels that were read again")
	expect(ErrChangedSince, labels(UnchangedSince(ctx, head()+1), "one", "third"), "an entry that does not exist")
	expect(nil, labels(ctx, "one", "third"), "a change that depends on nothing")
}
