//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Everybody's selectors on a repository are listed page by page, by actor and
// selector, to administrators and owners only.
func TestSelectorsOfEveryActorAreListed(t *testing.T) {
	s, ctx, admin, _, _ := retentionFixture(t)
	if err := s.Tx(ctx, admin, true, func(tx pgx.Tx) error {
		return CreateRepository(ctx, tx, admin, Repository{Name: "listed", Format: "generic", Access: "restricted"})
	}); err != nil {
		t.Fatal(err)
	}
	for _, actor := range []string{"zoe", "adam"} {
		if err := s.SetPathGrants(ctx, admin, "listed", actor, []PathSelector{{Selector: "b/"}, {Selector: "a file", Write: true}, {Selector: "Z"}}); err != nil {
			t.Fatal(err)
		}
	}
	got, after := []ActorSelector{}, ActorSelector{}
	for pages := 1; ; pages++ {
		items, more, err := s.AllPathGrants(ctx, admin, "listed", after, 4)
		if err != nil || pages > 2 {
			t.Fatal(pages, err)
		}
		if got = append(got, items...); !more {
			break
		}
		after = items[len(items)-1]
	}
	if fmt.Sprint(got) != "[{adam {Z false}} {adam {a file true}} {adam {b/ false}} {zoe {Z false}} {zoe {a file true}} {zoe {b/ false}}]" {
		t.Fatal(got)
	}
	if items, more, err := s.AllPathGrants(ctx, admin, "retained", ActorSelector{}, 4); err != nil || more || len(items) != 0 {
		t.Fatal("selectors of another repository", items, more, err)
	}
	reader := admin
	reader.Actor, reader.Role, reader.CredentialHash = "zoe", "reader", ""
	if _, _, err := s.AllPathGrants(ctx, reader, "listed", ActorSelector{}, 4); !errors.Is(err, ErrDenied) {
		t.Fatal("a reader saw who has access", err)
	}
	if _, _, err := s.AllPathGrants(ctx, admin, "listed", ActorSelector{}, 0); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
}
