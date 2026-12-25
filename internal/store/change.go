// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// ErrKeyReused reports an Idempotency-Key that its caller used for another
// request before. It is a conflict like others, with an advice of its own.
var ErrKeyReused = fmt.Errorf("%w: the idempotency key was used for another request", ErrConflict)

// A Change carries one management request to the one change that it makes and
// journals (ADR 0254). The answer is recorded in the change's own transaction,
// so a request that is repeated with its key gets the same answer and changes
// nothing, also after the first answer was lost with the server.
type Change struct {
	// Key is the caller's Idempotency-Key, or empty.
	Key string
	// Fingerprint identifies the request that the key belongs to. It is asked
	// for when the change begins, after the request was read.
	Fingerprint func() (string, error)

	result Result
	made   bool
}

// Answer returns what the change answers, once it is made or was found made.
func (c *Change) Answer() (Result, bool) { return c.result, c.made }

type changeContext struct{}

// WithChange makes c the change that a store method makes under the context.
func WithChange(ctx context.Context, c *Change) context.Context {
	return context.WithValue(ctx, changeContext{}, c)
}

// apart makes a change that is not the request's own, such as the record of a
// refusal. It takes neither the key nor the answer, and depends on nothing.
func apart(ctx context.Context) context.Context {
	return context.WithValue(context.WithValue(ctx, changeContext{}, (*Change)(nil)), unchangedContext{}, (*unchanged)(nil))
}

func changeOf(ctx context.Context) *Change {
	c, _ := ctx.Value(changeContext{}).(*Change)
	return c
}

// begin returns the key and fingerprint to record. A request makes one change:
// a second one could not be repeated with it.
func (c *Change) begin() (key, fingerprint string, err error) {
	if c.made {
		return "", "", errors.New("a management request makes one change")
	}
	if c.Key == "" {
		return "", "", nil
	}
	fingerprint, err = c.Fingerprint()
	return c.Key, fingerprint, err
}

func (c *Change) finish(result Result) { c.result, c.made = result, true }

// answered is a change whose answer differs from what the journal records.
type answered struct{ event, answer any }

// Repeated finds the answer of a request whose work is more than one
// transaction, such as a replication pass, before that work begins. The work
// records its answer with recordAnswerInTx when it ends.
func (s *Store) Repeated(ctx context.Context, i Identity) (bool, error) {
	c := changeOf(ctx)
	if c == nil {
		return false, nil
	}
	key, fingerprint, err := c.begin()
	if err != nil || key == "" {
		return false, err
	}
	result, found, err := s.ReplayMutation(ctx, i, key, fingerprint)
	if found {
		c.finish(result)
	}
	return found, err
}

// recordAnswerInTx records the answer of the request that the context carries.
func recordAnswerInTx(ctx context.Context, tx pgx.Tx, i Identity, status int, answer any) error {
	c := changeOf(ctx)
	if c == nil {
		return nil
	}
	key, fingerprint, err := c.begin()
	if err != nil {
		return err
	}
	result, err := newResult(status, answer)
	if err != nil {
		return err
	}
	if key != "" {
		if err := insertMutation(ctx, tx, i, key, fingerprint, result); err != nil {
			return err
		}
	}
	c.finish(result)
	return nil
}
