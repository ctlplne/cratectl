// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrStorageFull reports that the disk has no room for an object, or that storing
// it would use the space that is kept free.
var ErrStorageFull = errors.New("no room on the storage disk")

// IsFull reports whether an operation failed for want of space on the disk.
func IsFull(err error) bool {
	return errors.Is(err, ErrStorageFull) || errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

const (
	// roomStep is how much one upload writes before it looks at the disk again.
	roomStep = 4 << 20
	// clearing bounds one search for old local copies, and rests how long a search
	// that found too little is not repeated.
	clearing = 20 * time.Second
	rests    = 10 * time.Second
	// settling is how long a copy is left alone, so that the request that brought
	// it back can open it.
	settling = 2 * time.Second
)

// keeper keeps a part of the disk free for what else needs it: a database on the
// same disk, and the work that frees space again. Copies of a store share it.
type keeper struct {
	reserve int64
	mu      sync.Mutex // held while old copies are removed
	rest    time.Time
	space   func(string) (free, total int64, err error)
}

// SetReserve keeps bytes of the disk free. A store with a bucket removes its
// oldest local copies for that, which the bucket holds. Without one, or if that
// is not enough, Put refuses an object that would use them (ADR 0266).
func (s *Local) SetReserve(bytes int64) { s.keep = &keeper{reserve: bytes, space: diskSpace} }

// Space reports the free and the total bytes of the disk that holds the store.
func (s *Local) Space() (free, total int64, err error) {
	if s.keep != nil {
		return s.keep.space(s.root)
	}
	return diskSpace(s.root)
}

// room refuses n more bytes when they would use the reserve. If the disk cannot
// be asked, the write itself tells.
func (s *Local) room(ctx context.Context, n int64) error {
	if s.keep == nil || s.keep.reserve <= 0 {
		return nil
	}
	free, _, err := s.Space()
	if err != nil || free-n >= s.keep.reserve {
		return nil
	}
	if s.remote != nil && s.makeRoom(ctx, n) {
		return nil
	}
	return ErrStorageFull
}

// makeRoom removes the oldest local copies that the bucket holds until there is
// room for n more bytes and twice the reserve. One request does that for all that
// wait for it. A read brings a removed copy back.
func (s *Local) makeRoom(ctx context.Context, n int64) bool {
	k := s.keep
	k.mu.Lock()
	defer k.mu.Unlock()
	free, _, err := s.Space()
	if err != nil || free-n >= k.reserve {
		return true
	}
	if time.Now().Before(k.rest) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, clearing)
	defer cancel()
	needed, wanted, freed := k.reserve+n-free, 2*k.reserve+n-free, int64(0)
	asked := map[tenantCopy]bool{}
	for {
		young := false
		for _, c := range s.oldestCopies(5000) {
			if freed >= wanted || ctx.Err() != nil {
				break
			}
			if time.Since(c.Stored) < settling {
				young = true
				break
			}
			if asked[c] {
				continue
			}
			asked[c] = true
			if removed, err := s.EvictLocal(ctx, c.tenant, c.TierCandidate); err == nil && removed {
				freed += c.Size
			}
		}
		if freed >= needed {
			return true
		}
		if !young || ctx.Err() != nil {
			k.rest = time.Now().Add(rests)
			return false
		}
		select {
		case <-ctx.Done():
		case <-time.After(settling / 8):
		}
	}
}

type tenantCopy struct {
	tenant string
	TierCandidate
}

// oldestCopies lists about limit local copies of all tenants, the oldest first.
// Each tenant's list is bounded, and the first tenant is another one each time.
func (s *Local) oldestCopies(limit int) []tenantCopy {
	entries, err := os.ReadDir(s.root)
	if err != nil || len(entries) == 0 {
		return nil
	}
	out, first := []tenantCopy{}, rand.IntN(len(entries))
	for n := range entries {
		e := entries[(first+n)%len(entries)]
		if !e.IsDir() || !namespace.MatchString(e.Name()) {
			continue
		}
		copies, err := s.LocalTierCandidates(e.Name(), time.Now(), limit)
		if err != nil {
			continue
		}
		for _, c := range copies {
			out = append(out, tenantCopy{e.Name(), c})
		}
		if len(out) >= 4*limit {
			break
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Stored.Before(out[b].Stored) })
	return out
}

// roomyWriter looks at the disk again after each step, because many uploads that
// each had room when they began can fill it together.
type roomyWriter struct {
	io.Writer
	ctx     context.Context
	store   *Local
	written int64
}

func (w *roomyWriter) Write(p []byte) (int, error) {
	if w.written >= roomStep {
		if err := w.store.room(w.ctx, 0); err != nil {
			return 0, err
		}
		w.written = 0
	}
	n, err := w.Writer.Write(p)
	w.written += int64(n)
	return n, err
}

type fullKey struct{}

// WatchRoom returns a context that remembers whether an object was refused for
// want of room. A proxy's fill ends in one place with what its many steps met.
func WatchRoom(ctx context.Context) context.Context {
	return context.WithValue(ctx, fullKey{}, new(atomic.Bool))
}

// RanOut reports whether an object was refused for want of room in ctx.
func RanOut(ctx context.Context) bool {
	refused, ok := ctx.Value(fullKey{}).(*atomic.Bool)
	return ok && refused.Load()
}

// full names a disk that ran out and tells the context that watches.
func full(ctx context.Context, err error) error {
	if err == nil || !IsFull(err) {
		return err
	}
	if refused, ok := ctx.Value(fullKey{}).(*atomic.Bool); ok {
		refused.Store(true)
	}
	if errors.Is(err, ErrStorageFull) {
		return err
	}
	return fmt.Errorf("%w: %v", ErrStorageFull, err)
}
