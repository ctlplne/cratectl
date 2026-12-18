// SPDX-License-Identifier: BUSL-1.1
package blob

import (
	"container/list"
	"sync"
	"sync/atomic"
	"time"
)

// Verified reads (ADR 0154). After a file's full SHA-256 matches, its
// identity (device, inode, size, modification and change times) is
// remembered; a later read of the same, unchanged file within the TTL skips
// re-hashing. Any write, metadata change or replacement changes the
// identity, because unprivileged code cannot preserve a change time, and
// forces a full check. A file changed less than racyWindow before it was
// checked is not remembered, so coarse filesystem timestamps cannot hide a
// later change; corruption that changes nothing the filesystem records is
// found by the next full check after the TTL or by an integrity sweep.
const (
	verifiedTTL     = 10 * time.Minute
	verifiedEntries = 1 << 16
	racyWindow      = 2 * time.Second
)

type verifiedReads struct {
	// hashes counts full read verifications, for tests.
	hashes  atomic.Int64
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	now     func() time.Time
	entries map[string]*list.Element
	order   *list.List
}

type verifiedRead struct {
	key, identity string
	at            time.Time
}

func newVerifiedReads(max int, ttl time.Duration) *verifiedReads {
	return &verifiedReads{max: max, ttl: ttl, now: time.Now, entries: map[string]*list.Element{}, order: list.New()}
}

// known reports whether key's file was verified with exactly this identity
// within the TTL.
func (v *verifiedReads) known(key, identity string) bool {
	if v == nil || identity == "" {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	el, ok := v.entries[key]
	if !ok {
		return false
	}
	entry := el.Value.(*verifiedRead)
	if entry.identity != identity || v.now().Sub(entry.at) >= v.ttl {
		v.order.Remove(el)
		delete(v.entries, key)
		return false
	}
	v.order.MoveToFront(el)
	return true
}

// remember records a full verification of key's file, unless the file
// changed too recently for its timestamps to reveal a later change.
func (v *verifiedReads) remember(key, identity string, changed time.Time) {
	if v == nil || identity == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if now.Sub(changed) < racyWindow {
		return
	}
	if el, ok := v.entries[key]; ok {
		el.Value = &verifiedRead{key: key, identity: identity, at: now}
		v.order.MoveToFront(el)
	} else {
		v.entries[key] = v.order.PushFront(&verifiedRead{key: key, identity: identity, at: now})
	}
	// Evict the least recently used entries beyond the bound, and those past
	// the TTL, which can no longer vouch for a read: the cache then holds
	// about the verifications of the last TTL rather than filling to its
	// bound with expired ones.
	for oldest := v.order.Back(); oldest != nil && (v.order.Len() > v.max || now.Sub(oldest.Value.(*verifiedRead).at) >= v.ttl); oldest = v.order.Back() {
		v.order.Remove(oldest)
		delete(v.entries, oldest.Value.(*verifiedRead).key)
	}
}

func (v *verifiedReads) counted() {
	if v != nil {
		v.hashes.Add(1)
	}
}

// forget drops key, so its next read is fully checked.
func (v *verifiedReads) forget(key string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if el, ok := v.entries[key]; ok {
		v.order.Remove(el)
		delete(v.entries, key)
	}
}
