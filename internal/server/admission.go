// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"net/http"
	"sync"
	"time"
)

// tenantActive is how long after its last request a tenant still counts
// when capacity is shared out.
const tenantActive = 10 * time.Minute

// tenantPool shares a fixed number of slots between tenants (ADR 0239). A
// tenant that is alone may use them all. While others are active, the last
// quarter goes only to tenants that hold less than an equal share, so a busy
// tenant cannot shut out a quiet one, and as slots free up every tenant that
// wants its share reaches it. A slot is never taken back.
type tenantPool struct {
	mu             sync.Mutex
	capacity, used int
	held           map[string]int
	seen           map[string]time.Time
	pruned         time.Time
	// limited counts refusals while slots were free: a tenant at its share
	// waited so that another could have one.
	limited uint64
}

func newTenantPool(capacity int) *tenantPool {
	return &tenantPool{capacity: capacity, held: map[string]int{}, seen: map[string]time.Time{}}
}

// acquire takes a slot for a tenant, or reports that it must wait. A refused
// tenant counts as active too: the others then leave room for it.
func (p *tenantPool) acquire(tenant string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen[tenant] = now
	if now.Sub(p.pruned) >= time.Minute {
		p.pruned = now
		for name, last := range p.seen {
			if p.held[name] == 0 && now.Sub(last) > tenantActive {
				delete(p.seen, name)
			}
		}
	}
	if p.used >= p.capacity {
		return false
	}
	reserve := max(1, p.capacity/4)
	if len(p.seen) > 1 && p.used >= p.capacity-reserve && p.held[tenant] >= max(1, p.capacity/len(p.seen)) {
		p.limited++
		return false
	}
	p.used++
	p.held[tenant]++
	return true
}

func (p *tenantPool) release(tenant string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.used--
	if p.held[tenant]--; p.held[tenant] <= 0 {
		delete(p.held, tenant)
	}
}

func (p *tenantPool) inUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.used
}

// shares reports how the slots are divided now, naming no tenant.
func (p *tenantPool) shares() (tenants, largest int, limited uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, n := range p.held {
		largest = max(largest, n)
	}
	return len(p.held), largest, p.limited
}

// TenantShares reports how many tenants hold transfer slots, how many the
// busiest of them holds, and the requests refused although slots were free,
// because their tenant had its share (ADR 0239).
func (s *Server) TenantShares() (tenants, largest int, limited uint64) { return s.transfers.shares() }

// FillAdmission reports the upstream fetch slots in use and their number.
func (s *Server) FillAdmission() (inUse, capacity int) {
	return s.fillSlots.inUse(), s.fillSlots.capacity
}

// admission is one request's place: an entry slot until its tenant is known,
// and then one of that tenant's transfer slots until it ends.
type admission struct {
	server *Server
	entry  chan struct{}
	pool   *tenantPool
	tenant string
}

type admissionKey struct{}

// enter admits a request whose tenant is not known yet.
func (s *Server) enter(w http.ResponseWriter, r *http.Request) (*http.Request, *admission) {
	select {
	case s.entry <- struct{}{}:
		a := &admission{server: s, entry: s.entry}
		return r.WithContext(context.WithValue(r.Context(), admissionKey{}, a)), a
	default:
		s.refuseTransfer(w)
		return r, nil
	}
}

func (a *admission) leave() {
	if a.pool != nil {
		a.pool.release(a.tenant)
	}
	if a.entry != nil {
		<-a.entry
	}
}

// admitTenant moves a request to its tenant's share, or refuses it.
func (s *Server) admitTenant(w http.ResponseWriter, r *http.Request, tenant string) bool {
	a, ok := r.Context().Value(admissionKey{}).(*admission)
	if !ok || a.pool != nil {
		return true
	}
	if !s.transfers.acquire(tenant, time.Now()) {
		s.refuseTransfer(w)
		return false
	}
	a.pool, a.tenant = s.transfers, tenant
	<-a.entry
	a.entry = nil
	return true
}

func (s *Server) refuseTransfer(w http.ResponseWriter) {
	s.transferSaturated.Add(1)
	w.Header().Set("Retry-After", "1")
	fail(w, 503, "transfer_saturated", "Retry after the admission queue has capacity.")
}

// TransferAdmission reports the transfer slots in use, their number and the
// requests refused for want of one.
func (s *Server) TransferAdmission() (inUse, capacity int, rejected uint64) {
	return s.transfers.inUse(), s.transfers.capacity, s.transferSaturated.Load()
}
