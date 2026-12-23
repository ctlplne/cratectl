// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTransferAdmissionCountsRejectedRequests(t *testing.T) {
	server := New(nil, nil, "https://localhost:38443")
	for range cap(server.entry) {
		server.entry <- struct{}{}
		if !server.transfers.acquire("only", time.Now()) {
			t.Fatal("a tenant that is alone was refused a free slot")
		}
	}
	response := httptest.NewRecorder()
	server.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/r/owned/object.bin", nil))
	used, limit, rejected := server.TransferAdmission()
	if response.Code != 503 || response.Header().Get("Retry-After") != "1" || used != 16 || limit != 16 || rejected != 1 {
		t.Fatalf("unexpected admission observation HTTP %d, used %d, capacity %d, rejected %d", response.Code, used, limit, rejected)
	}
	server.transfers.release("only")
	used, limit, rejected = server.TransferAdmission()
	if used != 15 || limit != 16 || rejected != 1 {
		t.Fatalf("unexpected observation after releasing capacity %d/%d, rejected %d", used, limit, rejected)
	}
}

func TestTenantPoolSharesSlots(t *testing.T) {
	now := time.Now()
	fill := func(p *tenantPool, tenant string, at time.Time) (n int) {
		for p.acquire(tenant, at) {
			n++
		}
		return n
	}
	// Alone, a tenant uses every slot. The next tenant is refused once, and
	// from then on the busy one leaves it room as its slots come free.
	p := newTenantPool(16)
	if n := fill(p, "busy", now); n != 16 {
		t.Fatal("alone", n)
	}
	if p.acquire("quiet", now) {
		t.Fatal("more slots than the capacity")
	}
	p.release("busy")
	if p.acquire("busy", now) || !p.acquire("quiet", now) {
		t.Fatal("the freed slot did not go to the waiting tenant")
	}
	// Under steady demand from both, slots move to equal shares.
	for range 100 {
		if p.held["busy"] > 0 {
			p.release("busy")
		}
		_ = p.acquire("busy", now)
		_ = p.acquire("quiet", now)
	}
	if p.held["busy"] != 8 || p.held["quiet"] != 8 {
		t.Fatal("equal demand", p.held)
	}
	// With another tenant active, one tenant leaves the last quarter free,
	// and even many tenants after it each get a slot from it.
	p = newTenantPool(16)
	_ = p.acquire("quiet", now)
	p.release("quiet")
	if n := fill(p, "busy", now); n != 12 {
		t.Fatal("beside an idle tenant", n)
	}
	for n := range 4 {
		if !p.acquire(fmt.Sprint("late-", n), now) {
			t.Fatal("no room for tenant", n)
		}
	}
	// A tenant that stays away stops counting, but not while it holds a slot.
	p = newTenantPool(8)
	if !p.acquire("gone", now) || !p.acquire("holding", now) {
		t.Fatal("first requests")
	}
	p.release("gone")
	later := now.Add(tenantActive + time.Minute)
	if n := fill(p, "busy", later); n != 5 {
		t.Fatal("beside a tenant that still holds a slot", n, p.seen)
	}
	p.release("holding")
	if n := fill(p, "busy", later.Add(tenantActive+time.Minute)); n != 3 || len(p.seen) != 1 {
		t.Fatal("after every other tenant left", n, p.seen)
	}
	// The smallest pools still serve every tenant in turn.
	p = newTenantPool(1)
	for n := range 3 {
		tenant := fmt.Sprint("t", n)
		if !p.acquire(tenant, now) || p.acquire("other", now) {
			t.Fatal("one slot", tenant)
		}
		p.release(tenant)
	}
	if p.inUse() != 0 {
		t.Fatal("slots left over", p.inUse())
	}
}
