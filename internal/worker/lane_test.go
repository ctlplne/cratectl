// SPDX-License-Identifier: BUSL-1.1
package worker

import (
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

func newLane(slots int, idle time.Duration) *lane {
	return &lane{slots: slots, idle: idle, running: map[string]int{}, asked: map[string]time.Time{}, errors: map[string]string{}}
}

// One tenant alone may use every slot. Beside others it leaves the last one to
// a tenant that holds none.
func TestLaneLeavesItsLastSlotToAnotherTenant(t *testing.T) {
	a, b := store.WorkerIdentity{Tenant: "a"}, store.WorkerIdentity{Tenant: "b"}
	alone := newLane(3, 0)
	for n := range 3 {
		if _, ok := alone.take([]store.WorkerIdentity{a}); !ok {
			t.Fatal("a tenant alone was refused slot", n)
		}
	}
	shared, both := newLane(3, 0), []store.WorkerIdentity{a, b}
	held := map[string]int{}
	for range 10 {
		if i, ok := shared.take(both); ok && i.Tenant == "a" {
			held["a"]++
		} else if ok {
			// b has no work.
			shared.leave("b", false)
		}
	}
	if held["a"] != 2 {
		t.Fatal("a busy tenant holds", held["a"], "of 3 slots")
	}
	if i, ok := shared.take(both); !ok && i.Tenant == "b" {
		t.Fatal("the last slot was refused to a tenant that holds none")
	}
	if one := newLane(1, 0); func() bool { _, ok := one.take(both); return !ok }() {
		t.Fatal("a lane with one slot refused it")
	}
}

// A tenant without a job is not asked again before the idle time, however many
// slots there are. A tenant whose job ended is asked at once.
func TestLaneAsksAnIdleTenantOnce(t *testing.T) {
	a := []store.WorkerIdentity{{Tenant: "a"}}
	l := newLane(4, 40*time.Millisecond)
	for range 3 {
		if _, ok := l.take(a); !ok {
			t.Fatal("refused after a job")
		}
		l.leave("a", false)
	}
	if _, ok := l.take(a); !ok {
		t.Fatal("refused")
	}
	l.leave("a", true)
	if _, ok := l.take(a); ok {
		t.Fatal("asked again at once")
	}
	time.Sleep(50 * time.Millisecond)
	if _, ok := l.take(a); !ok {
		t.Fatal("not asked after the idle time")
	}
}
