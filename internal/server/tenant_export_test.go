// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"strconv"
	"testing"
)

// A tenant reads the records of one export at a time, and a few tenants do so at
// once, whichever ends first.
func TestTenantsReadExportsInTurn(t *testing.T) {
	var gate exportGate
	for n := range maxTenantExports {
		tenant := "tenant-" + strconv.Itoa(n)
		if !gate.enter(tenant) || gate.enter(tenant) {
			t.Fatal(tenant, "does not have one turn")
		}
	}
	if gate.enter("another") {
		t.Fatal("too many tenants read at once")
	}
	gate.leave("tenant-1")
	if !gate.enter("another") || gate.enter("tenant-1") {
		t.Fatal("a turn is not passed on")
	}
}
