// SPDX-License-Identifier: BUSL-1.1
package store

import (
	"strconv"
	"testing"
)

// Template access gives distinct actors grants that include read (write only
// with read) and distinct owners, within the grant and owner bounds.
func TestTemplateAccessValidation(t *testing.T) {
	valid := TemplateAccess{Grants: []TemplateGrant{{Actor: "reader-team", Read: true}, {Actor: "writer-team", Read: true, Write: true}}, Owners: []string{"platform"}}
	if !valid.valid() || !(TemplateAccess{}).valid() {
		t.Fatal("valid access refused")
	}
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = "actor-" + strconv.Itoa(i)
		}
		return out
	}
	tooManyGrants := TemplateAccess{}
	for _, actor := range many(MaxTemplateGrants + 1) {
		tooManyGrants.Grants = append(tooManyGrants.Grants, TemplateGrant{Actor: actor, Read: true})
	}
	for name, access := range map[string]TemplateAccess{
		"write without read": {Grants: []TemplateGrant{{Actor: "writer-team", Write: true}}},
		"no rights":          {Grants: []TemplateGrant{{Actor: "reader-team"}}},
		"duplicate grant":    {Grants: []TemplateGrant{{Actor: "team", Read: true}, {Actor: "team", Read: true, Write: true}}},
		"invalid actor":      {Grants: []TemplateGrant{{Actor: "Team A", Read: true}}},
		"duplicate owner":    {Owners: []string{"platform", "platform"}},
		"invalid owner":      {Owners: []string{"Platform"}},
		"too many owners":    {Owners: many(MaxOwners + 1)},
		"too many grants":    tooManyGrants,
	} {
		if access.valid() {
			t.Fatal("accepted", name)
		}
	}
}
