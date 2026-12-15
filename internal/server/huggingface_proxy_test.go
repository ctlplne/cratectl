// SPDX-License-Identifier: BUSL-1.1
package server

import "testing"

func TestHFNextLinkFollowsOnlyTheNextRelation(t *testing.T) {
	for header, want := range map[string]string{
		`<https://hub.example/api/models/a/b/tree/x?cursor=2>; rel="next"`:           "https://hub.example/api/models/a/b/tree/x?cursor=2",
		`<https://hub.example/p1>; rel="prev", <https://hub.example/p3>; rel="next"`: "https://hub.example/p3",
		`<https://hub.example/p1>; rel="prev"`:                                       "",
		`https://hub.example/p3; rel="next"`:                                         "",
		``:                                                                           "",
	} {
		if got := hfNextLink(header); got != want {
			t.Fatal(header, got)
		}
	}
}
