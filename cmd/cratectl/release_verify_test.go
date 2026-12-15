// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"io"
	"strings"
	"testing"
)

// Release verification refuses incomplete bindings and never attributes
// evidence without an external checkpoint signature.
func TestReleaseVerifyRequiresBindingsAndSignature(t *testing.T) {
	head := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{},
		{"--evidence", "e.json"},
		{"--evidence", "e.json", "--journal-file", "j.jsonl", "--journal-tenant", "acme", "--journal-through", "0", "--journal-through-hash", ""},
		{"--evidence", "e.json", "--journal-file", "j.jsonl", "--journal-tenant", "acme", "--journal-through", "07", "--journal-through-hash", head},
	} {
		if err := runReleaseVerify(args, io.Discard); err == nil || !strings.Contains(err.Error(), "supply evidence") {
			t.Fatal("accepted incomplete bindings", args, err)
		}
	}
	err := runReleaseVerify([]string{"--evidence", "e.json", "--journal-file", "j.jsonl", "--journal-tenant", "acme", "--journal-through", "7", "--journal-through-hash", head}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "requires the external checkpoint") {
		t.Fatal("verified without a checkpoint signature", err)
	}
}
