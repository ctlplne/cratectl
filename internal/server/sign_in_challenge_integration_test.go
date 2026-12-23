//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A SAML request and a passkey challenge are spent in the database, so a
// captured answer to one is refused by every server of an installation and
// after a restart, not only by the process that accepted it (ADR 0144, 0146).
func TestSignInChallengeIsSpentOnceAcrossServers(t *testing.T) {
	first, _, _, admin := schemaServer(t)
	second := New(first.DB, first.Blobs, first.PublicURL)
	expires := time.Now().Add(10 * time.Minute).Unix()
	if !first.spendChallenge(t.Context(), admin.Tenant, []byte("saml:one"), expires) {
		t.Fatal("a new sign-in was refused")
	}
	for name, s := range map[string]*Server{"the same server": first, "another server": second, "a server started later": New(first.DB, first.Blobs, first.PublicURL)} {
		if s.spendChallenge(t.Context(), admin.Tenant, []byte("saml:one"), expires) {
			t.Fatal(name, "accepted a used sign-in")
		}
	}
	if second.spendChallenge(t.Context(), admin.Tenant, []byte("saml:late"), time.Now().Add(-time.Minute).Unix()) {
		t.Fatal("an expired sign-in was accepted")
	}
	// Servers that receive one answer at the same moment admit it once.
	var accepted atomic.Int32
	var wait sync.WaitGroup
	for n := range 8 {
		s := []*Server{first, second}[n%2]
		wait.Go(func() {
			if s.spendChallenge(t.Context(), admin.Tenant, []byte("saml:race"), expires) {
				accepted.Add(1)
			}
		})
	}
	wait.Wait()
	if accepted.Load() != 1 {
		t.Fatal("a sign-in raced between servers was accepted", accepted.Load(), "times")
	}
}
