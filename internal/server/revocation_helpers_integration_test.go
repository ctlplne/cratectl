//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"testing"
	"time"
)

// issuedReader issues a reader credential through credential
// administration, as an administrator would, and returns its token and a
// function that revokes it there.
func issuedReader(t *testing.T, s *Server, admin, actor string) (string, func()) {
	t.Helper()
	return issuedCredential(t, s, admin, actor, "reader")
}

// issuedCredential is issuedReader for any role.
func issuedCredential(t *testing.T, s *Server, admin, actor, role string) (string, func()) {
	t.Helper()
	api := lifecycleHTTP(t, s, admin)
	w := api("POST", "/api/v1/credentials", map[string]string{"actor": actor, "role": role,
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "description": "revocation journey"}, "issue-"+actor)
	var issued struct{ ID, Token string }
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &issued) != nil || issued.Token == "" || issued.ID == "" {
		t.Fatal("issue a credential", role, w.Code, w.Body.String())
	}
	return issued.Token, func() {
		t.Helper()
		if w := api("POST", "/api/v1/credentials/"+issued.ID+"/revoke", map[string]any{}, "revoke-"+actor); w.Code != 200 {
			t.Fatal("revoke the credential", role, w.Code, w.Body.String())
		}
	}
}
