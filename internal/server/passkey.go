// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/webauthn"
)

// Passkey sign-in (ADR 0143). A signed-in operator registers a passkey with
// user verification and "none" attestation; later /auth/passkey/TENANT
// exchanges a verified assertion for a short-lived credential with the
// role the registering credential had. Challenges travel in sealed state
// and are accepted once.

const passkeyCeremony = 2 * time.Minute

type passkeyState struct {
	Kind      string `json:"kind"`
	Challenge []byte `json:"challenge"`
	Tenant    string `json:"tenant"`
	Actor     string `json:"actor,omitempty"`
	Expires   int64  `json:"expires"`
}

var usedChallenges = struct {
	sync.Mutex
	seen map[string]int64
}{seen: map[string]int64{}}

// spendChallenge accepts each challenge once within its lifetime.
func spendChallenge(challenge []byte, expires int64) bool {
	usedChallenges.Lock()
	defer usedChallenges.Unlock()
	now := time.Now().Unix()
	for k, until := range usedChallenges.seen {
		if until < now {
			delete(usedChallenges.seen, k)
		}
	}
	key := string(challenge)
	if _, spent := usedChallenges.seen[key]; spent || len(usedChallenges.seen) > 100000 {
		return false
	}
	usedChallenges.seen[key] = expires
	return true
}

// relyingParty is the installation's WebAuthn RP ID and origin; passkeys
// need its public URL to name a host, not an address.
func (s *Server) relyingParty() (string, string, error) {
	u, err := url.Parse(s.PublicURL)
	if err != nil || u.Hostname() == "" || net.ParseIP(u.Hostname()) != nil || (u.Scheme != "https" && u.Hostname() != "localhost") {
		return "", "", errors.New("passkeys need the installation's public URL to be https with a DNS name")
	}
	return u.Hostname(), u.Scheme + "://" + u.Host, nil
}

func (s *Server) passkeyState(kind, tenant, actor string) (string, []byte, error) {
	challenge, err := crypt.Token()
	if err != nil {
		return "", nil, err
	}
	raw := []byte(challenge)
	st, _ := json.Marshal(passkeyState{Kind: kind, Challenge: raw, Tenant: tenant, Actor: actor, Expires: time.Now().Add(passkeyCeremony).Unix()})
	sealer, err := loginSealer()
	if err != nil {
		return "", nil, err
	}
	sealed, err := sealer.Seal("passkey", st)
	return sealed, raw, err
}

func openPasskeyState(sealed, kind, tenant string) (passkeyState, error) {
	var st passkeyState
	sealer, err := loginSealer()
	if err != nil {
		return st, err
	}
	raw, err := sealer.Open("passkey", sealed)
	if err != nil || json.Unmarshal(raw, &st) != nil || st.Kind != kind || st.Tenant != tenant || time.Now().Unix() > st.Expires || !spendChallenge(st.Challenge, st.Expires) {
		return st, errors.New("the passkey ceremony is invalid, expired or already used; start again")
	}
	return st, nil
}

var passkeyAlgorithms = []map[string]any{{"type": "public-key", "alg": crypt.COSEES256}, {"type": "public-key", "alg": crypt.COSEEdDSA}, {"type": "public-key", "alg": crypt.COSERS256}}

// passkeyManagement serves /api/v1/passkeys for the signed-in caller.
func (s *Server) passkeyManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	if p != "passkeys" && !strings.HasPrefix(p, "passkeys/") {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	rpID, origin, rpErr := s.relyingParty()
	switch {
	case p == "passkeys/registration" && r.Method == http.MethodPost:
		if rpErr != nil {
			fail(w, 409, "passkeys_unavailable", rpErr.Error())
			return true
		}
		if i.Role != "reader" && i.Role != "writer" && i.Role != "admin" {
			respondErr(w, store.ErrDenied)
			return true
		}
		existing, err := s.DB.Passkeys(r.Context(), store.Identity{Tenant: i.Tenant, Actor: i.Actor, Role: "reader"})
		if err != nil {
			respondErr(w, err)
			return true
		}
		exclude := []map[string]any{}
		for _, k := range existing {
			exclude = append(exclude, map[string]any{"type": "public-key", "id": k.ID})
		}
		state, challenge, err := s.passkeyState("register", i.Tenant, i.Actor)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"state": state, "publicKey": map[string]any{
			"challenge": webauthn.Encode(challenge), "rp": map[string]any{"id": rpID, "name": "cratectl"},
			"user":             map[string]any{"id": webauthn.Encode(crypt.Sum256([]byte(i.Tenant + "/" + i.Actor))[:16]), "name": i.Actor, "displayName": i.Actor + " (" + i.Tenant + ")"},
			"pubKeyCredParams": passkeyAlgorithms, "timeout": passkeyCeremony.Milliseconds(), "attestation": "none", "excludeCredentials": exclude,
			"authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true, "userVerification": "required"}}})
	case p == "passkeys" && r.Method == http.MethodPost:
		var body struct {
			State             string `json:"state"`
			Label             string `json:"label"`
			MaxSessionSeconds int    `json:"max_session_seconds"`
			Credential        struct {
				ID       string `json:"id"`
				Type     string `json:"type"`
				Response struct {
					ClientDataJSON    string `json:"clientDataJSON"`
					AttestationObject string `json:"attestationObject"`
				} `json:"response"`
			} `json:"credential"`
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil || json.Unmarshal(raw, &body) != nil || rpErr != nil {
			fail(w, 400, "invalid_passkey", "Send state, label and the browser's credential from navigator.credentials.create.")
			return true
		}
		st, err := openPasskeyState(body.State, "register", i.Tenant)
		if err != nil || st.Actor != i.Actor {
			fail(w, 400, "invalid_passkey", "The registration is invalid, expired or already used; start again.")
			return true
		}
		client, cerr := webauthn.Decode(body.Credential.Response.ClientDataJSON)
		object, oerr := webauthn.Decode(body.Credential.Response.AttestationObject)
		id, ierr := webauthn.CredentialID(body.Credential.ID)
		if cerr != nil || oerr != nil || ierr != nil || body.Credential.Type != "public-key" || webauthn.ClientData(client, "webauthn.create", st.Challenge, origin) != nil {
			fail(w, 400, "invalid_passkey", "The browser's response is not for this registration or origin.")
			return true
		}
		data, err := webauthn.ParseAttestation(object, rpID)
		if err != nil || webauthn.Encode(data.CredentialID) != id {
			message := "The passkey could not be verified."
			if err != nil {
				message = "The passkey could not be verified: " + err.Error() + "."
			}
			fail(w, 400, "invalid_passkey", message)
			return true
		}
		stored, err := s.DB.RegisterPasskey(r.Context(), i, store.Passkey{ID: id, Label: body.Label, Algorithm: data.Key.Alg, MaxSessionSeconds: body.MaxSessionSeconds}, data.KeyBytes, data.SignCount)
		if errors.Is(err, store.ErrConflict) {
			fail(w, 409, "passkey_conflict", "Use a label of at most 128 characters, 300-43200 max_session_seconds and at most 16 passkeys per account.")
			return true
		}
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 201, stored)
	case p == "passkeys" && r.Method == http.MethodGet:
		list, err := s.DB.Passkeys(r.Context(), i)
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"passkeys": list})
	case strings.HasPrefix(p, "passkeys/") && r.Method == http.MethodDelete:
		id, err := webauthn.CredentialID(strings.TrimPrefix(p, "passkeys/"))
		if err != nil {
			fail(w, 404, "not_found", "No such passkey.")
			return true
		}
		if err := s.DB.DeletePasskey(r.Context(), i, id); err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, 200, map[string]any{"id": id, "removed": true})
	default:
		fail(w, 405, "method_not_allowed", "Register with POST passkeys/registration then POST passkeys; list with GET; remove with DELETE passkeys/{id}.")
	}
	return true
}

// servePasskeySignIn serves the unauthenticated /auth/passkey/TENANT/options
// and /auth/passkey/TENANT/assert.
func (s *Server) servePasskeySignIn(w http.ResponseWriter, r *http.Request, rest string) {
	tenant, action, _ := strings.Cut(rest, "/")
	w.Header().Set("Cache-Control", "no-store")
	rpID, origin, err := s.relyingParty()
	if r.Method != http.MethodPost || (action != "options" && action != "assert") || !store.Name.MatchString(tenant) {
		fail(w, 404, "not_found", "No such sign-in endpoint.")
		return
	}
	if err != nil {
		fail(w, 409, "passkeys_unavailable", err.Error())
		return
	}
	if action == "options" {
		state, challenge, err := s.passkeyState("login", tenant, "")
		if err != nil {
			respondErr(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"state": state, "publicKey": map[string]any{"challenge": webauthn.Encode(challenge), "rpId": rpID,
			"userVerification": "required", "timeout": passkeyCeremony.Milliseconds(), "allowCredentials": []any{}}})
		return
	}
	var body struct {
		State      string `json:"state"`
		Credential struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Response struct {
				ClientDataJSON    string `json:"clientDataJSON"`
				AuthenticatorData string `json:"authenticatorData"`
				Signature         string `json:"signature"`
			} `json:"response"`
		} `json:"credential"`
	}
	refuse := func() {
		fail(w, 401, "passkey_refused", "The passkey was not accepted. Use a passkey registered for this tenant, with user verification.")
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil || json.Unmarshal(raw, &body) != nil {
		refuse()
		return
	}
	st, err := openPasskeyState(body.State, "login", tenant)
	if err != nil {
		fail(w, 400, "invalid_passkey", err.Error())
		return
	}
	id, ierr := webauthn.CredentialID(body.Credential.ID)
	client, cerr := webauthn.Decode(body.Credential.Response.ClientDataJSON)
	authData, aerr := webauthn.Decode(body.Credential.Response.AuthenticatorData)
	signature, serr := webauthn.Decode(body.Credential.Response.Signature)
	if ierr != nil || cerr != nil || aerr != nil || serr != nil || len(signature) > 1024 || webauthn.ClientData(client, "webauthn.get", st.Challenge, origin) != nil {
		refuse()
		return
	}
	data, err := webauthn.ParseAuthData(authData, rpID, false)
	if err != nil {
		refuse()
		return
	}
	stored, err := s.DB.PasskeyKey(r.Context(), tenant, id)
	if err != nil {
		refuse()
		return
	}
	key, err := webauthn.ParseKey(stored)
	if err != nil || crypt.VerifyCOSE(key, append(append([]byte{}, authData...), crypt.Sum256(client)...), signature) != nil {
		refuse()
		return
	}
	session, err := s.DB.IssuePasskeySession(r.Context(), tenant, id, data.SignCount)
	if err != nil {
		refuse()
		return
	}
	writeJSON(w, 201, session)
}
