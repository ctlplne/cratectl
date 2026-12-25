//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/testdb"
	"ctlplne.dev/cratectl/internal/upstream"
	"ctlplne.dev/cratectl/internal/webauthn"
	"github.com/jackc/pgx/v5"
	"go.yaml.in/yaml/v3"
)

const optionalKey = "#/components/parameters/OptionalIdempotencyKey"

// keyOperations lists the operations of api/openapi.yaml as "METHOD path": those
// with an optional Idempotency-Key, those that need one, at least to apply what
// they previewed, and those that change something without one.
func keyOperations(t *testing.T) (optional, needed, without map[string]bool) {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	optional, needed, without = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for path, item := range document.Paths {
		for method, node := range item {
			var operation struct {
				Parameters []map[string]any `yaml:"parameters"`
			}
			if method == "parameters" || method == "get" || method == "head" || node.Decode(&operation) != nil {
				continue
			}
			kind := without
			for _, p := range operation.Parameters {
				if p["$ref"] == optionalKey {
					kind = optional
				} else if p["name"] == "Idempotency-Key" || p["$ref"] == "#/components/parameters/IdempotencyKey" {
					kind = needed
				}
			}
			kind[strings.ToUpper(method)+" "+path] = true
		}
	}
	return optional, needed, without
}

// jsonValues returns every string and number of a document as JSON writes it.
func jsonValues(v any) []string {
	out := []string{}
	switch v := v.(type) {
	case map[string]any:
		for _, item := range v {
			out = append(out, jsonValues(item)...)
		}
	case []any:
		for _, item := range v {
			out = append(out, jsonValues(item)...)
		}
	case string, float64:
		raw, _ := json.Marshal(v)
		out = append(out, string(raw))
	}
	return out
}

// outsideSigner makes a key pair with stock OpenSSL. It returns the public key
// as a JSON string, and a function that signs a payload as a DSSE envelope.
func outsideSigner(t *testing.T, token string) (public []byte, sign func(kind, payload string) string) {
	t.Helper()
	openssl, private := stockTool(t, "openssl"), t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if out, err := lifecycleClient(t, private, token, nil, openssl, args...); err != nil {
			t.Fatal("openssl", args, err, out)
		}
	}
	run("genpkey", "-algorithm", "ED25519", "-out", "key.pem")
	run("pkey", "-in", "key.pem", "-pubout", "-out", "public.pem")
	public, _ = json.Marshal(string(mustRead(t, filepath.Join(private, "public.pem"))))
	return public, func(kind, payload string) string {
		t.Helper()
		lifecycleFile(t, private, "signed", []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(kind), kind, len(payload), payload)))
		run("pkeyutl", "-sign", "-rawin", "-inkey", "key.pem", "-in", "signed", "-out", "signature")
		envelope, _ := json.Marshal(map[string]any{"payloadType": kind, "payload": base64.StdEncoding.EncodeToString([]byte(payload)),
			"signatures": []map[string]string{{"sig": base64.StdEncoding.EncodeToString(mustRead(t, filepath.Join(private, "signature")))}}})
		return string(envelope)
	}
}

// managementChange is one request to an operation of the description.
type managementChange struct {
	operation, token, path, body string
	// kept marks an answer that the caller may read again without the grant
	// that the change needed: it tells only what the caller said.
	kept bool
	// document marks a request that carries a signed, scanned or generated
	// document. The journal names it by its digest.
	document bool
	// secret marks an answer whose token is given only once.
	secret bool
	// media is the type of a body that is not JSON. What the bytes must be was
	// agreed before, so a repeated request is answered without reading them.
	media string
	// another is a different request, for an operation that does not tell two
	// requests apart by a space.
	another string
}

func (c managementChange) send(s *Server, token, body, key string) *httptest.ResponseRecorder {
	method, _, _ := strings.Cut(c.operation, " ")
	r := httptest.NewRequest(method, c.path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	if c.media != "" {
		r.Header.Set("Content-Type", c.media)
	}
	r.Header.Set("Idempotency-Key", key)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// attestation is what an authenticator without attestation returns for a new
// P-256 passkey, whose public key is the curve's base point.
func attestation(t *testing.T, relyingParty string, id []byte) []byte {
	t.Helper()
	hexBytes := func(s string) []byte {
		out := make([]byte, len(s)/2)
		if _, err := fmt.Sscanf(s, "%x", &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	x := hexBytes("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
	y := hexBytes("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
	party := crypt.Sum256([]byte(relyingParty))
	data := append(slices.Clone(party[:]), 0x45, 0, 0, 0, 0)
	data = append(append(data, make([]byte, 16)...), 0, byte(len(id)))
	data = append(data, id...)
	data = append(append(append(data, 0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20), x...), 0x22, 0x58, 0x20)
	data = append(data, y...)
	object := append([]byte{0xa3, 0x63}, "fmt"...)
	object = append(append(object, 0x64), "none"...)
	object = append(append(object, 0x67), "attStmt"...)
	object = append(append(object, 0xa0, 0x68), "authData"...)
	return append(append(object, 0x58, byte(len(data))), data...)
}

// repeatedChanges makes changes of the management API, sends each of them again
// and checks that the second request gets the first answer and changes nothing.
type repeatedChanges struct {
	t        *testing.T
	s, other *Server
	owner    *pgx.Conn
	all      []madeChange
	prepared int
}

type madeChange struct {
	change managementChange
	key    string
	status int
	answer string
}

// newRepeatedChanges gives the tests' tenant a second server beside s.
func newRepeatedChanges(t *testing.T, s *Server, d testdb.Database) *repeatedChanges {
	t.Helper()
	s.PublicURL = "https://registry.example.test"
	db, err := store.Open(t.Context(), d.RuntimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	other := New(db, s.Blobs, "")
	other.PublicURL, other.PrivateUpstreamNetworks = s.PublicURL, s.PrivateUpstreamNetworks
	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.Close(context.Background()) })
	return &repeatedChanges{t: t, s: s, other: other, owner: owner}
}

func (r *repeatedChanges) journaled() (n int) {
	r.t.Helper()
	if err := r.owner.QueryRow(r.t.Context(), `SELECT count(*) FROM cratectl.events WHERE tenant='schema-http'`).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *repeatedChanges) recordsAfter(sequence int) (records string) {
	r.t.Helper()
	if err := r.owner.QueryRow(r.t.Context(), `SELECT COALESCE(string_agg(payload,' '),'') FROM cratectl.events WHERE tenant='schema-http' AND sequence>$1`, sequence).Scan(&records); err != nil {
		r.t.Fatal(err)
	}
	return records
}

// prepare sends a request that is not under test.
func (r *repeatedChanges) prepare(token, method, path, body string) string {
	r.t.Helper()
	r.prepared++
	w := nugetHTTP(r.t, r.s, token, method, path, []byte(body), "application/json", "Idempotency-Key", fmt.Sprintf("prepare-%d", r.prepared))
	if w.Code >= 300 {
		r.t.Fatal("prepare", method, path, w.Code, w.Body.String())
	}
	return w.Body.String()
}

func (r *repeatedChanges) same(stage string, m madeChange, w *httptest.ResponseRecorder) {
	r.t.Helper()
	if w.Code != m.status || w.Body.String() != m.answer || w.Header().Get("Idempotent-Replayed") != "true" {
		r.t.Errorf("%s: %s answered %d %q %s, first %d %s", stage, m.change.operation, w.Code, w.Header().Get("Idempotent-Replayed"), w.Body.String(), m.status, m.answer)
	}
}

func (r *repeatedChanges) reused(m madeChange) {
	r.t.Helper()
	if m.change.media != "" {
		return
	}
	another := m.change.another
	if another == "" {
		another = m.change.body + " "
	}
	if w := m.change.send(r.s, m.change.token, another, m.key); w.Code != 409 || !strings.Contains(w.Body.String(), "idempotency_key_reused") {
		r.t.Errorf("%s took its key for other bytes: %d %s", m.change.operation, w.Code, w.Body.String())
	}
}

func (r *repeatedChanges) change(c managementChange) string {
	r.t.Helper()
	key, before := fmt.Sprintf("first-change-%d", len(r.all)), r.journaled()
	w := c.send(r.s, c.token, c.body, key)
	m := madeChange{c, key, w.Code, w.Body.String()}
	if w.Code/100 != 2 || w.Header().Get("Idempotent-Replayed") != "" {
		r.t.Errorf("%s: %d %s", c.operation, w.Code, w.Body.String())
		return ""
	}
	after := r.journaled()
	if after == before {
		r.t.Error(c.operation, "is not journaled")
	}
	record := r.recordsAfter(before)
	// The record of a repository's change names it, so that a webhook for the
	// repository gets it.
	if rest, ok := strings.CutPrefix(c.path, "/api/v1/repositories/"); ok {
		repository, _, _ := strings.Cut(rest, "/")
		if !strings.Contains(record, `"data":{"repository":"`+repository+`"`) && !strings.Contains(record, `,"repository":"`+repository+`"`) {
			r.t.Errorf("the journal record of %s does not name %s: %s", c.operation, repository, record)
		}
	}
	// The record says what was changed to, or names a document's digest.
	var body map[string]any
	if !c.document && json.Unmarshal([]byte(c.body), &body) == nil {
		// These bound the work of a request, or become a time.
		for _, name := range []string{"limit", "max_artifact_bytes", "grace_seconds", "lifetime_seconds"} {
			delete(body, name)
		}
		for _, value := range jsonValues(body) {
			// The key of a team is its name in lower case, and what archive makes
			// is archived.
			if !strings.Contains(strings.ToLower(record), strings.Trim(strings.ToLower(value), `"`)) {
				r.t.Errorf("the journal record of %s lacks %s: %s", c.operation, value, record)
			}
		}
	}
	answer := m.answer
	if c.secret {
		token := regexp.MustCompile(`"token":"[A-Za-z0-9_-]{43}"`)
		if !token.MatchString(answer) || strings.Contains(record, token.FindString(answer)) {
			r.t.Error(c.operation, "gives no token, or journals it")
		}
		m.answer = token.ReplaceAllString(answer, `"token":null`)
	}
	r.same("at once", m, c.send(r.other, c.token, c.body, key))
	r.reused(m)
	if n := r.journaled(); n != after {
		r.t.Error(c.operation, "repeated, journal records", n-after)
	}
	r.all = append(r.all, m)
	return answer
}

// covers compares the changes that were made, and those that other tests make,
// with the operations of the description.
func (r *repeatedChanges) covers(documented map[string]bool, elsewhere ...string) {
	r.t.Helper()
	missing := maps.Clone(documented)
	for _, m := range r.all {
		if !documented[m.change.operation] {
			r.t.Error(m.change.operation, "takes a key that is not documented")
		}
		delete(missing, m.change.operation)
	}
	for _, operation := range elsewhere {
		if !missing[operation] {
			r.t.Error(operation, "is not documented, or is made here")
		}
		delete(missing, operation)
	}
	if len(missing) != 0 {
		r.t.Error("no request for", slices.Sorted(maps.Keys(missing)))
	}
}

// settled repeats every change after all of them were made. Every answer is
// still the first one. Nobody else can use the keys, and nobody who lost the
// administrator's role can.
func (r *repeatedChanges) settled(admin, reader, stranger string) {
	r.t.Helper()
	before := r.journaled()
	for _, m := range r.all {
		r.same("later", m, m.change.send(r.other, m.change.token, m.change.body, m.key))
		r.reused(m)
	}
	for _, m := range r.all {
		w := m.change.send(r.s, stranger, m.change.body, m.key)
		if w.Header().Get("Idempotent-Replayed") != "" || w.Code/100 == 2 {
			r.t.Errorf("%s by a stranger: %d %s", m.change.operation, w.Code, w.Body.String())
		}
		if m.change.token != admin || m.change.kept {
			continue
		}
		if w = m.change.send(r.s, reader, m.change.body, m.key); w.Code != 403 && w.Code != 404 {
			r.t.Errorf("%s repeated by its administrator, now a reader: %d %s", m.change.operation, w.Code, w.Body.String())
		}
	}
	if n := r.journaled(); n != before {
		r.t.Error("repeated requests added journal records", n-before)
	}
}

// Every management change that the API description gives an optional key is
// made once. The same request again, through another server, gets the same
// bytes and changes nothing. The key is refused for other bytes. All of that
// still holds after the other changes: a deleted template, a used-up passkey
// registration or a promoted release does not matter to a repeated request.
// Who may no longer make a change does not get its answer either, and a refused
// request leaves its key free (ADR 0254). The journal record of each change
// holds every value that the request set.
func TestEveryManagementChangeCanBeRepeated(t *testing.T) {
	s, d, admin, _ := schemaServer(t)
	r := newRepeatedChanges(t, s, d)
	prepare, change := r.prepare, r.change
	maker, scanner := grantActor(t, d.OwnerDSN, "schema-http", "maker", "writer"), grantActor(t, d.OwnerDSN, "schema-http", "scan-bot", "writer")
	for name, format := range map[string]string{"files": "generic", "live": "generic", "intel": "generic", "images": "oci"} {
		prepare(admin, "POST", "/api/v1/repositories", `{"name":"`+name+`","format":"`+format+`","mode":"hosted","access":"restricted"}`)
	}
	grant := func(repo, actor string, write bool) {
		t.Helper()
		prepare(admin, "PUT", "/api/v1/repositories/"+repo+"/grants", fmt.Sprintf(`{"actor":%q,"read":true,"write":%t}`, actor, write))
	}
	grant("files", "maker", true)
	grant("live", "maker", true)
	grant("files", "scan-bot", false)
	const words = "useful words\n"
	digest := crypt.Digest([]byte(words))
	prepare(maker, "PUT", "/r/files/tool.txt", words)
	prepare(admin, "PUT", "/r/intel/all.zip", "an archive")

	// A key pair outside cratectl signs the snapshot and the bundle.
	public, sign := outsideSigner(t, admin)

	const repo, release = "/api/v1/repositories/files/", "/api/v1/releases/tool/1.0.0/"
	in := "/api/v1/repositories/{repository}/"
	of := "/api/v1/releases/{name}/{version}/"
	change(managementChange{operation: "PUT " + in + "labels", token: admin, path: repo + "labels", body: `{"labels":{"team":"words"}}`})
	change(managementChange{operation: "PUT " + in + "properties", token: maker, path: repo + "properties", body: `{"path":"tool.txt","properties":{"stage":"dev"}}`})
	change(managementChange{operation: "PUT " + in + "owners", token: admin, path: repo + "owners", body: `{"owners":["zoe","amy"],"teams":["Release Team"]}`})
	change(managementChange{operation: "PUT " + in + "selectors", token: admin, path: repo + "selectors", body: `{"actor":"guest","selectors":[{"selector":"docs/","write":false}]}`})
	change(managementChange{operation: "PUT " + in + "quota", token: admin, path: repo + "quota", body: `{"max_bytes":1000000,"max_artifacts":100}`})
	change(managementChange{operation: "PUT " + in + "signature-policy", token: admin, path: "/api/v1/repositories/images/signature-policy", body: `{"policy":{"public_keys":[` + string(public) + `],"required_predicates":["https://sigstore.dev/cosign/sign/v1"]}}`})
	change(managementChange{operation: "PUT /api/v1/templates/{template}", token: admin, path: "/api/v1/templates/plain", body: `{"definition":{"format":"generic","mode":"hosted","access":"restricted"},"labels":{"made":"here"}}`})
	change(managementChange{operation: "DELETE /api/v1/templates/{template}", token: admin, path: "/api/v1/templates/plain"})

	// Assessment.
	change(managementChange{operation: "PUT /api/v1/intelligence/feeds/{feed}", token: admin, path: "/api/v1/intelligence/feeds/osv", body: `{"public_keys":[` + string(public) + `],"repository":"intel","max_age_seconds":86400}`})
	change(managementChange{document: true, operation: "POST /api/v1/intelligence/feeds/{feed}/snapshots", token: admin, path: "/api/v1/intelligence/feeds/osv/snapshots",
		body: sign(store.IntelligenceManifestType, `{"feed":"osv","version":1,"published_at":"`+time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)+`","archives":{"npm":{"path":"all.zip","sha256":"`+crypt.Digest([]byte("an archive"))+`"}}}`)})
	change(managementChange{operation: "PUT " + in + "vulnerability-policy", token: admin, path: repo + "vulnerability-policy", body: `{"policy":{"feed":"osv","max_cvss":7,"deny_unscored":false,"scanner_actors":["scan-bot"]}}`})
	change(managementChange{document: true, operation: "PUT " + in + "sbom", token: maker, path: repo + "sbom?path=tool.txt", body: `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"words","version":"1.0.0","purl":"pkg:npm/words@1.0.0"}]}`})
	change(managementChange{operation: "POST " + in + "scans", token: maker, path: repo + "scans", body: `{"path":"tool.txt"}`})
	if got := change(managementChange{operation: "POST " + in + "scans/rescan", token: maker, path: repo + "scans/rescan"}); !strings.Contains(got, `["tool.txt"]`) {
		t.Fatal("rescan", got)
	}
	if got := change(managementChange{operation: "POST " + in + "scans/results", token: scanner, path: repo + "scans/results", body: `{"path":"tool.txt","artifact_digest":"` + digest + `","snapshot_version":1,"scanner":"words 1","status":"complete","error":"","isolation":"none","findings":[]}`}); !strings.Contains(got, `"decision":"allowed"`) {
		t.Fatal("scan", got)
	}
	change(managementChange{operation: "POST " + in + "scans/evaluate", token: maker, path: repo + "scans/evaluate"})
	change(managementChange{operation: "PUT " + in + "waivers/{id}", token: admin, path: repo + "waivers/later", body: `{"vulnerability":"CVE-2026-0001","purl_prefix":"pkg:npm/words","reason":"not reached","expires_at":"` + time.Now().AddDate(0, 1, 0).UTC().Format(time.RFC3339) + `"}`})
	change(managementChange{operation: "DELETE " + in + "waivers/{id}", token: admin, path: repo + "waivers/later"})
	change(managementChange{document: true, operation: "PUT " + in + "vex", token: admin, path: repo + "vex?path=tool.txt", body: `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"vulnerability":{"name":"CVE-2026-0001"},"products":[{"@id":"pkg:npm/words@1.0.0"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`})

	// A release, from its build to its destinations.
	change(managementChange{operation: "PUT /api/v1/builds", token: maker, path: "/api/v1/builds", body: `{"name":"tool","number":"7","modules":[{"id":"words","artifacts":[{"name":"tool.txt","sha256":"` + digest + `"}]}]}`, kept: true})
	change(managementChange{operation: "PUT /api/v1/release-stages/{stage}", token: admin, path: "/api/v1/release-stages/live", body: `{"position":1,"required_approvals":1,"targets":{"files":"live"}}`})
	create := managementChange{operation: "POST /api/v1/releases", token: maker, path: "/api/v1/releases", body: `{"name":"tool","version":"1.0.0","artifacts":[{"repository":"files","path":"tool.txt"}]}`}
	change(create)
	change(managementChange{operation: "POST " + of + "approvals", token: admin, path: release + "approvals", body: `{"stage":"live","decision":"approve","reason":"read it"}`})
	change(managementChange{operation: "POST " + of + "promote", token: maker, path: release + "promote", body: `{"stage":"live"}`})
	change(managementChange{operation: "POST /api/v1/releases/{name}/stages/{stage}/rollback", token: maker, path: "/api/v1/releases/tool/stages/live/rollback", body: `{"version":"1.0.0"}`})
	document := nugetHTTP(t, s, maker, "GET", release+"bundle-document", nil, "")
	change(managementChange{document: true, operation: "PUT " + of + "bundle-signature", token: maker, path: release + "bundle-signature", body: sign(store.ReleaseBundlePayloadType, document.Body.String())})
	change(managementChange{operation: "POST " + of + "distributions", token: maker, path: release + "distributions", body: `{"destination":"edge","wave":1}`})
	var bundle store.BundleDocument
	if err := json.Unmarshal(document.Body.Bytes(), &bundle); err != nil {
		t.Fatal(err)
	}
	receipt, _ := json.Marshal(store.Receipt{Format: store.ReleaseReceiptFormat, Destination: "edge", Name: "tool", Version: "1.0.0", ManifestDigest: bundle.ManifestDigest, Files: bundle.Files, ImportedAt: time.Now().UTC()})
	change(managementChange{document: true, operation: "POST " + of + "distributions/{destination}/acknowledgment", token: maker, path: release + "distributions/edge/acknowledgment", body: string(receipt)})
	change(managementChange{operation: "POST " + of + "distributions/{destination}/withdraw", token: maker, path: release + "distributions/edge/withdraw", body: `{"reason":"replaced"}`})

	// Sign-in and accounts.
	change(managementChange{operation: "PUT /api/v1/workload-identities/{name}", token: admin, path: "/api/v1/workload-identities/ci", body: `{"issuer":"https://ci.example.test","audience":"cratectl","public_keys":[` + string(public) + `],"claims":{"repository":"words"},"actor":"words-ci","role":"reader","max_ttl_seconds":600,"enabled":false}`})
	change(managementChange{operation: "PUT /api/v1/directory", token: admin, path: "/api/v1/directory", body: `{"config":{"url":"ldaps://ldap.example.test","user_dn_template":"uid={user},ou=people,dc=example,dc=test","group_base_dn":"ou=groups,dc=example,dc=test","group_filter":"(member={dn})","role_mappings":{"cn=staff,ou=groups,dc=example,dc=test":"reader"}},"enabled":false}`})
	change(managementChange{operation: "PUT /api/v1/saml", token: admin, path: "/api/v1/saml", body: `{"idp_metadata_url":"https://idp.example.test/metadata","groups_attribute":"groups","role_mappings":{"staff":"reader"},"max_session_seconds":3600,"enabled":false}`})
	change(managementChange{operation: "PUT /api/v1/oidc", token: admin, path: "/api/v1/oidc", body: `{"issuer":"https://idp.example.test/","client_id":"words","client_secret_ref":"idp","scopes":["openid"],"actor_claim":"sub","groups_claim":"groups","role_mappings":{"staff":"reader"},"max_session_seconds":3600,"enabled":false}`})
	change(managementChange{operation: "PUT /api/v1/scim/roles", token: admin, path: "/api/v1/scim/roles", body: `{"mappings":{"Staff":"reader"}}`})
	change(managementChange{operation: "POST /api/v1/projections/rebuild", token: admin, path: "/api/v1/projections/rebuild"})
	var options struct {
		State     string
		PublicKey struct{ Challenge string }
	}
	if err := json.Unmarshal([]byte(prepare(admin, "POST", "/api/v1/passkeys/registration", "")), &options); err != nil {
		t.Fatal(err)
	}
	id := []byte("a passkey of the operator")
	client := `{"type":"webauthn.create","challenge":"` + options.PublicKey.Challenge + `","origin":"` + s.PublicURL + `"}`
	passkey := webauthn.Encode(id)
	change(managementChange{document: true, operation: "POST /api/v1/passkeys", token: admin, path: "/api/v1/passkeys", kept: true, body: `{"state":"` + options.State + `","label":"desk","credential":{"id":"` + passkey + `","type":"public-key","response":{"clientDataJSON":"` +
		webauthn.Encode([]byte(client)) + `","attestationObject":"` + webauthn.Encode(attestation(t, "registry.example.test", id)) + `"}}}`})
	change(managementChange{operation: "DELETE /api/v1/passkeys/{id}", token: admin, path: "/api/v1/passkeys/" + passkey, kept: true})

	// The description and this test name the same operations.
	optional, _, _ := keyOperations(t)
	r.covers(optional, "POST "+in+"replication/run", "POST "+in+"replication/push", "PUT "+in+"replication/schedule", "PUT "+in+"replication/conflicts")

	// A refused request leaves its key free. Many copies make one release.
	second := create
	second.body = strings.NewReplacer("1.0.0", "2.0.0", "tool.txt", "later.txt").Replace(create.body)
	if w := second.send(s, maker, second.body, "patient-release"); w.Code != 404 {
		t.Fatal("a release of an absent artifact", w.Code, w.Body.String())
	}
	prepare(maker, "PUT", "/r/files/later.txt", "later words\n")
	before, copies := r.journaled(), sync.WaitGroup{}
	var answers [8]*httptest.ResponseRecorder
	for n := range answers {
		copies.Go(func() { answers[n] = second.send([]*Server{s, r.other}[n%2], maker, second.body, "patient-release") })
	}
	copies.Wait()
	first := 0
	for _, w := range answers {
		if w.Code != 201 || w.Body.String() != answers[0].Body.String() {
			t.Error("a copy of the release request", w.Code, w.Body.String())
		}
		if w.Header().Get("Idempotent-Replayed") == "" {
			first++
		}
	}
	if n := r.journaled() - before; first != 1 || n != 1 {
		t.Error("eight copies of one release request made", first, "first answers and", n, "journal records")
	}

	// Much later every answer is still the first one.
	reader := grantActor(t, d.OwnerDSN, "schema-http", "operator", "reader")
	stranger := grantActor(t, d.OwnerDSN, "schema-http", "stranger", "reader")
	r.settled(admin, reader, stranger)
	for _, repo := range []string{"files", "live"} {
		prepare(admin, "PUT", "/api/v1/repositories/"+repo+"/grants", `{"actor":"maker","read":false,"write":false}`)
	}
	prepare(admin, "PUT", "/api/v1/repositories/files/grants", `{"actor":"scan-bot","read":false,"write":false}`)
	for _, m := range r.all {
		if m.change.token == admin {
			continue
		}
		w := m.change.send(s, m.change.token, m.change.body, m.key)
		if m.change.kept {
			r.same("without a grant", m, w)
		} else if w.Code != 403 && w.Code != 404 {
			t.Errorf("%s repeated without a grant: %d %s", m.change.operation, w.Code, w.Body.String())
		}
	}
	t.Log(len(r.all), "changes")
}

// A replication run makes many changes, and its summary is the answer. A
// repeated request gets that summary and starts no other run. A repeated
// decision on a conflict or a schedule, which arrives after a later one, does
// not undo that one.
func TestReplicationRequestsCanBeRepeated(t *testing.T) {
	p, done := newReplicationPair(t, "repeat-replica")
	defer done()
	const replica, inbound = "federated", "inbound"
	feed := func(name string) *store.ReplicationSettings {
		return &store.ReplicationSettings{IntervalSeconds: 300, Deletion: "retain",
			Source: upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}}
	}
	hosted := func(name string, settings store.RepositorySettings) store.Repository {
		return store.Repository{Name: name, Format: "generic", Mode: "hosted", Access: "tenant", Settings: settings}
	}
	mavenRepositories(t, p.s, p.source, hosted("site-a", store.RepositorySettings{}), hosted("site-b", store.RepositorySettings{}),
		hosted("outbound", store.RepositorySettings{ReplicationPush: &store.ReplicationPush{IntervalSeconds: 300,
			Target: upstream.Config{URL: p.rbase + "/api/v1/repositories/" + inbound + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "push-target"}}}))
	mavenRepositories(t, p.rs, p.replica, hosted(replica, store.RepositorySettings{Replication: feed("site-a")}),
		hosted(inbound, store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "retain"}}))
	for _, repo := range []string{"site-a", "outbound"} {
		mavenPut(t, p.s, p.sourceOwner, repo, "app.txt", "built at site A\n")
	}
	mavenPut(t, p.s, p.sourceOwner, "site-b", "app.txt", "built at site B\n")

	send := func(s *Server, token, method, path, body, key string) *httptest.ResponseRecorder {
		t.Helper()
		return mavenHTTP(t, s, token, method, "/api/v1/repositories/"+path, body, "Idempotency-Key", key)
	}
	first := func(s *Server, token, method, path, body, key, want string) string {
		t.Helper()
		w := send(s, token, method, path, body, key)
		if w.Code != 200 || w.Header().Get("Idempotent-Replayed") != "" || !strings.Contains(w.Body.String(), want) {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	again := func(s *Server, token, method, path, body, key, answer string) {
		t.Helper()
		if w := send(s, token, method, path, body, key); w.Code != 200 || w.Header().Get("Idempotent-Replayed") != "true" || w.Body.String() != answer {
			t.Error("repeated", method, path, w.Code, w.Body.String(), "first", answer)
		}
		if w := send(s, token, method, path, body+" ", key); w.Code != 409 || !strings.Contains(w.Body.String(), "idempotency_key_reused") {
			t.Error(method, path, "took its key for another request", w.Code, w.Body.String())
		}
	}
	for _, run := range []struct {
		s                     *Server
		token, repo, at, kind string
	}{{p.rs, p.replicaAdmin, replica, "site-a", "/replication/run"}, {p.s, p.sourceOwner, "outbound", "outbound", "/replication/push"}} {
		holds := replica
		if run.repo == "outbound" {
			holds = inbound
		}
		answer := first(run.s, run.token, "POST", run.repo+run.kind, "", "first-run", `"copied":1`)
		mavenPut(t, p.s, p.sourceOwner, run.at, "later.txt", "later\n")
		again(run.s, run.token, "POST", run.repo+run.kind, "", "first-run", answer)
		if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/r/"+holds+"/later.txt", ""); w.Code != 404 {
			t.Error("a repeated request ran", run.kind, w.Code)
		}
		first(run.s, run.token, "POST", run.repo+run.kind, "", "second-run", `"copied":1`)
		again(run.s, run.token, "POST", run.repo+run.kind, "", "first-run", answer)
		if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/r/"+holds+"/later.txt", ""); w.Code != 200 {
			t.Error("a new request did not run", run.kind, w.Code)
		}
	}

	status := func(want string) {
		t.Helper()
		if w := mavenHTTP(t, p.rs, p.replicaAdmin, "GET", "/api/v1/repositories/"+replica+"/replication/status", ""); w.Code != 200 || !strings.Contains(w.Body.String(), want) {
			t.Error("status lacks", want, w.Code, w.Body.String())
		}
	}
	on := first(p.rs, p.replicaAdmin, "PUT", replica+"/replication/schedule", `{"enabled":true}`, "schedule-on", `"schedule_enabled":true`)
	first(p.rs, p.replicaAdmin, "PUT", replica+"/replication/schedule", `{"enabled":false}`, "schedule-off", `"schedule_enabled":false`)
	again(p.rs, p.replicaAdmin, "PUT", replica+"/replication/schedule", `{"enabled":true}`, "schedule-on", on)
	status(`"schedule_enabled":false`)

	settings, _ := json.Marshal(store.RepositorySettings{Replication: feed("site-b")})
	if err := p.rs.DB.Tx(t.Context(), p.replica, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE cratectl.repositories SET settings=$2 WHERE name=$1`, replica, settings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	first(p.rs, p.replicaAdmin, "POST", replica+"/replication/run", "", "other-site", `"conflict":1`)
	decide := func(resolution string) string {
		body, _ := json.Marshal(store.ReplicationConflictResolution{Path: "app.txt", LocalDigest: crypt.Digest([]byte("built at site A\n")), SourceDigest: crypt.Digest([]byte("built at site B\n")), Resolution: resolution, Reason: "review"})
		return string(body)
	}
	kept := first(p.rs, p.replicaAdmin, "PUT", replica+"/replication/conflicts", decide("keep"), "keep-the-copy", `"resolution":"keep"`)
	first(p.rs, p.replicaAdmin, "PUT", replica+"/replication/conflicts", decide(""), "open-it-again", `"conflicts":1`)
	again(p.rs, p.replicaAdmin, "PUT", replica+"/replication/conflicts", decide("keep"), "keep-the-copy", kept)
	status(`"conflicts":1`)
}
