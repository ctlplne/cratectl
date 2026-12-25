//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"go.yaml.in/yaml/v3"
)

// apiOperation is one operation of api/openapi.yaml with a request that
// satisfies its documented parameters and body.
type apiOperation struct {
	method, path, template string
	open                   bool
	query                  url.Values
	headers                map[string]string
	body                   []byte
}

type apiDocument struct{ root map[string]any }

func (d apiDocument) resolve(v any) map[string]any {
	m, _ := v.(map[string]any)
	for ref, ok := m["$ref"].(string); ok; ref, ok = m["$ref"].(string) {
		var at any = d.root
		for _, key := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			key = strings.NewReplacer("~1", "/", "~0", "~", "%7B", "{", "%7D", "}").Replace(key)
			switch in := at.(type) {
			case map[string]any:
				at = in[key]
			case []any:
				n, _ := strconv.Atoi(key)
				at = in[n]
			}
		}
		m = at.(map[string]any)
	}
	return m
}

// value builds one value that satisfies a schema: its example, default or
// first choice, else the smallest of its type. known names win.
func (d apiDocument) value(name string, raw any, known map[string]string) any {
	schema := d.resolve(raw)
	if v, ok := known[name]; ok && schema["type"] != "object" && schema["type"] != "array" {
		return v
	}
	for _, key := range []string{"example", "const", "default"} {
		if v, ok := schema[key]; ok {
			return v
		}
	}
	if choices, ok := schema["enum"].([]any); ok {
		return choices[0]
	}
	for _, key := range []string{"oneOf", "anyOf", "allOf"} {
		if choices, ok := schema[key].([]any); ok {
			return d.value(name, choices[0], known)
		}
	}
	kind := schema["type"]
	if kinds, ok := kind.([]any); ok {
		kind = kinds[0]
	}
	switch kind {
	case "object", nil:
		out := map[string]any{}
		properties, _ := schema["properties"].(map[string]any)
		required, _ := schema["required"].([]any)
		for key, property := range properties {
			if slices.Contains(required, any(key)) {
				out[key] = d.value(key, property, known)
			}
		}
		return out
	case "array":
		return []any{d.value(name, schema["items"], known)}
	case "integer", "number":
		if v, ok := schema["minimum"]; ok {
			return v
		}
		return 1
	case "boolean":
		return true
	}
	switch schema["format"] {
	case "date-time":
		return "2030-01-01T00:00:00Z"
	case "uri":
		return "https://example.test/"
	}
	return "sample-value"
}

func apiOperations(t *testing.T, known map[string]string) []apiOperation {
	t.Helper()
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var d apiDocument
	if err := yaml.Unmarshal(raw, &d.root); err != nil {
		t.Fatal(err)
	}
	out := []apiOperation{}
	for path, item := range d.root["paths"].(map[string]any) {
		shared, _ := item.(map[string]any)["parameters"].([]any)
		for method, raw := range item.(map[string]any) {
			if method == "parameters" {
				continue
			}
			operation := raw.(map[string]any)
			o := apiOperation{method: strings.ToUpper(method), path: path, template: path, query: url.Values{}, headers: map[string]string{}}
			security, declared := operation["security"].([]any)
			o.open = declared && len(security) == 0
			own, _ := operation["parameters"].([]any)
			for _, p := range append(slices.Clone(shared), own...) {
				p := d.resolve(p)
				name := p["name"].(string)
				value := fmt.Sprint(d.value(name, p["schema"], known))
				switch {
				case p["in"] == "path":
					o.path = strings.ReplaceAll(o.path, "{"+name+"}", url.PathEscape(value))
				case p["in"] == "header" && name == "Idempotency-Key":
					// Each operation has its own key, whether it needs one or not.
					o.headers[name] = fmt.Sprintf("%s-%d", known[name], len(out))
				case p["required"] != true:
				case p["in"] == "query":
					o.query.Set(name, value)
				case p["in"] == "header":
					o.headers[name] = value
				}
			}
			if strings.Contains(o.path, "{") {
				t.Fatal("undocumented path parameter", method, o.path)
			}
			if body := d.resolve(operation["requestBody"]); body != nil {
				content := body["content"].(map[string]any)
				for media, c := range content {
					o.headers["Content-Type"] = media
					o.body, _ = json.Marshal(d.value("", c.(map[string]any)["schema"], known))
				}
			}
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b apiOperation) int { return strings.Compare(a.path+a.method, b.path+b.method) })
	return out
}

func (o apiOperation) send(s *Server, token string) *httptest.ResponseRecorder {
	target := o.path
	if len(o.query) > 0 {
		target += "?" + o.query.Encode()
	}
	r := httptest.NewRequest(o.method, target, bytes.NewReader(o.body))
	for name, value := range o.headers {
		r.Header.Set(name, value)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// apiRequests completes requests that the description leaves open. Without them
// a refusal could be about the request and not about the caller. object is the
// name of every object, repository that of the repository.
func apiRequests(repository, object, digest string) (bodies, queries map[string]string) {
	key, _ := json.Marshal(hexPMPublicKey)
	envelope := `{"payloadType":"application/vnd.cratectl+json","payload":"e30=","signatures":[{"keyid":"","sig":"AAAA"}]}`
	api, repo, release := "/api/v1/", "/api/v1/repositories/"+repository+"/", "/api/v1/releases/"+object+"/1.0.0/"
	bodies = map[string]string{
		"PUT " + api + "intelligence/feeds/" + object:                 `{"public_keys":[` + string(key) + `],"repository":"` + repository + `","max_age_seconds":86400}`,
		"POST " + api + "intelligence/feeds/" + object + "/snapshots": envelope,
		"PUT " + api + "oidc":                                             `{"issuer":"https://idp.example.test/","client_id":"canary","client_secret_ref":"","scopes":["openid"],"actor_claim":"sub","groups_claim":"groups","role_mappings":{"staff":"reader"},"max_session_seconds":3600,"enabled":false}`,
		"PUT " + api + "scim/roles":                                       `{"mappings":{"staff":"reader"}}`,
		"PUT " + api + "templates/" + object:                              `{"definition":{"format":"generic","mode":"hosted","access":"restricted"}}`,
		"PUT " + api + "workload-identities/" + object:                    `{"issuer":"https://ci.example.test","audience":"cratectl","public_keys":[` + string(key) + `],"claims":{"repository":"words"},"actor":"words-ci","role":"reader","max_ttl_seconds":600,"enabled":false}`,
		"PUT " + api + "release-stages/" + object:                         `{"position":1,"required_approvals":0,"targets":{"` + repository + `":"` + repository + `-target"}}`,
		"POST " + api + "releases":                                        `{"name":"` + object + `","version":"1.0.0","artifacts":[{"repository":"` + repository + `","path":"words.txt"}]}`,
		"PUT " + api + "builds":                                           `{"name":"` + object + `","number":"1","modules":[{"id":"words","artifacts":[{"name":"words.txt","sha256":"` + digest + `"}]}]}`,
		"PUT " + release + "bundle-signature":                             envelope,
		"POST " + release + "distributions":                               `{"destination":"` + object + `","wave":1}`,
		"POST " + release + "distributions/" + object + "/acknowledgment": `{"format":"cratectl-receipt/v1","destination":"` + object + `","name":"` + object + `","version":"1.0.0","manifest_digest":"` + digest + `","files":[],"imported_at":"2026-12-24T00:00:00Z"}`,
		"POST " + release + "distributions/" + object + "/withdraw":       `{"reason":"words"}`,
		"PUT " + repo + "vulnerability-policy":                            `{"policy":null}`,
		"PUT " + repo + "signature-policy":                                `{"policy":null}`,
		"POST " + repo + "scans":                                          `{"path":"words.txt"}`,
		"POST " + repo + "scans/results":                                  `{"path":"words.txt","artifact_digest":"` + digest + `","snapshot_version":1,"scanner":"words","status":"complete","error":"","isolation":"none","findings":[]}`,
		"PUT " + repo + "state":                                           `{"action":"archive","expected_revision":0,"reason":"words"}`,
		"PUT " + repo + "sbom":                                            `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}`,
		"PUT " + repo + "vex":                                             `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://example.test/vex","author":"words","timestamp":"2026-12-24T00:00:00Z","version":1,"statements":[]}`,
		"PUT " + repo + "waivers/" + object:                               `{"vulnerability":"CVE-2026-0001","purl_prefix":"","reason":"words","expires_at":"` + time.Now().AddDate(0, 1, 0).UTC().Format(time.RFC3339) + `"}`,
		"PUT " + repo + "replication/conflicts":                           `{"path":"words.txt","local_digest":"` + digest + `","source_digest":"` + digest + `","resolution":"keep","reason":"words"}`,
	}
	queries = map[string]string{
		"GET " + api + "search":                         "q=words",
		"GET " + repo + "signatures":                    "image=words&digest=sha256:" + digest,
		"GET " + repo + "go/checksum/failures/evidence": "root_path=example.test/words/@v/v1.0.0.zip&source_revision=1&generation=1",
	}
	return bodies, queries
}

// memberOperations may be used by every credential of a tenant. They show what
// the credential may see and nothing else. The value is what an operation may
// name: the stages of releases are the tenant's own.
var memberOperations = map[string]string{
	"GET /api/v1/session": "", "GET /api/v1/repositories": "", "GET /api/v1/search": "", "GET /api/v1/impact": "", "GET /api/v1/graph": "",
	"GET /api/v1/builds": "", "GET /api/v1/release-stages": `"name":"canary-object"`, "GET /api/v1/distributions": "", "GET /api/v1/intelligence/feeds/{feed}": "",
	"GET /api/v1/openapi.yaml": "",
	// A person's own passkeys.
	"GET /api/v1/passkeys": "", "POST /api/v1/passkeys": "", "POST /api/v1/passkeys/registration": "", "DELETE /api/v1/passkeys/{id}": "",
}

// Every operation that api/openapi.yaml documents, 207 when this was written,
// is tried by callers who must not succeed, with a request that names real
// objects of a tenant. No credential and a wrong one get 401. The administrator
// of another tenant gets exactly the answers that a third tenant gets for names
// that exist nowhere, so the answers do not even tell that the objects exist. A
// reader and a writer of the same tenant without a grant are refused everything
// but the operations for all members, and those name neither the private
// repository nor the release, the build and the other objects that hold it.
// Nothing of the tenant's state changes, and its own administrator is never
// refused the same requests.
func TestEveryDocumentedOperationRefusesOutsiders(t *testing.T) {
	const repository, object = "canary-private", "canary-object"
	s, d, admin, _ := schemaServer(t)
	digest := crypt.Digest([]byte("canary words"))
	operations := func(repository, object, key string) []apiOperation {
		known := map[string]string{"repository": repository, "Idempotency-Key": key, "version": "1.0.0", "number": "1", "path": "words.txt", "digest": digest, "artifact_digest": digest}
		for _, name := range []string{"name", "feed", "template", "stage", "destination", "id", "matter", "policy", "set", "export"} {
			known[name] = object
		}
		out := apiOperations(t, known)
		bodies, queries := apiRequests(repository, object, digest)
		for n := range out {
			request := out[n].method + " " + out[n].path
			if body, ok := bodies[request]; ok {
				out[n].body = []byte(body)
				out[n].headers["Content-Type"] = "application/json"
				delete(bodies, request)
			}
			if query, ok := queries[request]; ok {
				out[n].query, _ = url.ParseQuery(query)
				delete(queries, request)
			}
		}
		if len(bodies)+len(queries) != 0 {
			t.Fatal("requests for operations that are not documented", bodies, queries)
		}
		return out
	}
	real := operations(repository, object, "outsiders-key-1")
	if len(real) < 210 {
		t.Fatal("only", len(real), "operations found")
	}

	for _, name := range []string{repository, repository + "-target"} {
		if w := nugetHTTP(t, s, admin, "POST", "/api/v1/repositories", []byte(`{"name":"`+name+`","format":"generic","mode":"hosted","access":"restricted"}`), "application/json", "Idempotency-Key", "create-"+name); w.Code != 201 {
			t.Fatal("create", w.Code, w.Body.String())
		}
	}
	if w := nugetHTTP(t, s, admin, "PUT", "/r/"+repository+"/words.txt", []byte("canary words"), "text/plain"); w.Code != 201 {
		t.Fatal("publish", w.Code, w.Body.String())
	}
	// Objects of the tenant that the requests name, in the order they need.
	for _, request := range []string{"PUT templates/" + object, "PUT workload-identities/" + object, "PUT release-stages/" + object, "PUT repositories/" + repository + "/labels",
		"POST releases", "POST releases/" + object + "/1.0.0/distributions", "PUT builds"} {
		n := slices.IndexFunc(real, func(o apiOperation) bool { return o.method+" "+strings.TrimPrefix(o.path, "/api/v1/") == request })
		if n < 0 {
			t.Fatal("no operation", request)
		}
		if w := real[n].send(s, admin); w.Code >= 300 {
			t.Fatal("prepare", request, w.Code, w.Body.String())
		}
	}

	owner, err := pgx.Connect(t.Context(), d.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	state := func() map[string]string {
		t.Helper()
		rows, err := owner.Query(t.Context(), `SELECT c.table_name FROM information_schema.columns c JOIN information_schema.tables t USING (table_schema,table_name) WHERE c.table_schema='cratectl' AND c.column_name='tenant' AND t.table_type='BASE TABLE' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(tables) < 80 {
			t.Fatal("tenant tables", len(tables), err)
		}
		out := map[string]string{}
		for _, table := range tables {
			var sum string
			if err := owner.QueryRow(t.Context(), `SELECT count(*)::text||' '||md5(COALESCE(string_agg(x::text,'|' ORDER BY x::text),'')) FROM `+pgx.Identifier{"cratectl", table}.Sanitize()+` x WHERE tenant='schema-http'`).Scan(&sum); err != nil {
				t.Fatal(table, err)
			}
			out[table] = sum
		}
		return out
	}
	other := grantActor(t, d.OwnerDSN, "another-tenant", "admin-elsewhere", "admin")
	third := grantActor(t, d.OwnerDSN, "third-tenant", "admin-elsewhere", "admin")
	reader := grantActor(t, d.OwnerDSN, "schema-http", "outsider", "reader")
	writer := grantActor(t, d.OwnerDSN, "schema-http", "unrelated", "writer")
	before := state()

	absent := operations("absent-private", "absent-object", "outsiders-key-1")
	normal := func(w *httptest.ResponseRecorder) string {
		body := strings.NewReplacer("canary-", "absent-", "another-tenant", "TENANT", "third-tenant", "TENANT").Replace(w.Body.String())
		return apiVolatile.ReplaceAllString(body, "*")
	}
	refused, members := 0, 0
	for n, o := range real {
		request := o.method + " " + o.path
		for _, token := range []string{"", strings.Repeat("x", 43)} {
			if w := o.send(s, token); w.Code != 401 && !o.open {
				t.Errorf("%s without a valid credential: %d %s", request, w.Code, w.Body.String())
			}
		}
		theirs, nobodys := o.send(s, other), absent[n].send(s, third)
		if theirs.Code != nobodys.Code || normal(theirs) != normal(nobodys) {
			t.Errorf("%s tells another tenant that the object exists: %d %.300s, for a name that does not: %d %.300s", request, theirs.Code, theirs.Body.String(), nobodys.Code, nobodys.Body.String())
		}
		for role, token := range map[string]string{"reader": reader, "writer": writer} {
			w := o.send(s, token)
			switch names, member := memberOperations[o.method+" "+o.template]; {
			case o.open:
			case member:
				members++
				if shown := strings.ReplaceAll(w.Body.String(), names, ""); strings.Contains(shown, "canary-") || w.Code >= 500 {
					t.Errorf("%s shows a %s without a grant private names: %d %s", request, role, w.Code, w.Body.String())
				}
			case role == "writer" && request == "PUT /api/v1/builds" && w.Code == 409:
				// Writers share the tenant's build numbers and cannot take one twice.
			case w.Code != 403 && w.Code != 404:
				t.Errorf("%s by a %s without a grant: %d %s", request, role, w.Code, w.Body.String())
			default:
				refused++
			}
		}
	}
	if members != 2*len(memberOperations) {
		t.Error("operations for all members that are not documented", members, len(memberOperations))
	}
	for table, sum := range state() {
		if sum != before[table] {
			t.Errorf("outsiders changed %s: %s, before %s", table, sum, before[table])
		}
	}
	for _, o := range operations(repository, object, "administrator-1") {
		if w := o.send(s, admin); !o.open && (w.Code == 401 || w.Code >= 500 || w.Code == 403 && !strings.Contains(w.Body.String(), "separation_of_duties")) {
			t.Errorf("%s %s by the administrator: %d %s", o.method, o.path, w.Code, w.Body.String())
		}
	}
	t.Log(len(real), "operations;", refused, "refusals to members without a grant")
}

// apiVolatile matches what differs between two equal answers: times, digests
// and random identifiers.
var apiVolatile = regexp.MustCompile(`"oldest_pending_seconds":\d+|\d{4}-\d\d-\d\dT[0-9:.]+(?:Z|[+-]\d\d:\d\d)|[0-9a-f]{32,64}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{22}`)
