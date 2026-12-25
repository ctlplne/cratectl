//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"ctlplne.dev/cratectl/internal/blob"
	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
)

// The changes that need a key, at least to apply what was previewed, are made
// once like those of TestEveryManagementChangeCanBeRepeated: repositories and
// access to them, retirement and holds, retention and purges, repairs, the
// maintenance of storage, credentials, webhooks and exports of Go modules. A
// repeated request gets the first answer after the state has moved on: a
// matter is reviewed, a job was cancelled, a credential was replaced. It never
// gets a token again. With that test and the one of replication this covers
// every change that the API description gives a key. The others only preview,
// or carry an identity of their own.
func TestEveryMaintenanceChangeCanBeRepeated(t *testing.T) {
	s, d, admin, identity := schemaServer(t)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	r := newRepeatedChanges(t, s, d)
	second := grantActor(t, d.OwnerDSN, "schema-http", "approver", "admin")
	in := "/api/v1/repositories/{repository}/"
	const files, maintenance = "/api/v1/repositories/files/", "/api/v1/maintenance/"
	change := func(operation, path, body string) string {
		t.Helper()
		return r.change(managementChange{operation: operation, token: admin, path: path, body: body})
	}
	field := func(answer, name string) string {
		t.Helper()
		var all map[string]any
		if err := json.Unmarshal([]byte(answer), &all); err != nil {
			t.Fatal(err, answer)
		}
		value, _ := all[name].(string)
		if value == "" {
			t.Fatal("no", name, "in", answer)
		}
		return value
	}
	put := func(path, content string) string {
		t.Helper()
		mavenPut(t, s, admin, "files", path, content)
		return crypt.Digest([]byte(content))
	}
	local := func(digest string) string {
		t.Helper()
		f, err := s.Blobs.Open(identity.Tenant, digest)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return f.Name()
	}
	long := time.Now().Add(-72 * time.Hour)
	age := func(path string) {
		t.Helper()
		if err := os.Chtimes(path, long, long); err != nil {
			t.Fatal(err)
		}
	}
	sql := func(statement string) {
		t.Helper()
		if _, err := r.owner.Exec(t.Context(), statement); err != nil {
			t.Fatal(err)
		}
	}
	done := func(job string) {
		t.Helper()
		waitRepair(t, s, identity, job, func(j store.Job) bool { return j.State == "succeeded" })
	}

	// Repositories, access and decisions.
	change("POST /api/v1/repositories", "/api/v1/repositories", `{"name":"files","format":"generic","mode":"hosted","access":"restricted"}`)
	for name, format := range map[string]string{"closing": "generic", "wheels": "pypi", "feed": "nuget", "images": "oci", "modules": "go"} {
		r.prepare(admin, "POST", "/api/v1/repositories", `{"name":"`+name+`","format":"`+format+`","mode":"hosted","access":"restricted"}`)
	}
	change("PUT "+in+"grants", files+"grants", `{"actor":"maker","read":true,"write":true}`)
	tool, old := put("tool.txt", "useful words\n"), put("old.txt", "old words\n")
	change("PUT "+in+"decisions", files+"decisions", `{"path":"tool.txt","digest":"`+tool+`","decision":"allowed"}`)
	change("PUT "+in+"policy", "/api/v1/repositories/closing/policy", `{"require_review":true}`)
	change("PUT "+in+"state", "/api/v1/repositories/closing/state", `{"action":"archive","expected_revision":0,"reason":"finished"}`)
	wheel, _, w := publishNativeLifecycleFixture(t, s, admin, "wheels", "pypi")
	if w.Code >= 300 {
		t.Fatal("a wheel", w.Code, w.Body.String())
	}
	change("PUT "+in+"yanks", "/api/v1/repositories/wheels/yanks", `{"filename":"`+wheel+`","yanked":true,"reason":"a wrong word"}`)
	change("POST "+in+"nuget/reindex", "/api/v1/repositories/feed/nuget/reindex", `{"limit":10,"reason":"a new catalog"}`)

	// A proxy and its source.
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "words from elsewhere\n") }))
	defer source.Close()
	r.prepare(admin, "POST", "/api/v1/repositories", `{"name":"mirror","format":"generic","mode":"proxy","access":"restricted","settings":{"upstream":{"url":"`+source.URL+`/","networks":["127.0.0.1/32"]}}}`)
	if w := mavenHTTP(t, s, admin, "GET", "/r/mirror/words.txt", ""); w.Code != 200 {
		t.Fatal("through the proxy", w.Code, w.Body.String())
	}
	change("PUT "+in+"cache", "/api/v1/repositories/mirror/cache", `{"path":"words.txt"}`)
	change("PUT "+in+"configuration", "/api/v1/repositories/mirror/configuration", `{"expected_revision":0,"settings":{"upstream":{"url":"`+source.URL+`/moved/","networks":["127.0.0.1/32"]}},"reason":"it moved"}`)

	// Retirement, holds, retention and purges.
	change("PUT "+in+"artifacts/lifecycle", files+"artifacts/lifecycle", `{"path":"old.txt","digest":"`+old+`","action":"delete","expected_revision":0,"reason":"replaced"}`)
	image := lifecyclePublish(t, s, admin, "images", "a picture")
	change("PUT "+in+"artifacts/holds/{case_id}", "/api/v1/repositories/images/artifacts/holds/case-7", `{"path":"app/manifests/sha256:`+image+`","digest":"`+image+`","action":"hold","expected_revision":0,"reason":"a question"}`)
	put("unused.txt", "unused words\n")
	sql(`UPDATE cratectl.artifacts SET created_at=now()-interval '200 days' WHERE tenant='schema-http' AND path='unused.txt'`)
	sql(`UPDATE cratectl.artifact_lifecycle SET changed_at=changed_at-interval '2 hours' WHERE tenant='schema-http' AND path='old.txt'`)
	change("PUT "+in+"retention-policies/{name}", files+"retention-policies/unused", `{"expected_revision":0,"min_age_seconds":8640000,"keep_last":0,"protect_tagged":false,"enabled":true,"reason":"unused files"}`)
	plan := r.prepare(admin, "POST", files+"retention-policies/unused/runs", `{"expected_revision":1,"reason":"a hundred days old","dry_run":true}`)
	change("POST "+in+"retention-policies/{name}/runs", files+"retention-policies/unused/runs", `{"expected_revision":1,"reason":"a hundred days old","evaluated_at":"`+field(plan, "evaluated_at")+`","preview_digest":"`+field(plan, "preview_digest")+`"}`)
	change("PUT "+in+"retention-policies/{name}/schedule", files+"retention-policies/unused/schedule", `{"expected_revision":0,"expected_policy_revision":1,"expected_source_revision":0,"interval_seconds":604800,"max_targets":12,"enabled":true,"authorize_future_retirements":true,"reason":"every week"}`)
	plan = r.prepare(admin, "POST", files+"purges", `{"retired_seconds":3600,"max_targets":100,"reason":"long retired","dry_run":true}`)
	change("POST "+in+"purges", files+"purges", `{"retired_seconds":3600,"max_targets":100,"reason":"long retired","preview_digest":"`+field(plan, "digest")+`"}`)
	change("PUT "+in+"purge-schedule", files+"purge-schedule", `{"interval_seconds":86400,"retired_seconds":7200,"max_targets":50,"reason":"every day","enabled":true,"authorize_future_purges":true,"expected_revision":0}`)

	// A matter that holds an image, releases of it, one withdrawn and one that a
	// second administrator approves.
	const matter = "/api/v1/hold-matters/review"
	change("PUT /api/v1/hold-matters/{matter}", matter, `{"expected_revision":0,"title":"A review","reason":"to compare","state":"open"}`)
	operate := func(action string) (sequence int64, digest, job string) {
		t.Helper()
		plan := r.prepare(admin, "POST", matter+"/operations/preview", `{"action":"`+action+`","reason":"to compare pictures","targets":[{"repository":"images","path":"app/manifests/sha256:`+image+`"}]}`)
		answer := r.change(managementChange{document: true, operation: "POST /api/v1/hold-matters/{matter}/operations", token: admin, path: matter + "/operations", body: plan})
		var out struct{ Operation store.MatterOperation }
		if err := json.Unmarshal([]byte(answer), &out); err != nil || out.Operation.Sequence < 1 {
			t.Fatal(err, answer)
		}
		return out.Operation.Sequence, out.Operation.Plan.Digest, out.Operation.Job
	}
	_, _, placement := operate("hold")
	stop := repairWorker(t, s, d)
	done(placement)
	stop()
	for _, review := range []struct{ action, token string }{{"cancel", admin}, {"approve", second}} {
		sequence, digest, _ := operate("release_hold")
		r.change(managementChange{operation: "POST /api/v1/hold-matters/{matter}/operations/{operation}/" + review.action, token: review.token,
			path: fmt.Sprintf("%s/operations/%d/%s", matter, sequence, review.action), body: `{"expected_revision":1,"preview_digest":"` + digest + `","reason":"it was compared"}`})
	}

	// Repairs, credentials, webhooks, queues and jobs.
	repair := field(change("POST "+in+"artifacts/repairs", files+"artifacts/repairs", `{"path":"tool.txt","digest":"`+tool+`","expected_source_revision":0,"reason":"a damaged disk","provenance":"the maker's own copy"}`), "job")
	r.change(managementChange{media: "application/octet-stream", operation: "PUT /api/v1/maintenance/repairs/{job}/source", token: admin, path: maintenance + "repairs/" + repair + "/source", body: "useful words\n"})
	expires := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	token := func(operation, path, body string) string {
		t.Helper()
		return r.change(managementChange{secret: true, operation: operation, token: admin, path: path, body: body})
	}
	issued := field(token("POST /api/v1/credentials", "/api/v1/credentials", `{"actor":"visitor","role":"reader","description":"for a visit","expires_at":"`+expires+`"}`), "id")
	replacement := field(token("POST /api/v1/credentials/{credential}/rotate", "/api/v1/credentials/"+issued+"/rotate", `{"expires_at":"`+expires+`","grace_seconds":60}`), "id")
	change("POST /api/v1/credentials/{credential}/revoke", "/api/v1/credentials/"+replacement+"/revoke", `{"grace_seconds":30}`)
	change("POST /api/v1/credentials/sessions/revoke", "/api/v1/credentials/sessions/revoke", `{"source":"oidc","actor":"visitor"}`)
	const hook = "/api/v1/notifications/endpoints/{name}"
	change("PUT "+hook, "/api/v1/notifications/endpoints/words", `{"upstream":{"url":"https://hooks.example.test/words","networks":["203.0.113.0/24"]},"events":["release.*"],"repositories":["files"]}`)
	change("DELETE "+hook, "/api/v1/notifications/endpoints/words", "")
	change("PUT /api/v1/jobs/queues/{queue}", "/api/v1/jobs/queues/integrity", `{"capacity":50000,"max_running":4,"max_attempts":6,"retry_seconds":7,"retry_max_seconds":301}`)
	sweep := field(change("POST "+maintenance+"integrity-sweeps", maintenance+"integrity-sweeps", `{"repository":"files"}`), "job")
	change("POST /api/v1/jobs/{job_id}/{action}", "/api/v1/jobs/"+sweep+"/cancel", `{}`)
	change("PUT "+maintenance+"integrity-schedules/{name}", maintenance+"integrity-schedules/weekly", `{"expected_revision":0,"repository":"files","interval_seconds":604800,"sample_size":13,"enabled":true,"reason":"a weekly sample"}`)
	change("POST "+maintenance+"reconciliations", maintenance+"reconciliations", `{"page_size":77}`)

	// What crashes left behind, on disk and in the object store.
	orphan, err := s.Blobs.Put(t.Context(), identity.Tenant, io.LimitReader(zeros{}, 100), "", -1)
	if err != nil {
		t.Fatal(err)
	}
	age(local(orphan.Digest))
	staged := filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(local(tool)))), "staged", stagingName(t))
	if err := os.WriteFile(staged, []byte("half a file"), 0600); err != nil {
		t.Fatal(err)
	}
	age(staged)
	inventory := field(change("POST "+maintenance+"storage-inventories", maintenance+"storage-inventories", `{"page_size":99}`), "job")
	stop = repairWorker(t, s, d)
	done(inventory)
	stop()
	for _, kind := range []string{"staging-reclamations", "cas-reclamations"} {
		plan = r.prepare(admin, "POST", maintenance+kind, `{"inventory":"`+inventory+`","reason":"left by a crash","dry_run":true}`)
		change("POST "+maintenance+kind, maintenance+kind, `{"inventory":"`+inventory+`","reason":"left by a crash","dry_run":false,"preview_digest":"`+field(plan, "preview_digest")+`"}`)
	}
	change("PUT "+maintenance+"cas-reclamation-schedule", maintenance+"cas-reclamation-schedule", `{"interval_seconds":86400,"page_size":88,"reason":"every night","enabled":true,"authorize_future_reclamation":true,"expected_revision":0}`)
	const access, secret = "cratectl-test-access", "cratectl-test-secret-key-0123456789"
	endpoint, close := objectStoreGateway(t, access, secret)
	defer close()
	if code, body := s3curl(t, access, secret, "--request", "PUT", endpoint+"/cratectl-repeated"); code != "200" {
		t.Fatal("create bucket", code, body)
	}
	remote, err := blob.NewS3(blob.S3Config{Endpoint: endpoint, Bucket: "cratectl-repeated", Region: "us-east-1", AccessKey: access, SecretKey: secret}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Blobs.SetRemote(remote, nil)
	change("POST "+maintenance+"object-store/repair", maintenance+"object-store/repair", `{"digests":["`+tool+`"],"dry_run":false}`)
	age(local(tool))
	change("POST "+maintenance+"tiering", maintenance+"tiering", `{"older_than_days":2,"limit":9,"dry_run":false}`)
	change("PUT "+maintenance+"tier-schedule", maintenance+"tier-schedule", `{"older_than_days":3,"limit":11,"interval_seconds":7200,"enabled":true,"expected_revision":0}`)

	// Exports of a Go module: of one version, of a set and for a project.
	const module, exports = "go.cratectl.invalid/Owned/app", "/api/v1/go/"
	c := gomodule.Coordinate{Module: module, Version: "v1.0.0"}
	mod := []byte("module " + module + "\n\ngo 1.26\n")
	if w := goHTTP(t, s, admin, "PUT", "/go/modules/"+c.Prefix()+".zip", goPublicationFixtureMod(t, c, "words", mod)); w.Code != 201 {
		t.Fatal("a Go module", w.Code, w.Body.String())
	}
	// These compare requests by their meaning, and name what they export by the
	// digest of its manifest.
	export := func(operation, path, body string) string {
		t.Helper()
		return r.change(managementChange{document: true, operation: operation, token: admin, path: path, body: body, another: strings.Replace(body, `_seconds":`, `_seconds":1`, 1)})
	}
	control := func(operation, path, answer string) {
		t.Helper()
		var session struct{ Manifest blob.Object }
		if err := json.Unmarshal([]byte(answer), &session); err != nil || session.Manifest.Digest == "" {
			t.Fatal(err, answer)
		}
		export(operation, fmt.Sprintf(path, field(answer, "id")), `{"action":"renew","expected_generation":1,"lifetime_seconds":800,"manifest_sha256":"`+session.Manifest.Digest+`"}`)
	}
	selection := `{"repository":"modules","module":"` + module + `","version":"v1.0.0","expected_source_revision":0`
	control("PATCH "+exports+"exports/{export}", exports+"exports/%s", export("POST "+exports+"exports", exports+"exports", selection+`,"lifetime_seconds":600}`))
	control("POST "+exports+"export-sets/{set}/control", exports+"export-sets/%s/control", export("POST "+exports+"export-sets", exports+"export-sets", `{"entries":[`+selection+`}],"lifetime_seconds":600,"max_artifact_bytes":1048576}`))
	project, _ := json.Marshal(store.GoRequirementExportRequest{Repository: "modules", MainGoMod: "module go.cratectl.invalid/project\ngo 1.27.0\nrequire " + module + " v1.0.0\n", LifetimeSeconds: 600, MaxArtifactBytes: 1 << 20})
	export("POST "+exports+"export-sets/requirements", exports+"export-sets/requirements", string(project))

	// The description, and these tests together, name the same changes.
	_, needed, without := keyOperations(t)
	r.covers(needed, "POST /api/v1/go/checksum/legacy-incidents/{sequence}/reviews") // TestGoModuleLegacyChecksumManagement…
	keyless := []string{
		"POST /api/v1/go/export-sets/preview", "POST /api/v1/go/export-sets/requirements/preview", "POST /api/v1/go/exports/preview", "POST /api/v1/hold-matters/{matter}/operations/preview",
		"POST /api/v1/maintenance/object-store/audit", "POST /api/v1/passkeys/registration",
		// A source names each page and file by its digest, and an identity token is spent once.
		"POST " + in + "replication/ingest", "POST /oidc/exchange/{tenant}/{policy}", "PUT " + in + "replication/ingest/content"}
	if got := slices.Sorted(maps.Keys(without)); !slices.Equal(got, keyless) {
		t.Error("changes without a key", got)
	}

	r.settled(admin, grantActor(t, d.OwnerDSN, "schema-http", "operator", "reader"), grantActor(t, d.OwnerDSN, "schema-http", "stranger", "reader"))
	t.Log(len(r.all), "changes")
}

// zeros is an endless file of zeros.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }
