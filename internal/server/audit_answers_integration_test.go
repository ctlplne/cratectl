//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
)

// An auditor has the SHA-256 of a file and nothing else. The records answer
// what was served to whom, where it came from, which policy and which
// intelligence allowed it, and what the receiving site acknowledged. Each answer
// is in the tenant's journal or leads to a record there, and the journal
// verifies.
func TestAuditAnswersWhatWasServed(t *testing.T) {
	p, done := newReplicationPair(t, "audit-other")
	defer done()
	const file, content = "lib/lib-1.0.tgz", "the bytes of a library\n"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pool/"+file {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(content))
	}))
	defer origin.Close()
	source := upstream.Config{URL: origin.URL + "/pool/", Networks: []string{"127.0.0.1/32"}}
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "intel", Format: "generic", Mode: "hosted", Access: "tenant"}, store.Repository{Name: "live", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "mirror", Format: "generic", Mode: "proxy", Access: "restricted", RequireReview: true, Settings: store.RepositorySettings{Upstream: &source}})
	keys := 0
	call := func(want int, token, method, path, body string) string {
		t.Helper()
		keys++
		w := mavenHTTP(t, p.s, token, method, path, body, "Idempotency-Key", fmt.Sprintf("audit-answers-%d", keys))
		if w.Code != want {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	grant := func(actor, role string) string {
		t.Helper()
		token := grantActor(t, p.ownerDSN, p.source.Tenant, actor, role)
		call(200, p.sourceOwner, "PUT", "/api/v1/repositories/mirror/grants", fmt.Sprintf(`{"actor":%q,"read":true,"write":%t}`, actor, role != "reader"))
		return token
	}
	builder, robot, scanner := grant("builder", "writer"), grant("ci-robot", "reader"), grant("scan-bot", "writer")
	approver := grant("approver", "writer")

	// The file is fetched, analyzed under a policy and a signed snapshot of
	// intelligence, served, released and received by a site.
	public, sign := outsideSigner(t, p.sourceOwner)
	mavenPut(t, p.s, p.sourceOwner, "intel", "all.zip", "an archive")
	archive := crypt.Digest([]byte("an archive"))
	call(200, p.sourceOwner, "PUT", "/api/v1/intelligence/feeds/osv", `{"public_keys":[`+string(public)+`],"repository":"intel","max_age_seconds":86400}`)
	call(201, p.sourceOwner, "POST", "/api/v1/intelligence/feeds/osv/snapshots", sign(store.IntelligenceManifestType, `{"feed":"osv","version":7,"published_at":"`+time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)+`","archives":{"npm":{"path":"all.zip","sha256":"`+archive+`"}}}`))
	call(200, p.sourceOwner, "PUT", "/api/v1/repositories/mirror/vulnerability-policy", `{"policy":{"feed":"osv","max_cvss":7,"deny_unscored":false,"scanner_actors":["scan-bot"]}}`)
	if w := mavenHTTP(t, p.s, robot, "GET", "/r/mirror/"+file, ""); w.Code == 200 {
		t.Fatal("served before it was analyzed")
	}
	digest := crypt.Digest([]byte(content))
	call(201, builder, "PUT", "/api/v1/repositories/mirror/sbom?path="+file, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"lib","version":"1.0.0","purl":"pkg:generic/lib@1.0.0"}]}`)
	call(202, builder, "POST", "/api/v1/repositories/mirror/scans", `{"path":"`+file+`"}`)
	call(201, scanner, "POST", "/api/v1/repositories/mirror/scans/results", `{"path":"`+file+`","artifact_digest":"`+digest+`","snapshot_version":7,"scanner":"words 1","status":"complete","error":"","isolation":"none","findings":[]}`)
	for range 3 {
		if got := call(200, robot, "GET", "/r/mirror/"+file, ""); got != content {
			t.Fatal("served", got)
		}
	}
	call(201, builder, "POST", "/api/v1/releases", `{"name":"app","version":"1.0","artifacts":[{"repository":"mirror","path":"`+file+`"}]}`)
	call(200, p.sourceOwner, "PUT", "/api/v1/release-stages/site", `{"position":1,"required_approvals":1,"targets":{"mirror":"live"}}`)
	call(200, approver, "POST", "/api/v1/releases/app/1.0/approvals", `{"stage":"site","decision":"approve","reason":"reviewed"}`)
	document := call(200, builder, "GET", "/api/v1/releases/app/1.0/bundle-document", "")
	call(200, builder, "PUT", "/api/v1/releases/app/1.0/bundle-signature", sign(store.ReleaseBundlePayloadType, document))
	call(201, builder, "POST", "/api/v1/releases/app/1.0/distributions", `{"destination":"factory","wave":1}`)
	var bundle store.BundleDocument
	if err := json.Unmarshal([]byte(document), &bundle); err != nil {
		t.Fatal(err)
	}
	receipt, _ := json.Marshal(store.Receipt{Format: store.ReleaseReceiptFormat, Destination: "factory", Name: "app", Version: "1.0", ManifestDigest: bundle.ManifestDigest, Files: bundle.Files, ImportedAt: time.Now().UTC()})
	call(200, builder, "POST", "/api/v1/releases/app/1.0/distributions/factory/acknowledgment", string(receipt))

	// The auditor.
	auditor := grantActor(t, p.ownerDSN, p.source.Tenant, "auditor", "admin")
	ask := func(path string, into any) {
		t.Helper()
		if err := json.Unmarshal([]byte(call(200, auditor, "GET", path, "")), into); err != nil {
			t.Fatal(path, err)
		}
	}
	if err := p.s.FlushDownloads(t.Context()); err != nil {
		t.Fatal(err)
	}
	var served struct{ Items []store.Download }
	ask("/api/v1/downloads?digest="+digest, &served)
	if len(served.Items) != 1 || served.Items[0].Downloads != 3 {
		t.Fatal("the record of the downloads", served)
	}
	who := served.Items[0]
	if who.Actor != "ci-robot" || who.Repository != "mirror" || who.Path != file || who.First.IsZero() || who.Last.Before(who.First) {
		t.Fatal("what was served to whom", who)
	}
	type record struct {
		Actor, Kind string
		Sequence    int64
		Data        json.RawMessage
	}
	journal := []record{}
	for after, more := int64(0), true; more; {
		var page struct {
			Items     []struct{ Payload string }
			More      bool
			NextAfter int64 `json:"next_after"`
		}
		ask(fmt.Sprintf("/api/v1/audit?after=%d", after), &page)
		for _, item := range page.Items {
			var r record
			if err := json.Unmarshal([]byte(item.Payload), &r); err != nil {
				t.Fatal(err)
			}
			journal = append(journal, r)
		}
		after, more = page.NextAfter, page.More
	}
	find := func(kind string, words ...string) record {
		t.Helper()
		n := slices.IndexFunc(journal, func(r record) bool {
			return r.Kind == kind && !slices.ContainsFunc(words, func(w string) bool { return !strings.Contains(string(r.Data), w) })
		})
		if n < 0 {
			t.Fatal("the journal has no", kind, words)
		}
		return journal[n]
	}
	// Where it came from: the retrieval names the bytes and the revision of the
	// repository's source, and the repository's record the source itself.
	var fetched struct {
		Digest   string
		Path     string
		Revision *int64 `json:"source_revision"`
	}
	if err := json.Unmarshal(find("proxy.retrieval.ready", digest).Data, &fetched); err != nil || fetched.Path != file || fetched.Revision == nil {
		t.Fatal("the retrieval", fetched, err)
	}
	var repository store.Repository
	ask("/api/v1/repositories/mirror", &repository)
	if repository.SourceRevision != *fetched.Revision || repository.Settings.Upstream == nil || repository.Settings.Upstream.URL != source.URL {
		t.Fatal("the source of revision", *fetched.Revision, repository)
	}
	// What allowed it.
	var scan store.Scan
	ask("/api/v1/repositories/mirror/scans?path="+file, &scan)
	if scan.ArtifactDigest != digest || scan.Decision != "allowed" || scan.SnapshotVersion != 7 || scan.Feed != "osv" || scan.PolicySHA256 == "" {
		t.Fatal("the decision", scan)
	}
	if r := find("artifact.scanned", digest, `"snapshot_version":7`, scan.PolicySHA256); r.Actor != "scan-bot" {
		t.Error("the scan was recorded by", r.Actor)
	}
	// The policy itself is in the journal, under the digest that the scan names.
	find("repository.vulnerability_policy.changed", `"mirror"`, scan.PolicySHA256, `"max_cvss":7`, `"scan-bot"`)
	find("intelligence.snapshot.imported", archive)
	// Who released it, and what the site acknowledged.
	if r := find("release.created", digest); r.Actor != "builder" {
		t.Error("released by", r.Actor)
	}
	if r := find("release.decided", `"approve"`); r.Actor != "approver" {
		t.Error("approved by", r.Actor)
	}
	var sites struct {
		Items []struct {
			Destination, State string
			Receipt            *store.Receipt
		}
	}
	ask("/api/v1/releases/app/1.0/distributions", &sites)
	if len(sites.Items) != 1 || sites.Items[0].State != "acknowledged" || sites.Items[0].Receipt == nil || len(sites.Items[0].Receipt.Files) != 1 || sites.Items[0].Receipt.Files[0].SHA256 != digest {
		t.Fatal("what the site acknowledged", sites)
	}
	find("release.distribution.acknowledged", `"factory"`)

	// The journal is whole.
	head, err := p.s.DB.JournalCheckpoint(t.Context(), p.source)
	if err != nil {
		t.Fatal(err)
	}
	start := crypt.JournalAnchor{Tenant: p.source.Tenant}
	for start.Sequence < head.Sequence {
		page, err := p.s.DB.JournalPage(t.Context(), p.source, store.JournalRange{After: start.Sequence, AfterHash: start.Hash, Through: head.Sequence, ThroughHash: head.Hash, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		if start, err = crypt.VerifyJournalPage(t.Context(), page, start, head); err != nil {
			t.Fatal(err)
		}
	}
	if int64(len(journal)) > head.Sequence {
		t.Error("records read", len(journal), "of", head.Sequence)
	}
}
