//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/observability"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Two sites publish the same path with different bytes. A replica re-homed
// from one to the other records a conflict and keeps serving its copy; it is
// never overwritten silently. An administrator keeps the copy, which stops
// the conflict being reported, reopens it, and adopts the source's bytes,
// which the next pass fetches, verifies and serves. Stale or unauthorized
// decisions are refused. A push replica that two sources push the same path
// to resolves the same way through its ingest API.
func TestReplicationConflictsNeedAnAdministratorsDecision(t *testing.T) {
	replicationConflictsJourney(t, false)
}

// The same journey across two installations: the replica has its own
// server, database, object store and address.
func TestReplicationAcrossInstallationsConflictsNeedAnAdministratorsDecision(t *testing.T) {
	replicationConflictsJourney(t, true)
}

func replicationConflictsJourney(t *testing.T, installations bool) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	p, done := newReplicationPairOn(t, "conflict-site", false, installations)
	defer done()
	ctx := context.Background()
	const siteA, siteB, replica = "site-a", "site-b", "federated"
	feed := func(name string) upstream.Config {
		return upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}
	}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: siteA, Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: siteB, Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: replica, Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(siteA), IntervalSeconds: 300, Deletion: "retain"}}})
	const path = "release/app.txt"
	bodyA, bodyB := "built at site A\n", "built at site B\n"
	mavenPut(t, p.s, p.sourceOwner, siteA, path, bodyA)
	mavenPut(t, p.s, p.sourceOwner, siteB, path, bodyB)
	digestA, digestB := crypt.Digest([]byte(bodyA)), crypt.Digest([]byte(bodyB))
	private := t.TempDir()
	header := filepath.Join(private, "reader.header")
	if err := os.WriteFile(header, []byte("Authorization: Bearer "+p.replicaReader+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	read := func(repo string) string {
		t.Helper()
		var out bytes.Buffer
		cmd := exec.Command(curl, "--silent", "--fail", "--noproxy", "*", "--header", "@"+header, p.rbase+"/r/"+repo+"/"+path)
		cmd.Env, cmd.Stdout = []string{"PATH=/usr/bin:/bin"}, &out
		if err := cmd.Run(); err != nil {
			t.Fatal("curl", repo, err)
		}
		return out.String()
	}
	type outcome struct {
		Complete bool           `json:"complete"`
		Failure  string         `json:"failure"`
		Outcomes map[string]int `json:"outcomes"`
	}
	replicate := func() map[string]int {
		t.Helper()
		w := mavenHTTP(t, p.rs, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+replica+"/replication/run", "")
		var out outcome
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Complete {
			t.Fatal("run", w.Code, w.Body.String())
		}
		return out.Outcomes
	}
	type state struct {
		Status    store.ReplicationStatus     `json:"status"`
		Conflicts []store.ReplicationConflict `json:"conflicts"`
	}
	status := func(repo string) state {
		t.Helper()
		w := mavenHTTP(t, p.rs, p.replicaAdmin, http.MethodGet, "/api/v1/repositories/"+repo+"/replication/status", "")
		var out state
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatal("status", w.Code, w.Body.String())
		}
		return out
	}
	resolve := func(token, repo, resolution, local, source string) int {
		body, _ := json.Marshal(store.ReplicationConflictResolution{Path: path, LocalDigest: local, SourceDigest: source, Resolution: resolution, Reason: "Federation review " + resolution})
		return mavenHTTP(t, p.rs, token, http.MethodPut, "/api/v1/repositories/"+repo+"/replication/conflicts", string(body)).Code
	}
	if got := replicate(); got["copied"] != 1 {
		t.Fatal("first pass", got)
	}

	// Re-home the replica to site B, as a restored or migrated configuration
	// would: the path holds other bytes there.
	settings, _ := json.Marshal(store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed(siteB), IntervalSeconds: 300, Deletion: "retain"}})
	if err := p.rs.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=$2 WHERE name=$1`, replica, settings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := replicate(); got["conflict"] != 1 {
		t.Fatal("conflict pass", got)
	}
	if got := read(replica); got != bodyA {
		t.Fatal("the replica's copy changed without a decision", got)
	}
	st := status(replica)
	if st.Status.Conflicts != 1 || len(st.Conflicts) != 1 || st.Conflicts[0].LocalDigest != digestA || st.Conflicts[0].SourceDigest != digestB || st.Conflicts[0].Resolution != "" {
		t.Fatal("open conflict", st)
	}

	// Decisions must name the recorded digests and come from an administrator.
	if code := resolve(p.replicaAdmin, replica, "adopt", digestB, digestA); code != 409 {
		t.Fatal("stale decision", code)
	}
	if code := resolve(p.replicaReader, replica, "adopt", digestA, digestB); code != 403 {
		t.Fatal("reader decision", code)
	}
	if code := resolve(p.replicaAdmin, replica, "overwrite", digestA, digestB); code != 409 {
		t.Fatal("unknown resolution", code)
	}

	// Keeping the copy stops the conflict being reported.
	if code := resolve(p.replicaAdmin, replica, "keep", digestA, digestB); code != 200 {
		t.Fatal("keep", code)
	}
	st = status(replica)
	if st.Status.Conflicts != 0 || len(st.Conflicts) != 1 || st.Conflicts[0].Resolution != "keep" || st.Conflicts[0].ResolvedBy != "operator" || st.Conflicts[0].ResolvedAt == nil {
		t.Fatal("kept conflict", st)
	}
	if got := replicate(); got["kept"] != 1 || got["conflict"] != 0 {
		t.Fatal("pass after keep", got)
	}
	if got := read(replica); got != bodyA {
		t.Fatal("a kept copy changed", got)
	}
	// Reopening reports it again.
	if code := resolve(p.replicaAdmin, replica, "", digestA, digestB); code != 200 {
		t.Fatal("reopen", code)
	}
	if st := status(replica); st.Status.Conflicts != 1 || st.Conflicts[0].Resolution != "" || st.Conflicts[0].ResolvedAt != nil {
		t.Fatal("reopened conflict", st)
	}
	if got := replicate(); got["conflict"] != 1 {
		t.Fatal("pass after reopening", got)
	}

	// Adopting makes the next pass fetch and serve the source's bytes.
	if code := resolve(p.replicaAdmin, replica, "adopt", digestA, digestB); code != 200 {
		t.Fatal("adopt", code)
	}
	if got := read(replica); got != bodyA {
		t.Fatal("a decision changed bytes before a pass", got)
	}
	if got := replicate(); got["adopted"] != 1 {
		t.Fatal("adopting pass", got)
	}
	if got := read(replica); got != bodyB {
		t.Fatal("adopted bytes", got)
	}
	if st := status(replica); st.Status.Conflicts != 0 || len(st.Conflicts) != 0 {
		t.Fatal("conflict after adoption", st)
	}
	if got := replicate(); got["unchanged"] != 1 || got["conflict"] != 0 {
		t.Fatal("pass after adoption", got)
	}

	// Two sources push the same path to one push replica.
	const inbound = "federated-push"
	mavenRepositories(t, p.rs, p.replica, store.Repository{Name: inbound, Format: "generic", Mode: "hosted", Access: "tenant",
		Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Mode: "push", IntervalSeconds: 300, Deletion: "retain"}}})
	target := upstream.Config{URL: p.rbase + "/api/v1/repositories/" + inbound + "/replication/", Networks: p.s.PrivateUpstreamNetworks, CredentialRef: "push-target"}
	for name, body := range map[string]string{"push-a": bodyA, "push-b": bodyB} {
		mavenRepositories(t, p.s, p.source, store.Repository{Name: name, Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{ReplicationPush: &store.ReplicationPush{Target: target, IntervalSeconds: 300}}})
		mavenPut(t, p.s, p.sourceOwner, name, path, body)
	}
	if got := p.push("push-a"); got["copied"] != 1 {
		t.Fatal("push from site A", got)
	}
	if got := p.push("push-b"); got["conflict"] != 1 {
		t.Fatal("conflicting push from site B", got)
	}
	if got := read(inbound); got != bodyA {
		t.Fatal("a push overwrote the replica without a decision", got)
	}
	if code := resolve(p.replicaAdmin, inbound, "adopt", digestA, digestB); code != 200 {
		t.Fatal("adopt pushed bytes", code)
	}
	if got := p.push("push-b"); got["adopted"] != 1 || got["copied"] != 0 {
		t.Fatal("adopting push", got)
	}
	if got := read(inbound); got != bodyB {
		t.Fatal("adopted pushed bytes", got)
	}
}

// runBrowserScript runs a stock Chromium script (Playwright's build, with
// axe for accessibility) under stock Node.js and returns what it printed.
func runBrowserScript(t *testing.T, script string, args ...string) []byte {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("stock Node.js is required to drive Chromium; integration never silently skips", err)
	}
	root, _ := filepath.Abs("../..")
	playwright := filepath.Join(root, "web/node_modules/@playwright/test/index.mjs")
	axe := filepath.Join(root, "web/node_modules/@axe-core/playwright/dist/index.mjs")
	for _, need := range []string{playwright, axe} {
		if _, err := os.Stat(need); err != nil {
			t.Fatal("Playwright and axe are required at", need, err)
		}
	}
	file := filepath.Join(t.TempDir(), "browser.mjs")
	os.WriteFile(file, []byte(strings.NewReplacer("'PLAYWRIGHT'", "'"+playwright+"'", "'AXE'", "'"+axe+"'").Replace(script)), 0600)
	var out, errOut bytes.Buffer
	cmd := exec.Command(node, append([]string{file}, args...)...)
	cmd.Env, cmd.Stdout, cmd.Stderr = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "PLAYWRIGHT_BROWSERS_PATH=" + filepath.Join(root, ".cache/playwright-browsers")}, &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatal("browser journey", err, errOut.String(), out.String())
	}
	return out.Bytes()
}

// The browser half of the replication console journey.
const replicationBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
import AxeBuilder from 'AXE';
const [base, admin, reader] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const out = {axe: [], errors: []};
let step = 'start';
try {
  const page = await (await browser.newContext()).newPage();
  page.on('pageerror', e => out.errors.push(e.message));
  page.on('close', () => console.error('PAGE CLOSED at', step));
  page.on('crash', () => console.error('PAGE CRASHED at', step));
  const axe = async state => { step = 'axe ' + state; const r = await new AxeBuilder({page}).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze(); out.axe.push({state, violations: r.violations.map(v => v.id)}); };
  const repositories = page.getByRole('region', {name: 'Replicating repositories'});
  const panel = name => page.locator('section.panel').filter({has: page.getByRole('heading', {name: 'Replication · ' + name, exact: true})});
  const connect = async token => {
    step = 'connect';
    await page.goto(base + '/console/');
    await page.getByLabel('Tenant credential').fill(token);
    await page.getByRole('button', {name: 'Connect to installation'}).click();
    await page.getByRole('link', {name: 'Replication', exact: true}).click();
    await page.getByRole('heading', {name: 'Replicating repositories', exact: true}).waitFor();
  };
  await connect(admin);
  await repositories.waitFor();
  out.list = await repositories.getByRole('row').allInnerTexts();
  await axe('replicating repositories');
  await page.getByRole('button', {name: 'Show replication of orphan'}).click();
  await panel('orphan').getByRole('alert').waitFor();
  out.orphan = await panel('orphan').innerText();
  await axe('a replica whose source is gone');
  await page.getByRole('button', {name: 'Show replication of federated'}).click();
  const conflicts = page.getByRole('region', {name: 'Replication conflicts'});
  await conflicts.waitFor();
  out.conflict = await conflicts.getByRole('row').allInnerTexts();
  out.federated = await panel('federated').locator('dl').innerText();
  await axe('an open conflict');
  await page.getByRole('button', {name: 'Decide the conflict at release/app.txt'}).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Decision', {exact: true}).selectOption('adopt');
  await dialog.getByLabel('Reason', {exact: true}).fill('Site B is the release authority');
  await dialog.getByRole('button', {name: 'Record decision'}).click();
  await conflicts.getByText('Site B is the release authority', {exact: false}).waitFor();
  out.decided = await conflicts.getByRole('row').allInnerTexts();
  await page.getByRole('button', {name: 'Run a pass now'}).click();
  await dialog.getByRole('button', {name: 'Run pass'}).click();
  const result = page.getByRole('status').filter({hasText: /^Pass \d+/});
  await result.waitFor();
  out.run = await result.innerText();
  await panel('federated').getByText('No conflicts.', {exact: false}).waitFor();
  out.after = await panel('federated').locator('dl').innerText();
  await axe('an adopted conflict');
  step = 'disconnect';
  await page.getByRole('button', {name: 'Disconnect'}).click();
  await connect(reader);
  step = 'reader';
  // A reader is not shown repository settings, so it looks the replica up.
  out.readerEmpty = await page.getByRole('heading', {name: 'No replicating repositories on this page'}).count();
  await page.getByLabel('Look up a replica by repository name').fill('federated');
  await page.getByRole('button', {name: 'Show replication status'}).click();
  await panel('federated').locator('dl').waitFor();
  out.reader = await panel('federated').locator('dl').innerText();
  await axe('a reader looking a replica up');
  out.readerActions = await panel('federated').getByRole('button').allInnerTexts();
  out.storage = await page.evaluate(() => localStorage.length + sessionStorage.length);
  const html = await page.content();
  out.token = html.includes(admin) || html.includes(reader);
} catch (e) {
  console.error('STEP:', step);
  const pages = browser.contexts().flatMap(c => c.pages());
  if (pages.length) console.error('PAGE:', (await pages[0].locator('body').innerText().catch(() => 'unreadable')).slice(0, 3000));
  throw e;
} finally {
  await browser.close();
}
console.log(JSON.stringify(out));
`

// The console shows replication (GOAL section 16): stock Chromium, as the
// replica tenant's administrator, lists the replicating repositories; reads
// a replica whose source is gone, with its last error and no complete pass;
// reads a re-homed replica's open conflict with both digests; adopts the
// source's bytes with a reason; and runs a pass, which adopts them. A reader,
// who is not shown repository settings, looks the replica up by name and
// sees its status without the actions, and axe finds no WCAG violations.
func TestReplicationConsoleWithStockChromium(t *testing.T) {
	p, done := newReplicationPairOn(t, "console-site", false, false)
	defer done()
	ctx := context.Background()
	// Operational health counts every tenant; this journey checks what it adds.
	before, err := p.rs.DB.OperationsHealth(ctx)
	if err != nil {
		t.Fatal("operations health", err)
	}
	feed := func(name string) upstream.Config {
		return upstream.Config{URL: p.base + "/api/v1/repositories/" + name + "/replication/", Networks: p.rs.PrivateUpstreamNetworks, CredentialRef: "source-feed"}
	}
	mavenRepositories(t, p.s, p.source,
		store.Repository{Name: "site-a", Format: "generic", Mode: "hosted", Access: "tenant"},
		store.Repository{Name: "site-b", Format: "generic", Mode: "hosted", Access: "tenant"})
	mavenRepositories(t, p.rs, p.replica,
		store.Repository{Name: "federated", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed("site-a"), IntervalSeconds: 300, Deletion: "retain"}}},
		store.Repository{Name: "orphan", Format: "generic", Mode: "hosted", Access: "tenant",
			Settings: store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed("site-gone"), IntervalSeconds: 300, Deletion: "mirror"}}})
	const path = "release/app.txt"
	bodyA, bodyB := "built at site A\n", "built at site B\n"
	mavenPut(t, p.s, p.sourceOwner, "site-a", path, bodyA)
	mavenPut(t, p.s, p.sourceOwner, "site-b", path, bodyB)
	digestA, digestB := crypt.Digest([]byte(bodyA)), crypt.Digest([]byte(bodyB))
	run := func(repo string) *httptest.ResponseRecorder {
		return mavenHTTP(t, p.rs, p.replicaAdmin, http.MethodPost, "/api/v1/repositories/"+repo+"/replication/run", "")
	}
	if w := run("federated"); w.Code != 200 || !strings.Contains(w.Body.String(), `"copied":1`) {
		t.Fatal("first pass", w.Code, w.Body.String())
	}
	settings, _ := json.Marshal(store.RepositorySettings{Replication: &store.ReplicationSettings{Source: feed("site-b"), IntervalSeconds: 300, Deletion: "retain"}})
	if err := p.rs.DB.Tx(ctx, p.replica, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE cratectl.repositories SET settings=$2 WHERE name=$1`, "federated", settings)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if w := run("federated"); w.Code != 200 || !strings.Contains(w.Body.String(), `"conflict":1`) {
		t.Fatal("conflict pass", w.Code, w.Body.String())
	}
	if w := run("orphan"); w.Code == 200 && !strings.Contains(w.Body.String(), "failure") {
		t.Fatal("a pass from a missing source succeeded", w.Body.String())
	}
	// The metrics endpoint reports the two replicas, the failing one without
	// a complete pass and the open conflict (ADR 0196).
	after, err := p.rs.DB.OperationsHealth(ctx)
	if err != nil || after.Replicas-before.Replicas != 2 || after.ReplicasFailing-before.ReplicasFailing != 1 || after.ReplicasWithoutPass-before.ReplicasWithoutPass != 1 ||
		after.ReplicationConflicts-before.ReplicationConflicts != 1 || after.ReplicationLagSeconds < 0 {
		t.Fatal("operations health", err, before, after)
	}
	metricsToken, _ := crypt.Token()
	metrics, err := observability.NewHTTP(p.rs, []byte(metricsToken), p.rs.TransferAdmission)
	if err != nil {
		t.Fatal(err)
	}
	metrics.SetOperationsHealth(func(ctx context.Context) (observability.OperationsHealth, error) {
		h, err := p.rs.DB.OperationsHealth(ctx)
		return observability.OperationsHealth{Replicas: h.Replicas, ReplicasFailing: h.ReplicasFailing, ReplicasWithoutPass: h.ReplicasWithoutPass,
			ReplicationLagSeconds: h.ReplicationLagSeconds, ReplicationConflicts: h.ReplicationConflicts, Feeds: h.Feeds, FeedsStale: h.FeedsStale,
			FeedAgeSeconds: h.FeedAgeSeconds, ScansUnassessed: h.ScansUnassessed, Queues: h.Queues}, err
	})
	scrape := httptest.NewTLSServer(metrics)
	defer scrape.Close()
	request, _ := http.NewRequest("GET", scrape.URL+"/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+metricsToken)
	response, err := scrape.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	exposition, _ := io.ReadAll(response.Body)
	response.Body.Close()
	for _, series := range []string{"cratectl_operations_health_readable 1\n", "cratectl_replication_replicas " + strconv.FormatInt(after.Replicas, 10) + "\n",
		"cratectl_replication_conflicts_open " + strconv.FormatInt(after.ReplicationConflicts, 10) + "\n", `cratectl_jobs_waiting{queue="replication"} `} {
		if !strings.Contains(string(exposition), series) {
			t.Fatal("metrics lack", series, string(exposition))
		}
	}
	if strings.Contains(string(exposition), "console-site") || strings.Contains(string(exposition), "federated") {
		t.Fatal("metrics named a tenant or repository", string(exposition))
	}
	var seen struct {
		Axe []struct {
			State      string   `json:"state"`
			Violations []string `json:"violations"`
		} `json:"axe"`
		Errors                                 []string
		List, Conflict, Decided, ReaderActions []string
		Orphan, Federated, Run, After, Reader  string
		Storage, ReaderEmpty                   int
		Token                                  bool
	}
	if err := json.Unmarshal(runBrowserScript(t, replicationBrowserScript, p.rbase, p.replicaAdmin, p.replicaReader), &seen); err != nil {
		t.Fatal(err)
	}
	t.Logf("replication console: %+v", seen)
	has := func(label, text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
				t.Fatal(label, "lacks", w, text)
			}
		}
	}
	if len(seen.List) != 3 {
		t.Fatal("replicating repositories", seen.List)
	}
	has("list", strings.Join(seen.List, "\n"), "federated", "Pull replica", "deletion retain", "/api/v1/repositories/site-b/replication/", "orphan", "/api/v1/repositories/site-gone/replication/", "300 seconds")
	has("orphan", seen.Orphan, "Last error", "No complete pass yet", "No pass has completed yet")
	if len(seen.Conflict) != 2 || len(seen.Decided) != 2 {
		t.Fatal("conflict rows", seen.Conflict, seen.Decided)
	}
	has("conflict", seen.Conflict[1], path, "sha256:"+digestA, "sha256:"+digestB, "Open")
	has("status", seen.Federated, "Open conflicts\n1", "Copied\n1 entry")
	has("decision", seen.Decided[1], "Adopt the source's bytes", "by operator: Site B is the release authority")
	has("run", seen.Run, "completed: 1 adopted")
	has("after", seen.After, "Open conflicts\n0")
	if strings.Join(seen.ReaderActions, ",") != "Refresh replication status" || seen.ReaderEmpty != 1 {
		t.Fatal("reader actions", seen.ReaderActions, seen.ReaderEmpty)
	}
	has("reader", seen.Reader, "Open conflicts\n0", "Copied\n2 entries")
	if len(seen.Errors) != 0 || seen.Storage != 0 || seen.Token || len(seen.Axe) != 5 {
		t.Fatal("browser state", seen.Errors, seen.Storage, seen.Token, seen.Axe)
	}
	for _, a := range seen.Axe {
		if len(a.Violations) != 0 {
			t.Fatal("accessibility", a.State, a.Violations)
		}
	}
	if w := mavenHTTP(t, p.rs, p.replicaReader, http.MethodGet, "/r/federated/"+path, ""); w.Code != 200 || w.Body.String() != bodyB {
		t.Fatal("adopted bytes", w.Code, w.Body.String())
	}
}
