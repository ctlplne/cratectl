//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// Stock curl scrapes a real cratectld over TLS while another curl uses its
// repositories (ADR 0241). Each way a proxy answers moves its own counter and
// no other. Content that policy withholds is told apart from a request the
// caller may not make. A stored file that disappears is damage from the check
// that finds it until a repair is verified. A server killed during a fetch
// leaves it abandoned until the next request recovers it. A failed job and a
// late integrity schedule show until they are redriven. No scrape names a
// tenant, a repository or a path.
func TestOperatingMetricsFollowARealServerWithStockCurl(t *testing.T) {
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal("stock curl is required; integration never silently skips", err)
	}
	const tenant = "metrics-tenant"
	f := newReclaimProcesses(t, tenant)
	scraper, err := crypt.Token()
	if err != nil {
		t.Fatal(err)
	}
	metricsFile, exports := filepath.Join(f.private, "metrics.token"), filepath.Join(f.private, "otlp.jsonl")
	header := func(name, token string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(f.private, name+".header"), []byte("Authorization: Bearer "+token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(metricsFile, []byte(scraper+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	header("scraper", scraper)
	header("admin", f.admin)
	header("reader", grantActor(t, f.database.OwnerDSN, tenant, "metrics-reader", "reader"))
	f.serveArgs = []string{"--metrics-token-file", metricsFile, "--otlp-metrics-file", exports, "--otlp-interval", "1s"}
	serve := f.serveTLS("cratectld-metrics")
	call := func(who, path string, args ...string) (int, []byte) {
		t.Helper()
		body := filepath.Join(t.TempDir(), "body")
		cmd := exec.Command(curl, append([]string{"--disable", "--silent", "--show-error", "--noproxy", "*", "--max-time", "60", "--cacert", f.ca,
			"--header", "@" + filepath.Join(f.private, who+".header"), "--output", body, "--write-out", "%{http_code}", f.url() + path}, args...)...)
		cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin", "HOME=" + f.private}, f.private
		out, err := cmd.CombinedOutput()
		code, parsed := strconv.Atoi(string(out))
		if err != nil || parsed != nil {
			t.Fatal("curl", path, err, string(out))
		}
		data, _ := os.ReadFile(body)
		return code, data
	}
	get := func(who, path string, want int) {
		t.Helper()
		if code, body := call(who, path); code != want {
			t.Fatal(path, "HTTP", code, "want", want, string(body))
		}
	}
	scrape := func() map[string]float64 {
		t.Helper()
		code, body := call("scraper", "/metrics")
		if code != 200 {
			t.Fatal("scrape", code, string(body))
		}
		for _, private := range []string{tenant, "metrics-files", "metrics-remote", "metrics-vault", "words.txt", "metrics-reader"} {
			if bytes.Contains(body, []byte(private)) {
				t.Fatal("a scrape named", private)
			}
		}
		out := map[string]float64{}
		for _, line := range strings.Split(string(body), "\n") {
			if name, value, ok := strings.Cut(line, " "); ok && !strings.HasPrefix(line, "#") {
				if out[name], err = strconv.ParseFloat(value, 64); err != nil {
					t.Fatal("series", line, err)
				}
			}
		}
		return out
	}
	// moved requires that, of the named families, exactly the given series
	// moved, by exactly the given amounts, and returns the later scrape.
	last := scrape()
	moved := func(why string, want map[string]float64) {
		t.Helper()
		now, changed := scrape(), map[string]float64{}
		for name, value := range now {
			for _, family := range []string{"cratectl_cache_answers_total", "cratectl_policy_withheld_total", "cratectl_storage_damaged", "cratectl_jobs_failed",
				"cratectl_retrievals_abandoned", "cratectl_integrity_schedules_"} {
				if strings.HasPrefix(name, family) && value != last[name] {
					changed[name] = value - last[name]
				}
			}
		}
		last = now
		if fmt.Sprint(changed) != fmt.Sprint(want) {
			t.Fatal(why, "moved", changed, "want", want)
		}
	}
	answered := func(answer string) string { return `cratectl_cache_answers_total{answer="` + answer + `"}` }
	withheld := func(reason string) string { return `cratectl_policy_withheld_total{reason="` + reason + `"}` }

	// The origin confirms a copy by its ETag, is down, or never answers.
	var down, hang atomic.Bool
	reached := make(chan struct{}, 16)
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := &httptest.Server{Listener: listener, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case hang.Load():
			reached <- struct{}{}
			<-r.Context().Done()
		case down.Load():
			w.WriteHeader(503)
		case !strings.HasSuffix(r.URL.Path, ".txt"):
			w.WriteHeader(404)
		case strings.HasSuffix(r.URL.Path, "/later.txt"):
			_, _ = w.Write([]byte("other words\n"))
		case r.Header.Get("If-None-Match") == `"words"`:
			w.WriteHeader(304)
		default:
			w.Header().Set("ETag", `"words"`)
			_, _ = w.Write([]byte("words from the source\n"))
		}
	})}}
	origin.Start()
	defer origin.Close()
	remote := store.RepositorySettings{Upstream: &upstream.Config{URL: origin.URL + "/", Networks: []string{"::1/128"}}, Cache: store.CacheSettings{FreshSeconds: 2, NegativeSeconds: 600, StaleSeconds: 3600}}
	for _, repo := range []store.Repository{{Name: "metrics-files", Mode: "hosted", Access: "tenant"}, {Name: "metrics-vault", Mode: "hosted", Access: "restricted"},
		{Name: "metrics-review", Mode: "hosted", Access: "tenant", RequireReview: true}, {Name: "metrics-remote", Mode: "proxy", Access: "tenant", Settings: remote},
		{Name: "metrics-reviewed", Mode: "group", Access: "tenant", RequireReview: true, Settings: store.RepositorySettings{Members: []string{"metrics-files"}}}} {
		repo.Format = "generic"
		if code, raw := f.request("POST", "/api/v1/repositories", "metrics-"+repo.Name, repo); code != 0 {
			t.Fatal("create", repo.Name, string(raw))
		}
	}
	stored := []byte("stored bytes\n")
	source := filepath.Join(f.private, "stored")
	if err := os.WriteFile(source, stored, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/r/metrics-files/kept.bin", "/r/metrics-review/kept.bin", "/r/metrics-vault/kept.bin"} {
		if code, body := call("admin", path, "--upload-file", source); code != 201 {
			t.Fatal("upload", path, code, string(body))
		}
	}
	moved("setting up", map[string]float64{})

	// The ways a proxy answers.
	words := "/r/metrics-remote/words.txt"
	get("reader", words, 200)
	moved("the first request", map[string]float64{answered("filled"): 1})
	get("reader", words, 200)
	moved("a request within the copy's time", map[string]float64{answered("hit"): 1})
	time.Sleep(2100 * time.Millisecond)
	get("reader", words, 200)
	moved("a request after it, which the origin confirms", map[string]float64{answered("revalidated"): 1})
	time.Sleep(2100 * time.Millisecond)
	down.Store(true)
	get("reader", words, 200)
	moved("an outage with a permitted copy", map[string]float64{answered("stale"): 1})
	get("reader", "/r/metrics-remote/other.txt", 502)
	moved("an outage without a copy", map[string]float64{answered("failed"): 1})
	down.Store(false)
	get("reader", "/r/metrics-remote/absent.bin", 404)
	moved("a name the origin lacks", map[string]float64{answered("absent"): 1})
	get("reader", "/r/metrics-remote/absent.bin", 404)
	moved("the same name again", map[string]float64{answered("absent_remembered"): 1})

	// Policy withholds content; permissions refuse a caller.
	digest := crypt.Digest([]byte("words from the source\n"))
	if code, raw := f.request("PUT", "/api/v1/repositories/metrics-remote/decisions", "metrics-deny", map[string]string{"path": "words.txt", "digest": digest, "decision": "denied"}); code != 0 {
		t.Fatal("deny", string(raw))
	}
	time.Sleep(2100 * time.Millisecond)
	get("reader", words, 403)
	moved("denied content", map[string]float64{answered("withheld"): 1, withheld("denied"): 1})
	get("reader", "/r/metrics-review/kept.bin", 403)
	get("reader", "/r/metrics-reviewed/kept.bin", 403)
	moved("content awaiting review, directly and through a group", map[string]float64{withheld("review_required"): 2})
	if code, _ := call("reader", "/r/metrics-vault/kept.bin"); code != 403 && code != 404 {
		t.Fatal("a reader without a grant", code)
	}
	if code, _ := call("reader", "/r/metrics-files/new.bin", "--upload-file", source); code != 403 {
		t.Fatal("a reader's upload", code)
	}
	get("reader", "/r/metrics-files/kept.bin", 200)
	moved("refused callers and an ordinary download", map[string]float64{})

	// A stored file disappears. Three repositories list it, and it is one
	// damaged object, which one repair mends for all of them.
	kept := crypt.Digest(stored)
	var object string
	if err := filepath.WalkDir(f.objects, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.Contains(filepath.Base(path), kept) {
			object = path
		}
		return err
	}); err != nil || object == "" {
		t.Fatal("the stored object", object, err)
	}
	if err := os.Remove(object); err != nil {
		t.Fatal(err)
	}
	moved("damage nobody has looked for", map[string]float64{})
	worker := f.worker()
	until := func(why string, done func(map[string]float64) bool) {
		t.Helper()
		var now map[string]float64
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			if now = scrape(); done(now) {
				return
			}
		}
		for name, value := range now {
			if value == 0 || strings.HasPrefix(name, "cratectl_http_") || strings.HasPrefix(name, "cratectl_go_") {
				delete(now, name)
			}
		}
		t.Fatal(why, now)
	}
	missing := `cratectl_storage_damaged{finding="missing"}`
	if code, raw := f.request("POST", "/api/v1/maintenance/integrity-sweeps", "metrics-sweep", map[string]string{"repository": "metrics-files"}); code != 0 {
		t.Fatal("sweep", string(raw))
	}
	until("the missing file was not reported", func(now map[string]float64) bool { return now[missing] == 1 })
	moved("a check that finds it", map[string]float64{missing: 1})
	code, raw := f.request("POST", "/api/v1/repositories/metrics-files/artifacts/repairs", "metrics-repair",
		store.RepairRequest{Path: "kept.bin", Digest: kept, Reason: "restore the lost file", Provenance: "the publisher's own copy"})
	if code != 0 {
		t.Fatal("repair", string(raw))
	}
	var repair struct {
		Job string `json:"job"`
	}
	if err := json.Unmarshal(raw, &repair); err != nil || repair.Job == "" {
		t.Fatal("repair job", err, string(raw))
	}
	if code, body := call("admin", "/api/v1/maintenance/repairs/"+repair.Job+"/source", "--upload-file", source, "--header", "Idempotency-Key: metrics-repair-source",
		"--header", "Content-Type: application/octet-stream"); code != 202 {
		t.Fatal("repair source", code, string(body))
	}
	until("the repair was not reported", func(now map[string]float64) bool { return now[missing] == 0 })
	moved("a verified repair", map[string]float64{missing: -1})
	get("reader", "/r/metrics-files/kept.bin", 200)

	// Without a worker, an integrity schedule runs late; a failed job stays.
	_ = worker.Process.Kill()
	_ = worker.Wait()
	if code, raw := f.request("PUT", "/api/v1/maintenance/integrity-schedules/nightly", "metrics-schedule", map[string]any{"interval_seconds": 60, "sample_size": 1,
		"enabled": true, "reason": "check stored files", "expected_revision": 0}); code != 0 {
		t.Fatal("schedule", string(raw))
	}
	moved("a schedule that is not due", map[string]float64{})
	owner, err := pgx.Connect(t.Context(), f.database.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	for _, change := range []string{`UPDATE cratectl.integrity_schedules SET next_due_at=next_due_at-interval '3 minutes', retry_at=retry_at-interval '3 minutes'`,
		`UPDATE cratectl.jobs SET state='failed', last_error='simulated indexer failure', finished_at=clock_timestamp()
		 WHERE (tenant,sequence,task)=(SELECT tenant,sequence,task FROM cratectl.jobs WHERE queue='events' AND state='pending' ORDER BY sequence LIMIT 1)`} {
		if tag, err := owner.Exec(t.Context(), change); err != nil || tag.RowsAffected() != 1 {
			t.Fatal("age the schedule and fail a job", tag, err)
		}
	}
	moved("a late schedule and a failed job", map[string]float64{"cratectl_integrity_schedules_overdue": 1, `cratectl_jobs_failed{queue="events"}`: 1})

	// The server is killed during a fetch. The fetch is abandoned once its
	// lease ends, and its next request recovers it. Counters start again.
	hang.Store(true)
	fetch := exec.Command(curl, "--disable", "--silent", "--noproxy", "*", "--cacert", f.ca, "--header", "@"+filepath.Join(f.private, "reader.header"), "--output", os.DevNull,
		f.url()+"/r/metrics-remote/later.txt")
	if err := fetch.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-reached:
	case <-time.After(20 * time.Second):
		t.Fatal("the fetch never reached the origin")
	}
	if now := scrape(); now["cratectl_fills_in_flight"] != 1 || now["cratectl_transfer_tenants"] != 1 || now["cratectl_transfer_largest_share"] != 1 || now["cratectl_retrievals_abandoned"] != 0 {
		t.Fatal("one fetch in progress", now)
	}
	_ = serve.Process.Kill()
	_ = serve.Wait()
	_ = fetch.Wait()
	hang.Store(false)
	time.Sleep(2500 * time.Millisecond)
	f.serveTLS("cratectld-metrics-again")
	now := scrape()
	if now["cratectl_retrievals_abandoned"] != 1 || now[answered("filled")] != 0 || now["cratectl_fills_in_flight"] != 0 {
		t.Fatal("after the kill", now)
	}
	get("reader", "/r/metrics-remote/later.txt", 200)
	last = now
	moved("the next request", map[string]float64{"cratectl_retrievals_abandoned": -1, answered("filled"): 1})
	f.worker()
	if code, raw := f.request("POST", "/api/v1/projections/rebuild", "metrics-rebuild", nil); code != 0 {
		t.Fatal("rebuild", string(raw))
	}
	until("the failed job and the late schedule did not clear", func(now map[string]float64) bool {
		return now[`cratectl_jobs_failed{queue="events"}`] == 0 && now["cratectl_integrity_schedules_overdue"] == 0
	})

	// The same series leave through OTLP.
	var exported []byte
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if exported, _ = os.ReadFile(exports); bytes.Contains(exported, []byte(`"cratectl.cache.answers"`)) {
			break
		}
	}
	for _, name := range []string{"cratectl.cache.answers", "cratectl.policy.withheld", "cratectl.transfer.share.limited", "cratectl.storage.damaged", "cratectl.jobs.failed", "cratectl.retrievals.abandoned"} {
		if !bytes.Contains(exported, []byte(`"`+name+`"`)) {
			t.Fatal("OTLP lacks", name)
		}
	}
	if bytes.Contains(exported, []byte("metrics-files")) || bytes.Contains(exported, []byte(tenant)) {
		t.Fatal("an export named a tenant or repository")
	}
}
