//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// A tenant is described by a manifest: repositories of every mode with their
// settings, access and policies, templates, release stages, webhooks, queues and
// how people and jobs sign in. A plan shows what differs and changes nothing. Only
// the approved plan is applied, and only to the state that it shows: a change that
// somebody else makes meanwhile stays, and the command stops. A lost answer is
// asked for again and changes nothing twice. Drift is shown until it is approved
// away, and what a manifest does not name is left alone. What the command reads
// from a tenant describes that tenant.
func TestATenantFollowsItsManifest(t *testing.T) {
	s, d, admin, identity := schemaServer(t)
	binaries := os.Getenv("CRATECTL_QUALIFICATION_BIN_DIR")
	if binaries == "" {
		t.Fatal("CRATECTL_QUALIFICATION_BIN_DIR must name the built cratectl; integration never silently skips")
	}
	if root, _ := filepath.Abs("../.."); !filepath.IsAbs(binaries) {
		binaries = filepath.Join(root, binaries)
	}
	// before runs once, right before the first request that it accepts arrives.
	// lose drops the answer to the first request that it accepts.
	var mu sync.Mutex
	var before func(*http.Request) bool
	var lose string
	lost := 0
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if before != nil && before(r) {
			before = nil
		}
		drop := lose != "" && r.Method+" "+r.URL.Path == lose
		if drop {
			lose = ""
			lost++
		}
		mu.Unlock()
		if drop {
			s.ServeHTTP(httptest.NewRecorder(), r)
			panic(http.ErrAbortHandler)
		}
		s.ServeHTTP(w, r)
	}))
	t.Cleanup(origin.Close)
	s.PublicURL, s.PrivateUpstreamNetworks = origin.URL, []string{"127.0.0.1/32"}
	private := t.TempDir()
	write := func(name, text string) string {
		t.Helper()
		return lifecycleFile(t, private, name, []byte(text))
	}
	client := func(name, token string) string {
		config, _ := json.Marshal(map[string]any{"version": 1, "url": origin.URL, "token_file": write(name+".token", token+"\n")})
		return write(name+".json", string(config))
	}
	administrator := client("administrator", admin)
	run := func(command string, more ...string) (string, string, error) {
		cmd := exec.CommandContext(t.Context(), filepath.Join(binaries, "cratectl"), append([]string{command, "--config", administrator}, more...)...)
		cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin", "HOME=" + private}, private
		var out, errs strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errs
		err := cmd.Run()
		return out.String(), errs.String(), err
	}
	type change struct {
		Path          string
		Before, After json.RawMessage
	}
	type plan struct {
		Changes             []change
		Conflicts, Unlisted []string
		Approval_sha256     string
	}
	planned := func(manifest string) plan {
		t.Helper()
		out, errs, err := run("configuration-plan", "--manifest", manifest)
		var p plan
		if err != nil || json.Unmarshal([]byte(out), &p) != nil {
			t.Fatal("plan", err, errs, out)
		}
		return p
	}
	paths := func(p plan) string {
		names := []string{}
		for _, c := range p.Changes {
			names = append(names, c.Path)
		}
		return strings.Join(names, " ")
	}
	apply := func(want bool, manifest, approval string) string {
		t.Helper()
		out, errs, err := run("configuration-apply", "--manifest", manifest, "--approve", approval)
		if (err == nil) != want {
			t.Fatal("apply", err, errs, out)
		}
		return errs
	}
	read := func(path string, v any) {
		t.Helper()
		w := mavenHTTP(t, s, admin, "GET", "/api/v1/"+path, "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), v) != nil {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	events := func(kind string) (n int) {
		t.Helper()
		if err := s.DB.Tx(t.Context(), identity, false, func(tx pgx.Tx) error {
			return tx.QueryRow(t.Context(), `SELECT count(*) FROM cratectl.events WHERE payload::jsonb->>'kind'=$1`, kind).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	mavenRepositories(t, s, identity, store.Repository{Name: "older", Format: "generic", Mode: "hosted", Access: "tenant"})
	text := `{
 "version": 2, "tenant": "` + identity.Tenant + `",
 "repositories": {
  "everything": {"format": "npm", "mode": "group", "settings": {"members": ["apps", "mirror"]}},
  "mirror": {"format": "npm", "mode": "proxy", "settings": {"upstream": {"url": "` + origin.URL + `/npm/apps/", "networks": ["127.0.0.1/32"]}, "cache": {"fresh_seconds": 60, "stale_seconds": 600}}},
  "apps": {"format": "npm", "access": "restricted", "require_review": true,
   "labels": {"stage": "build", "team": "web"},
   "owners": {"actors": ["lead"], "teams": ["Web Leads"]},
   "grants": [{"team": "Web", "read": true, "write": true}, {"actor": "auditor", "read": true}],
   "selectors": {"guest": [{"selector": "public-package/"}, {"selector": "drafts/", "write": true}]},
   "quota": {"max_bytes": 1152921504606846976, "max_artifacts": 5000},
   "vulnerability_policy": {"feed": "osv", "max_cvss": 7.0, "deny_unscored": true, "scanner_actors": ["scanner"], "denied_licenses": ["AGPL-3.0-only"]},
   "retention_policies": {"old": {"min_age_seconds": 86400, "keep_last": 3, "enabled": true}},
   "purge_schedule": {"interval_seconds": 86400, "retired_seconds": 604800, "max_targets": 100, "enabled": true, "authorize_future_purges": true}},
  "jars": {"format": "maven", "settings": {"maven_snapshot_policy": "redeploy_nonunique"}},
  "live": {"format": "npm"}
 },
 "templates": {"team-packages": {"definition": {"format": "npm", "require_review": true}, "labels": {"made": "template"}}},
 "release_stages": {"production": {"position": 1, "required_approvals": 2, "targets": {"apps": "live"}, "required_evidence": ["assessment"]}},
 "notification_endpoints": {"chat": {"upstream": {"url": "` + origin.URL + `/hook", "networks": ["127.0.0.1/32"]}, "events": ["*.published", "release.*"]}},
 "queues": {"events": {"capacity": 50000, "max_running": 3, "max_attempts": 7, "retry_seconds": 5, "retry_max_seconds": 300}},
 "workload_identities": {"pipeline": {"issuer": "https://ci.example.test", "audience": "cratectl", "discover_keys": true, "claims": {"project": "web"}, "actor": "pipeline", "role": "writer", "max_ttl_seconds": 600, "enabled": true}},
 "scim_roles": {"mappings": {"web": "writer", "auditors": "reader"}},
 "oidc": {"issuer": "https://login.example.test", "client_id": "cratectl", "client_secret_ref": "login", "scopes": ["openid"], "actor_claim": "sub", "groups_claim": "groups", "role_mappings": {"admins": "admin"}, "max_session_seconds": 3600, "enabled": true}
}`
	manifest := write("tenant.json", text)
	first := planned(manifest)
	if got := paths(first); got != "repositories/apps repositories/apps/labels repositories/apps/owners repositories/apps/grants repositories/apps/selectors repositories/apps/quota repositories/apps/vulnerability_policy repositories/apps/retention_policies repositories/apps/purge_schedule repositories/jars repositories/live repositories/mirror repositories/everything templates/team-packages release_stages/production notification_endpoints/chat queues/events workload_identities/pipeline scim_roles oidc" ||
		len(first.Conflicts) != 0 || strings.Join(first.Unlisted, " ") != "queues/integrity queues/maintenance repositories/older" && strings.Join(first.Unlisted, " ") != "repositories/older queues/integrity queues/maintenance" {
		t.Fatal(got, first.Conflicts, first.Unlisted)
	}
	if events("repository.created") != 0 {
		t.Fatal("the plan made something")
	}
	if errs := apply(false, manifest, strings.Repeat("a", 64)); !strings.Contains(errs, "not the approved plan") || events("repository.created") != 0 {
		t.Fatal("an unapproved plan was applied", errs)
	}
	// One answer gets lost. The change is there once.
	mu.Lock()
	lose = "PUT /api/v1/repositories/apps/labels"
	mu.Unlock()
	apply(true, manifest, first.Approval_sha256)
	if mu.Lock(); lost != 1 || lose != "" {
		t.Error("no answer was lost")
	}
	mu.Unlock()
	if n := events("repository.labels.changed"); n != 1 {
		t.Error("the change whose answer was lost was made", n, "times")
	}
	if again := planned(manifest); len(again.Changes) != 0 {
		t.Fatal("after it was applied the tenant differs", again.Changes)
	}
	var access struct{ Items []store.Grant }
	if read("repositories/apps/grants", &access); fmt.Sprint(access.Items) != "[{auditor  true false} { web true true}]" {
		t.Error("grants", access.Items)
	}
	var usage store.RepositoryUsage
	if read("repositories/apps/usage", &usage); usage.Quota == nil || usage.Quota.MaxBytes != 1<<60 {
		t.Error("quota", usage.Quota)
	}

	// What the command reads describes the tenant, and nothing in it is a secret.
	out, errs, err := run("configuration-read", "--tenant", identity.Tenant)
	if err != nil || strings.Contains(out, admin) {
		t.Fatal("read", err, errs)
	}
	if same := planned(write("read.json", out)); len(same.Changes) != 0 || len(same.Conflicts) != 0 || len(same.Unlisted) != 0 {
		t.Fatal("the tenant differs from what was read from it", same, out)
	}

	// Drift is shown exactly. The old approval does not cover it.
	send := func(method, path, body string) {
		t.Helper()
		if w := mavenHTTP(t, s, admin, method, "/api/v1/"+path, body, "Idempotency-Key", fmt.Sprintf("by-hand-%d", len(path)+len(body))); w.Code/100 != 2 {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
	}
	send("PUT", "repositories/apps/grants", `{"actor":"stranger","read":true,"write":true}`)
	send("PUT", "repositories/apps/vulnerability-policy", `{"policy":null}`)
	send("PUT", "repositories/older/labels", `{"labels":{"by":"hand"}}`)
	drift := planned(manifest)
	if paths(drift) != "repositories/apps/grants repositories/apps/vulnerability_policy" || !strings.Contains(string(drift.Changes[0].Before), "stranger") || strings.Contains(string(drift.Changes[0].After), "stranger") {
		t.Fatal("drift", drift.Changes)
	}
	if _, errs, err := run("configuration-plan", "--manifest", manifest, "--fail-on-changes"); err == nil || !strings.Contains(errs, "differs from the manifest") {
		t.Error("drift does not fail a check", err, errs)
	}
	apply(false, manifest, first.Approval_sha256)

	// Somebody changes the policy after the plan was compared again, right before the
	// command writes it. That change stays, and the command says how far it came.
	mu.Lock()
	before = func(r *http.Request) bool {
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/repositories/apps/vulnerability-policy" {
			return false
		}
		send("PUT", "repositories/apps/vulnerability-policy", `{"policy":{"feed":"osv","max_cvss":2,"deny_unscored":false,"scanner_actors":["other"]}}`)
		return true
	}
	mu.Unlock()
	if errs := apply(false, manifest, drift.Approval_sha256); !strings.Contains(errs, "1 of 2 changes were made") || !strings.Contains(errs, "changed_since") {
		t.Error("a change that came between", errs)
	}
	var shown store.Repository
	if read("repositories/apps/configuration", &shown); shown.Settings.VulnerabilityPolicy == nil || shown.Settings.VulnerabilityPolicy.MaxCVSS != 2 {
		t.Error("somebody's change was overwritten", shown.Settings.VulnerabilityPolicy)
	}
	last := planned(manifest)
	if paths(last) != "repositories/apps/vulnerability_policy" {
		t.Fatal("what is left", last.Changes)
	}
	apply(true, manifest, last.Approval_sha256)

	// New settings of a proxy keep its quota. What a manifest names with null goes,
	// and what it no longer names stays.
	send("PUT", "repositories/mirror/quota", `{"max_artifacts":9}`)
	later := write("later.json", `{"version":2,"tenant":"`+identity.Tenant+`","repositories":{"mirror":{"format":"npm","mode":"proxy","settings":{"upstream":{"url":"`+origin.URL+`/npm/live/","networks":["127.0.0.1/32"]},"cache":{"fresh_seconds":30}}}},"templates":{"team-packages":null},"notification_endpoints":{"chat":null}}`)
	final := planned(later)
	if paths(final) != "repositories/mirror/settings templates/team-packages notification_endpoints/chat" {
		t.Fatal(final.Changes)
	}
	apply(true, later, final.Approval_sha256)
	if read("repositories/mirror/configuration", &shown); shown.Settings.Quota == nil || shown.Settings.Quota.MaxArtifacts != 9 || !strings.HasSuffix(shown.Settings.Upstream.URL, "/npm/live/") || shown.Settings.Cache.FreshSeconds != 30 {
		t.Error("the proxy's settings", shown.Settings)
	}
	var left struct{ Items []json.RawMessage }
	for _, list := range []string{"templates", "notifications/endpoints"} {
		if read(list, &left); len(left.Items) != 0 {
			t.Error("not deleted from", list, len(left.Items))
		}
	}
	if read("release-stages", &left); len(left.Items) != 1 {
		t.Error("the stage that the manifest does not name is gone")
	}

	// What cannot be changed is a conflict, and then nothing is changed.
	stuck := write("stuck.json", `{"version":2,"tenant":"`+identity.Tenant+`","repositories":{"apps":{"format":"pypi","access":"restricted"},"brand-new":{"format":"oci"}}}`)
	if p := planned(stuck); len(p.Conflicts) != 1 || p.Approval_sha256 != "" {
		t.Error("conflicts", p)
	}
	apply(false, stuck, strings.Repeat("b", 64))
	if w := mavenHTTP(t, s, admin, "GET", "/api/v1/repositories/brand-new/configuration", ""); w.Code != 404 {
		t.Error("a manifest with a conflict was applied in part", w.Code)
	}
	// Only an administrator of that tenant can use it.
	for name, token := range map[string]string{"reader": grantActor(t, d.OwnerDSN, identity.Tenant, "manifest-reader", "reader"), "stranger": grantActor(t, d.OwnerDSN, "manifest-other", "operator", "admin")} {
		administrator = client(name, token)
		if _, errs, err := run("configuration-plan", "--manifest", manifest); err == nil || !strings.Contains(errs, "not an administrator") {
			t.Error(name, err, errs)
		}
	}
}
