//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// Lists and checks are bounded. What the caller may not see does not use up
// the bound, a list goes on in pages or says that it was cut, and a limit that
// a check depends on is refused when it is reached, not passed in silence.
func TestBoundedListsReachWhatTheCallerMaySee(t *testing.T) {
	p, done := newReplicationPair(t, "bounded-other")
	defer done()
	const closed = 70
	repositories := []store.Repository{{Name: "z-open", Format: "generic", Mode: "hosted", Access: "tenant"}, {Name: "other", Format: "generic", Mode: "hosted", Access: "tenant"}}
	for n := range closed {
		repositories = append(repositories, store.Repository{Name: fmt.Sprintf("closed-%02d", n), Format: "generic", Mode: "hosted", Access: "restricted"})
	}
	mavenRepositories(t, p.s, p.source, repositories...)
	for _, r := range repositories {
		if r.Name != "other" {
			mavenPut(t, p.s, p.sourceOwner, r.Name, "shared.bin", "the same bytes")
		}
	}
	digest := crypt.Digest([]byte("the same bytes"))
	writer := grantActor(t, p.ownerDSN, p.source.Tenant, "bounded-writer", "writer")
	call := func(want int, token, method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		w := mavenHTTP(t, p.s, token, method, "/api/v1/"+path, body)
		if w.Code != want {
			t.Fatal(method, path, w.Code, w.Body.String())
		}
		return w
	}

	// The writer may read the last of 71 places that hold the bytes.
	if w := call(201, writer, "PUT", "builds", `{"name":"shared","number":"1","modules":[{"id":"shared","artifacts":[{"name":"shared.bin","sha256":"`+digest+`"}]}]}`); !strings.Contains(w.Body.String(), `"repository":"z-open"`) {
		t.Error("the build names another place", w.Body.String())
	}
	graph := func(token string) (g store.Graph) {
		t.Helper()
		if err := json.Unmarshal(call(200, token, "GET", "graph?depth=2&digest="+digest, "").Body.Bytes(), &g); err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := graph(writer); !slices.Equal(g.StoredAt, []string{"z-open/shared.bin"}) || g.Truncated || len(g.ProducedBy) != 1 {
		t.Error("the writer's graph", g)
	}
	if g := graph(p.sourceOwner); len(g.StoredAt) != 64 || !g.Truncated {
		t.Error("the administrator's graph was cut and does not say so", len(g.StoredAt), g.Truncated)
	}

	owner, err := pgx.Connect(t.Context(), p.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(t.Context())
	if _, err := owner.Exec(t.Context(), `INSERT INTO cratectl.passkeys(tenant,id,actor,role,label,public_key,algorithm,sign_count,max_session_seconds) SELECT $1,'passkey-of-person-number'||lpad(n::text,4,'0'),'person-'||n,'reader','laptop','\x00',-7,0,3600 FROM generate_series(1,130) n`, p.source.Tenant); err != nil {
		t.Fatal(err)
	}
	type page struct {
		Passkeys []store.Passkey
		Next     string
	}
	passkeys := func(token, query string) (out page) {
		t.Helper()
		if err := json.Unmarshal(call(200, token, "GET", "passkeys"+query, "").Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	seen, cursor := map[string]bool{}, ""
	for n := range 4 {
		got := passkeys(p.sourceOwner, "?limit=40"+cursor)
		for _, k := range got.Passkeys {
			seen[k.Actor] = true
		}
		if want := []int{40, 40, 40, 10}[n]; len(got.Passkeys) != want || (got.Next == "") != (n == 3) {
			t.Fatal("page", n, len(got.Passkeys), got.Next != "")
		}
		if n == 0 {
			// The next page does not depend on the last passkey of this one.
			call(200, p.sourceOwner, "DELETE", "passkeys/"+got.Passkeys[39].ID, "")
		}
		cursor = "&cursor=" + url.QueryEscape(got.Next)
	}
	if len(seen) != 130 {
		t.Error("people whose passkeys an administrator saw", len(seen))
	}
	first := passkeys(p.sourceOwner, "")
	if len(first.Passkeys) != 100 || first.Next == "" {
		t.Error("the first page", len(first.Passkeys))
	}
	if own := passkeys(writer, ""); len(own.Passkeys) != 0 || own.Next != "" {
		t.Error("the writer sees passkeys of others", own)
	}
	for _, query := range []string{"?limit=0", "?limit=1001", "?limit=1&limit=2", "?actor=person-1", "?cursor=words"} {
		call(400, p.sourceOwner, "GET", "passkeys"+query, "")
	}
	call(400, writer, "GET", "passkeys?cursor="+url.QueryEscape(first.Next), "")

	if shown := string(runBrowserScript(t, passkeyPagesBrowserScript, p.base, p.sourceOwner)); strings.TrimSpace(shown) != `[100,29,100]` {
		t.Error("rows of the console's passkey pages", shown)
	}

	waiver := `{"vulnerability":"CVE-2026-0001","purl_prefix":"pkg:npm/words","reason":"not reached","expires_at":"` + time.Now().AddDate(0, 1, 0).UTC().Format(time.RFC3339) + `"}`
	call(200, p.sourceOwner, "PUT", "repositories/z-open/waivers/shared", waiver)
	if w := call(409, p.sourceOwner, "PUT", "repositories/other/waivers/shared", waiver); !strings.Contains(w.Body.String(), "another repository has a waiver with this ID") {
		t.Error("a waiver of another repository", w.Body.String())
	}
	if _, err := owner.Exec(t.Context(), `INSERT INTO cratectl.vulnerability_waivers(tenant,id,repository,vulnerability,purl_prefix,reason,expires_at,created_by) SELECT $1,'waiver-'||n,'z-open','CVE-2026-0002','pkg:npm/words','not reached',clock_timestamp()+CASE WHEN n<=999 THEN 1 ELSE -1 END*interval '1 day','operator' FROM generate_series(1,1100) n`, p.source.Tenant); err != nil {
		t.Fatal(err)
	}
	if w := call(409, p.sourceOwner, "PUT", "repositories/z-open/waivers/one-more", waiver); !strings.Contains(w.Body.String(), "1000 waivers that have not expired") {
		t.Error("a waiver beyond the bound", w.Body.String())
	}
	call(200, p.sourceOwner, "PUT", "repositories/z-open/waivers/shared", waiver)
	call(200, p.sourceOwner, "DELETE", "repositories/z-open/waivers/shared", "")
	call(200, p.sourceOwner, "PUT", "repositories/z-open/waivers/one-more", waiver)
}

// The administrator's passkey page: the first page, the next one, and back.
const passkeyPagesBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
const [base, admin] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
const rows = [];
try {
  const page = await browser.newPage();
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('link', {name: 'Passkeys'}).click();
  for (const button of ['', 'Next page', 'First page']) {
    if (button) await page.getByRole('button', {name: button}).click();
    await page.getByRole('button', {name: button === 'Next page' ? 'First page' : 'Next page'}).waitFor({timeout: 30000});
    await page.getByRole('cell', {name: 'laptop'}).first().waitFor({timeout: 30000});
    rows.push(await page.getByRole('cell', {name: 'laptop'}).count());
  }
} finally {
  await browser.close();
}
console.log(JSON.stringify(rows));
`
