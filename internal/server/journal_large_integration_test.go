//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// The record of a large release names every file and is larger than a usual page
// of the journal. The list and the export carry it, so the history after it
// stays readable. A change whose record could not be exported is refused.
func TestJournalCarriesTheRecordOfALargeRelease(t *testing.T) {
	p, done := newReplicationPair(t, "large-journal-other")
	defer done()
	mavenRepositories(t, p.s, p.source, store.Repository{Name: "builds", Format: "generic", Mode: "hosted", Access: "tenant"})
	parts := []string{}
	for n := range 180 {
		path := fmt.Sprintf("%spart-%04d.bin", strings.Repeat("a-long-directory-name/", 88), n)
		mavenPut(t, p.s, p.sourceOwner, "builds", path, fmt.Sprint("part ", n))
		parts = append(parts, `{"repository":"builds","path":"`+path+`"}`)
	}
	if w := mavenHTTP(t, p.s, p.sourceOwner, "POST", "/api/v1/releases", `{"name":"large","version":"1.0","artifacts":[`+strings.Join(parts, ",")+`]}`); w.Code != 201 {
		t.Fatal("release", w.Code, w.Body.String())
	}
	// The list leaves out what the console could not load.
	if _, err := p.s.DB.Mutate(t.Context(), p.source, "", "", "words.recorded", func(pgx.Tx) (any, int, error) { return strings.Repeat("x", 2<<20), 200, nil }); err != nil {
		t.Fatal(err)
	}
	mavenPut(t, p.s, p.sourceOwner, "builds", "later.bin", "later")

	head, err := p.s.DB.JournalCheckpoint(t.Context(), p.source)
	if err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(t.TempDir(), "journal.jsonl")
	out, err := os.OpenFile(export, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	alone := 0
	for query := fmt.Sprintf("after=0&after_hash=&through=%d&through_hash=%s&limit=1000", head.Sequence, head.Hash); query != ""; {
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/audit/export?"+query, "")
		var page crypt.JournalPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil {
			t.Fatal("export", w.Code, w.Body.String())
		}
		if len(page.Items) == 1 {
			alone = max(alone, w.Body.Len())
		}
		if _, err := out.Write(w.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		query = ""
		if page.More {
			query = fmt.Sprintf("after=%d&after_hash=%s&through=%d&through_hash=%s&limit=1000", page.NextAfter, page.NextHash, head.Sequence, head.Hash)
		}
	}
	size, err := out.Seek(0, 1)
	if err != nil || out.Close() != nil {
		t.Fatal(err)
	}
	if alone <= 350<<10 {
		t.Fatal("the release's record did not have a page of its own", alone)
	}
	input, err := os.Open(export)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	receipt, err := crypt.VerifyJournalExport(t.Context(), input, crypt.JournalAnchor{Tenant: p.source.Tenant}, head, size)
	if err != nil || receipt.Events != head.Sequence {
		t.Fatal("offline verification", receipt, err)
	}
	// The console's audit page reads the list.
	listed, more := 0, true
	for after := int64(0); more; {
		var page struct {
			Items     []auditItem
			More      bool
			NextAfter int64 `json:"next_after"`
		}
		w := mavenHTTP(t, p.s, p.sourceOwner, "GET", "/api/v1/audit?after="+strconv.FormatInt(after, 10), "")
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) == 0 {
			t.Fatal("audit list after", after, w.Code, w.Body.String())
		}
		for _, e := range page.Items {
			if omitted := e.Omitted; (omitted != nil) != (e.Payload == "") || omitted != nil && (omitted.Kind != "words.recorded" || omitted.Bytes < 2<<20 || omitted.Actor != p.source.Actor || omitted.Time == "") {
				t.Error("listed record", e.Sequence, len(e.Payload), omitted)
			}
		}
		listed, after, more = listed+len(page.Items), page.NextAfter, page.More
	}
	if int64(listed) != head.Sequence {
		t.Error("events listed", listed, head.Sequence)
	}
	if shown := string(runBrowserScript(t, auditBrowserScript, p.base, p.sourceOwner)); !strings.Contains(shown, "words.recorded") || !strings.Contains(shown, "This record has 2.0 MiB. Read it in a complete journal export.") || !strings.Contains(shown, "release.created") {
		t.Error("the audit page", shown)
	}

	_, err = p.s.DB.Mutate(t.Context(), p.source, "", "", "words.changed", func(tx pgx.Tx) (any, int, error) {
		_, err := tx.Exec(t.Context(), `UPDATE cratectl.repositories SET access='restricted' WHERE name='builds'`)
		return strings.Repeat("x", crypt.MaxJournalPayload), 200, err
	})
	if err != store.ErrJournalRecord {
		t.Error("a change that no export could carry", err)
	}
	if r, err := p.s.DB.Repository(t.Context(), p.source, "builds"); err != nil || r.Access != "tenant" {
		t.Error("the refused change left something", r.Access, err)
	}
	if after, err := p.s.DB.JournalCheckpoint(t.Context(), p.source); err != nil || after != head {
		t.Error("the refused change was journaled", after, err)
	}
}

// The audit page, read to its end.
const auditBrowserScript = `
import {chromium} from 'PLAYWRIGHT';
const [base, admin] = process.argv.slice(2);
const browser = await chromium.launch({headless: true});
try {
  const page = await browser.newPage();
  await page.goto(base + '/console/');
  await page.getByLabel('Tenant credential').fill(admin);
  await page.getByRole('button', {name: 'Connect to installation'}).click();
  await page.getByRole('link', {name: 'Audit'}).click();
  for (let shown = ''; ;) {
    await page.waitForFunction(old => { const r = document.querySelector('[aria-label="Tenant audit events"]'); return r && r.innerText !== old; }, shown, {timeout: 30000});
    shown = await page.getByRole('region', {name: 'Tenant audit events'}).innerText();
    console.log(shown);
    const next = page.getByRole('button', {name: 'Next page'});
    if (!await next.count() || await next.isDisabled()) break;
    await next.click();
  }
} finally {
  await browser.close();
}
`
