//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"github.com/jackc/pgx/v5"
)

// An origin's 404 is remembered for negative_seconds. A client that demands a
// recheck within that time, as pip does with every index request, while the
// origin is down must not change the answer: a file the origin removed stays
// absent although its old bytes are still held for the stale window, and a
// group keeps serving the member that has the package. Once the time is over,
// or when the origin refuses rather than fails, nobody knows whether the name
// is absent, and the proxy and its groups stop.
func TestRememberedAbsenceSurvivesAFailedRecheck(t *testing.T) {
	s, _, token, i := schemaServer(t)
	s.PrivateUpstreamNetworks = []string{"127.0.0.1/32"}
	var status atomic.Int32
	status.Store(200)
	var reads atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		code := int(status.Load())
		if code == 200 && !strings.HasSuffix(r.URL.Path, "/removed.txt") {
			code = 404
		}
		w.WriteHeader(code)
		if code == 200 {
			_, _ = w.Write([]byte("removed upstream\n"))
		}
	}))
	defer origin.Close()
	cache := store.CacheSettings{FreshSeconds: 600, NegativeSeconds: 600, StaleSeconds: 3600}
	for _, format := range []string{"generic", "maven", "npm", "pypi"} {
		settings := store.RepositorySettings{Cache: cache, Upstream: &upstream.Config{URL: origin.URL + "/" + format + "/", Networks: []string{"127.0.0.1/32"}}}
		if format == "pypi" {
			settings.PythonIndexFormat = "html"
		}
		mavenRepositories(t, s, i, store.Repository{Name: format + "-remote", Format: format, Mode: "proxy", Access: "tenant", Settings: settings},
			store.Repository{Name: format + "-local", Format: format, Mode: "hosted", Access: "tenant"})
		mavenRepositories(t, s, i, store.Repository{Name: format + "-group", Format: format, Mode: "group", Access: "tenant",
			Settings: store.RepositorySettings{Members: []string{format + "-remote", format + "-local"}}})
	}
	get := func(path string, recheck bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		if recheck {
			r.Header.Set("Cache-Control", "max-age=0")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	put := func(path, media string, body []byte) {
		t.Helper()
		r := httptest.NewRequest("PUT", path, strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", media)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code/100 != 2 {
			t.Fatal("publish", path, w.Code, w.Body.String())
		}
	}

	// Every hosted member holds a package the origin does not have.
	put("/r/generic-local/local.txt", "text/plain", []byte("local\n"))
	put("/r/maven-local/org/local/local/1.0/local-1.0.txt", "text/plain", []byte("local\n"))
	tarball := npmTarball(t, "local", "1.0.0", "module.exports = 1\n")
	document, _ := json.Marshal(map[string]any{"_id": "local", "name": "local", "dist-tags": map[string]string{"latest": "1.0.0"},
		"versions":     map[string]any{"1.0.0": map[string]any{"name": "local", "version": "1.0.0", "main": "index.js", "dist": map[string]string{"integrity": crypt.Integrity(tarball)}}},
		"_attachments": map[string]any{"local-1.0.0.tgz": map[string]any{"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tarball), "length": len(tarball)}}})
	put("/npm/npm-local/local", "application/json", document)
	file, wheel := pythonWheel(t, "local", "1.0.0", "", "value = 1\n")
	upload := "--cut\r\nContent-Disposition: form-data; name=\":action\"\r\n\r\nfile_upload\r\n--cut\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nlocal\r\n--cut\r\nContent-Disposition: form-data; name=\"version\"\r\n\r\n1.0.0\r\n" +
		"--cut\r\nContent-Disposition: form-data; name=\"content\"; filename=\"" + file + "\"\r\nContent-Type: application/octet-stream\r\n\r\n" + string(wheel) + "\r\n--cut--\r\n"
	r := httptest.NewRequest("POST", "/pypi/pypi-local/", strings.NewReader(upload))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=cut")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code/100 != 2 {
		t.Fatal("publish wheel", w.Code, w.Body.String())
	}
	const removed = "/r/generic-remote/removed.txt"
	grouped := []string{"/r/generic-group/local.txt", "/r/maven-group/org/local/local/1.0/local-1.0.txt", "/npm/npm-group/local", "/pypi/pypi-group/simple/local/"}

	if w := get(removed, false); w.Code != 200 || w.Body.String() != "removed upstream\n" {
		t.Fatal("the file while the origin has it", w.Code, w.Body.String())
	}
	status.Store(404)
	if w := get(removed, true); w.Code != 404 {
		t.Fatal("the file after the origin removed it", w.Code, w.Body.String())
	}
	for _, path := range grouped {
		if w := get(path, false); w.Code != 200 {
			t.Fatal("a package only the hosted member has", path, w.Code, w.Body.String())
		}
	}
	remembered := func() map[string]time.Time {
		t.Helper()
		found := map[string]time.Time{}
		if err := s.DB.Tx(context.Background(), i, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(context.Background(), `SELECT repository||' '||path,fresh_until FROM cratectl.retrievals WHERE state='negative' AND last_status=404 AND last_error=''`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var name string
				var until time.Time
				if err = rows.Scan(&name, &until); err != nil {
					return err
				}
				found[name] = until
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		return found
	}
	limits := remembered()
	if len(limits) < 5 {
		t.Fatal("remembered 404s", limits)
	}

	status.Store(503)
	for range 2 {
		before := reads.Load()
		if w := get(removed, true); w.Code != 404 || strings.Contains(w.Body.String(), "removed upstream") {
			t.Fatal("a recheck during the outage brought back a removed file", w.Code, w.Body.String())
		}
		for _, path := range grouped {
			if w := get(path, true); w.Code != 200 {
				t.Fatal("a recheck during the outage hid the hosted member's package", path, w.Code, w.Body.String())
			}
		}
		if reads.Load() == before {
			t.Fatal("no recheck reached the origin")
		}
	}
	for name, until := range remembered() {
		if !until.Equal(limits[name]) {
			t.Fatal("a failed recheck moved the limit of a remembered 404", name, limits[name], until)
		}
		delete(limits, name)
	}
	if len(limits) != 0 {
		t.Fatal("a failed recheck forgot a 404", limits)
	}

	// An origin that refuses is not an outage: the 404 no longer stands.
	status.Store(403)
	if w := get(removed, true); w.Code < 500 {
		t.Fatal("a recheck the origin refused", w.Code, w.Body.String())
	}
	// The time is over, and the origin is still down.
	status.Store(503)
	if err := s.DB.Tx(context.Background(), i, true, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE cratectl.retrievals SET fresh_until='epoch',stale_until=CASE WHEN state='negative' THEN 'epoch' ELSE stale_until END`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range append([]string{removed}, grouped...) {
		if w := get(path, path == removed); w.Code < 500 {
			t.Fatal("an origin that is down vouched for an absent name", path, w.Code, w.Body.String())
		}
	}
	// It returns, and the packages with it.
	status.Store(404)
	time.Sleep(2100 * time.Millisecond)
	for _, path := range grouped {
		if w := get(path, false); w.Code != 200 {
			t.Fatal("after the origin returned", path, w.Code, w.Body.String())
		}
	}
}
