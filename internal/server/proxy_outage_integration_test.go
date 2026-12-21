//go:build integration

// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	crypt "ctlplne.dev/cratectl/internal/crypto"
	"ctlplne.dev/cratectl/internal/store"
	"github.com/jackc/pgx/v5"
)

// staleWindowCheck adds, beside an existing proxy, a proxy with the same
// settings that keeps no copy fresh and may serve copies stale for ten
// minutes, reaching the same source through a relay that can take it
// offline, trusting caFile's CA when the source is served over TLS. The
// relay presents the source as an origin that sends validators
// but no cache directives, as many public origins do, so the proxy's
// configured windows decide; a source's own no-cache or must-revalidate
// rightly rules out stale use. The stock client, given the new proxy's name,
// runs through it twice, which must revalidate at the source, and again with
// the source offline, which only the stale window can serve (ADR 0003). It
// returns the new proxy's name. The proxy, in the replica tenant of the
// pair's source installation, is observed at the source address: offline,
// it must answer from its stale window and never fail.
func staleWindowCheck(t *testing.T, p *replicationPair, proxy string, client func(name string)) string {
	t.Helper()
	s, admin, caFile := p.s, p.replica, p.caFile
	base, err := s.DB.Repository(context.Background(), admin, proxy)
	if err != nil || base.Mode != "proxy" || base.Settings.Upstream == nil {
		t.Fatal("a stale-window check needs an existing proxy", proxy, err)
	}
	source, err := url.Parse(base.Settings.Upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	origin := &url.URL{Scheme: source.Scheme, Host: source.Host}
	var offline atomic.Bool
	var directive atomic.Pointer[string]
	var reads, outageReads atomic.Int64
	var relayURL string
	forward := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(origin)
			r.Out.Host = origin.Host
		},
		// A redirect within the source stays behind the relay, as the
		// proxy requires of its source.
		ModifyResponse: func(response *http.Response) error {
			for _, header := range []string{"Cache-Control", "Expires", "Pragma"} {
				response.Header.Del(header)
			}
			if value := directive.Load(); value != nil {
				response.Header.Set("Cache-Control", *value)
			}
			if location := response.Header.Get("Location"); strings.HasPrefix(location, origin.String()+"/") {
				response.Header.Set("Location", relayURL+strings.TrimPrefix(location, origin.String()))
			}
			// Metadata that names the source by absolute URL names the relay,
			// as it would were the source served there.
			media := response.Header.Get("Content-Type")
			if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" ||
				!strings.Contains(media, "json") && !strings.Contains(media, "text/") && !strings.Contains(media, "xml") && !strings.Contains(media, "yaml") {
				return nil
			}
			body, err := io.ReadAll(io.LimitReader(response.Body, 64<<20))
			response.Body.Close()
			if err != nil {
				return err
			}
			body = bytes.ReplaceAll(body, []byte(origin.String()+"/"), []byte(relayURL+"/"))
			response.Body, response.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			response.Header.Set("Content-Length", strconv.Itoa(len(body)))
			return nil
		},
	}
	// The relay trusts the CA a secure source presents, as the proxy does.
	if caFile != "" {
		bundle, err := os.ReadFile(caFile)
		if err != nil {
			t.Fatal(err)
		}
		trust, err := crypt.UpstreamTrust(bundle)
		if err != nil {
			t.Fatal(err)
		}
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = trust
		forward.Transport = transport
	}
	forward.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		t.Logf("stale window relay: %s %s: %v", r.Method, r.URL.Path, err)
		w.WriteHeader(http.StatusBadGateway)
	}
	var journal []string
	var journalLock sync.Mutex
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		entry := r.Method + " " + r.URL.Path
		if r.Method == http.MethodPost && r.Body != nil {
			body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			r.Body = io.NopCloser(bytes.NewReader(body))
			entry += " " + strings.ReplaceAll(string(body), "\n", "|")
		}
		journalLock.Lock()
		journal = append(journal, entry)
		journalLock.Unlock()
		if offline.Load() {
			outageReads.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(relay.Close)
	relayURL = relay.URL
	config := *base.Settings.Upstream
	config.URL = relay.URL + source.Path
	if source.RawQuery != "" {
		config.URL += "?" + source.RawQuery
	}
	if config.CredentialRef != "" {
		credential, ok := s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef]
		if !ok {
			t.Fatal("the proxy's credential is not configured", config.CredentialRef)
		}
		config.CredentialRef += "-unfresh"
		credential.AllowedURL = relay.URL + source.Path
		s.UpstreamCredentials[admin.Tenant+"/"+config.CredentialRef] = credential
	}
	settings := base.Settings
	settings.Upstream = &config
	// A Python index and its files live under different URL prefixes.
	// Route both through the outage relay so a successful install cannot
	// fetch a wheel directly from the live origin behind it.
	if base.Format == "pypi" {
		settings.DownloadSources = slices.Clone(settings.DownloadSources)
		for n := range settings.DownloadSources {
			files := &settings.DownloadSources[n]
			u, err := url.Parse(files.URL)
			if err != nil || u.Scheme != source.Scheme || u.Host != source.Host || u.User != nil || u.RawQuery != "" {
				t.Fatal("the outage fixture requires a same-origin file source")
			}
			if files.CredentialRef != "" {
				credential, ok := s.UpstreamCredentials[admin.Tenant+"/"+files.CredentialRef]
				if !ok || !strings.HasPrefix(files.URL, credential.AllowedURL) {
					t.Fatal("missing file-source credential binding")
				}
				files.CredentialRef += "-files-unfresh-" + strconv.Itoa(n)
				credential.AllowedURL = relay.URL + u.Path
				s.UpstreamCredentials[admin.Tenant+"/"+files.CredentialRef] = credential
			}
			files.URL = relay.URL + u.Path
		}
	}
	// Absence stays cached for ten minutes, as under any production
	// setting: an outage cannot confirm that a name is still absent, and
	// clients that search several registries need the 404 to move on.
	settings.Cache = store.CacheSettings{StaleSeconds: 600, NegativeSeconds: 600, AllowNoStore: base.Settings.Cache.AllowNoStore}
	name := proxy + "-unfresh"
	mavenRepositories(t, s, admin, store.Repository{Name: name, Format: base.Format, Mode: "proxy", Access: base.Access, Settings: settings})
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		journalLock.Lock()
		for _, entry := range journal {
			t.Logf("stale window relay request: %.400s", entry)
		}
		journalLock.Unlock()
		_ = s.DB.Tx(context.Background(), admin, false, func(tx pgx.Tx) error {
			rows, err := tx.Query(context.Background(), `SELECT path,state,last_status,last_error FROM cratectl.retrievals WHERE repository=$1 AND state<>'ready' ORDER BY path LIMIT 20`, name)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var path, state, failure string
				var status int
				if rows.Scan(&path, &state, &status, &failure) == nil {
					t.Logf("stale window retrieval: %s %s %d %s", path, state, status, failure)
				}
			}
			return rows.Err()
		})
	})
	// Every response of the new proxy is recorded with its cache outcome.
	type answer struct {
		path, cache string
		status      int
		request     *http.Request
	}
	var answers []answer
	var answersLock sync.Mutex
	segment := "/" + name + "/"
	observe := func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, segment) {
			return false
		}
		replay := r.Clone(context.Background())
		recorder := &statusRecorder{ResponseWriter: w}
		s.ServeHTTP(recorder, r)
		answersLock.Lock()
		answers = append(answers, answer{r.URL.Path, recorder.Header().Get("X-Cratectl-Cache"), recorder.code(), replay})
		answersLock.Unlock()
		return true
	}
	previous := p.intercept.Load()
	p.intercept.Store(&observe)
	defer p.intercept.Store(previous)
	t.Logf("stale window: %s fills from its source", name)
	client(name)
	before := reads.Load()
	t.Logf("stale window: %s revalidates at its source", name)
	client(name)
	if reads.Load() == before {
		t.Fatal("a proxy that keeps nothing fresh served without revalidating", name)
	}
	offline.Store(true)
	answersLock.Lock()
	answers = nil
	answersLock.Unlock()
	t.Logf("stale window: %s serves with its source offline", name)
	client(name)
	if outageReads.Load() == 0 {
		t.Fatal("the stale-window run never reached the offline source", name)
	}
	answersLock.Lock()
	var stale []*http.Request
	seen := map[string]bool{}
	for _, a := range answers {
		if a.status >= 500 {
			t.Errorf("offline, %s answered %d for %s", name, a.status, a.path)
		}
		if a.cache == "stale" && (a.request.Method == http.MethodGet || a.request.Method == http.MethodHead) && !seen[a.request.URL.RequestURI()] {
			seen[a.request.URL.RequestURI()] = true
			stale = append(stale, a.request)
		}
	}
	answersLock.Unlock()
	if len(stale) == 0 {
		t.Fatal("offline, no response came from the stale window", name)
	}
	t.Logf("stale window: %s served %d stale responses offline", name, len(stale))
	// A source that answers must-revalidate forbids stale use: once each of
	// those copies is revalidated under it, an outage fails them as a gateway.
	mustRevalidate := "must-revalidate"
	directive.Store(&mustRevalidate)
	offline.Store(false)
	// Failed fills keep a short retry window, served from what they held;
	// revalidation starts once those windows end.
	var retry float64
	if err := s.DB.Tx(context.Background(), admin, false, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT COALESCE(EXTRACT(EPOCH FROM max(fresh_until)-clock_timestamp()),0)::float8 FROM cratectl.retrievals WHERE repository=$1 AND state='failed'`, name).Scan(&retry)
	}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Duration(retry*float64(time.Second)) + 100*time.Millisecond)
	replay := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r.Clone(context.Background()))
		return w
	}
	for _, r := range stale {
		if w := replay(r); w.Code >= 500 || w.Header().Get("X-Cratectl-Cache") == "stale" {
			t.Fatal("revalidating under must-revalidate", name, r.URL.Path, w.Code, w.Header().Get("X-Cratectl-Cache"))
		}
	}
	offline.Store(true)
	refused := 0
	for _, r := range stale {
		w := replay(r)
		if w.Header().Get("X-Cratectl-Cache") == "stale" {
			t.Errorf("offline, %s served %s stale although its source answered must-revalidate", name, r.URL.Path)
		}
		if w.Code >= 500 {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("offline under must-revalidate, every copy was still served", name)
	}
	t.Logf("stale window: %s refused %d of %d copies offline under must-revalidate", name, refused, len(stale))
	directive.Store(nil)
	offline.Store(false)
	return name
}

// statusRecorder notes the status a handler sends; Unwrap keeps flushing
// and hijacking available to it.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) code() int {
	if r.status == 0 {
		return http.StatusOK
	}
	return r.status
}
