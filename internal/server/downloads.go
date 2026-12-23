// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"ctlplne.dev/cratectl/internal/store"
)

// downloadLog gathers downloads and writes them in batches (ADR 0240). It
// holds a bounded number of rows: when it is full, the request that would add
// one writes the batch first, and fails if that is impossible.
type downloadLog struct {
	mu      sync.Mutex
	pending map[downloadKey]*store.Download
	expired map[string]time.Time
	// writing keeps one writer at a time, so that a failed batch returns
	// before the next is taken.
	writing sync.Mutex
	limit   int
	days    int
	direct  bool
}

type downloadKey struct{ tenant, repository, path, day, digest, actor string }

// downloadFlush is how often a server writes its gathered downloads.
const downloadFlush = 5 * time.Second

var errDownloadLog = errors.New("downloads cannot be recorded")

// ConfigureDownloadLog sets how many rows the log may gather, how many days
// daily records are kept, and whether each download is written before its
// first byte is sent instead.
func (s *Server) ConfigureDownloadLog(rows, days int, direct bool) error {
	if rows < 1 || rows > 1000000 || days < 1 || days > 3650 {
		return errors.New("the download log needs 1 to 1000000 rows and 1 to 3650 days")
	}
	s.downloads.limit, s.downloads.days, s.downloads.direct = rows, days, direct
	return nil
}

// beginsDownload reports whether a request will be sent a file from its
// first byte: not its headers, a later range, or word that it is unchanged.
func beginsDownload(r *http.Request, digest string, modified time.Time) bool {
	if r.Method != http.MethodGet {
		return false
	}
	if tags := r.Header.Get("If-None-Match"); tags != "" {
		if strings.TrimSpace(tags) == "*" || strings.Contains(tags, `"sha256:`+digest+`"`) {
			return false
		}
	} else if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !modified.Truncate(time.Second).After(since) {
		return false
	}
	span := r.Header.Get("Range")
	return span == "" || strings.HasPrefix(span, "bytes=0-")
}

// recordDownload notes one download.
func (s *Server) recordDownload(ctx context.Context, i store.Identity, repo, path, digest string) error {
	now := time.Now().UTC()
	entry := store.Download{Repository: repo, Path: path, Day: now.Format(time.DateOnly), Digest: digest, Actor: i.Actor, Downloads: 1, First: now, Last: now}
	log := &s.downloads
	if log.direct {
		if err := s.DB.RecordDownloads(ctx, i.Tenant, []store.Download{entry}); err != nil {
			return errDownloadLog
		}
		return nil
	}
	key := downloadKey{i.Tenant, repo, path, entry.Day, digest, i.Actor}
	if log.add(key, entry) {
		return nil
	}
	if err := s.FlushDownloads(ctx); err != nil || !log.add(key, entry) {
		return errDownloadLog
	}
	return nil
}

// add counts a download, or reports that the log has no room for its row.
func (l *downloadLog) add(key downloadKey, entry store.Download) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if known := l.pending[key]; known != nil {
		known.Downloads += entry.Downloads
		if entry.First.Before(known.First) {
			known.First = entry.First
		}
		if entry.Last.After(known.Last) {
			known.Last = entry.Last
		}
		return true
	}
	if len(l.pending) >= l.limit {
		return false
	}
	if l.pending == nil {
		l.pending = map[downloadKey]*store.Download{}
	}
	l.pending[key] = &entry
	return true
}

// FlushDownloads writes the gathered downloads. What cannot be written is
// gathered again, even above the limit, so that no download is lost while the
// process lives; new rows then wait.
func (s *Server) FlushDownloads(ctx context.Context) error {
	log := &s.downloads
	log.writing.Lock()
	defer log.writing.Unlock()
	log.mu.Lock()
	taken := log.pending
	log.pending = nil
	log.mu.Unlock()
	tenants := map[string][]store.Download{}
	for key, entry := range taken {
		tenants[key.tenant] = append(tenants[key.tenant], *entry)
	}
	var failed error
	for tenant, records := range tenants {
		if err := s.DB.RecordDownloads(ctx, tenant, records); err != nil {
			failed = err
			log.mu.Lock()
			if log.pending == nil {
				log.pending = map[downloadKey]*store.Download{}
			}
			for _, r := range records {
				key := downloadKey{tenant, r.Repository, r.Path, r.Day, r.Digest, r.Actor}
				if known := log.pending[key]; known != nil {
					known.Downloads += r.Downloads
					known.First = r.First
				} else {
					log.pending[key] = &r
				}
			}
			log.mu.Unlock()
			continue
		}
		s.expireDownloads(ctx, tenant)
	}
	return failed
}

// expireDownloads removes a tenant's old daily records at most once an hour.
func (s *Server) expireDownloads(ctx context.Context, tenant string) {
	log := &s.downloads
	if time.Since(log.expired[tenant]) < time.Hour {
		return
	}
	if removed, err := s.DB.ExpireDownloads(ctx, tenant, log.days, 10000); err == nil && removed < 10000 {
		if log.expired == nil {
			log.expired = map[string]time.Time{}
		}
		log.expired[tenant] = time.Now()
	}
}

// RunDownloadLog writes gathered downloads until ctx ends, and once more then.
func (s *Server) RunDownloadLog(ctx context.Context) {
	ticker := time.NewTicker(downloadFlush)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			last, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer done()
			_ = s.FlushDownloads(last)
			return
		case <-ticker.C:
			_ = s.FlushDownloads(ctx)
		}
	}
}

// downloadManagement serves a file's total to readers of its repository and
// the daily records to administrators.
func (s *Server) downloadManagement(w http.ResponseWriter, r *http.Request, i store.Identity, p string) bool {
	rest, total := strings.CutPrefix(p, "repositories/")
	repo, action, _ := strings.Cut(rest, "/")
	total = total && action == "downloads" && store.Name.MatchString(repo)
	if !total && p != "downloads" {
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(w, 405, "method_not_allowed", "Read downloads with GET.")
		return true
	}
	allowed := []string{"repository", "path", "digest", "actor", "from", "to", "limit", "cursor"}
	if total {
		allowed = []string{"path"}
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	for key, value := range values {
		if len(value) != 1 || !slices.Contains(allowed, key) {
			err = store.ErrConflict
		}
	}
	if err != nil || total && !ValidPath(values.Get("path")) {
		fail(w, 400, "invalid_query", "Use one of each of: "+strings.Join(allowed, ", ")+".")
		return true
	}
	if total {
		value, err := s.DB.DownloadTotal(r.Context(), i, repo, values.Get("path"))
		if err != nil {
			respondErr(w, err)
			return true
		}
		writeJSON(w, http.StatusOK, value)
		return true
	}
	q := store.DownloadQuery{Repository: values.Get("repository"), Path: values.Get("path"), Digest: values.Get("digest"), Actor: values.Get("actor"), From: values.Get("from"), To: values.Get("to"), Limit: 100}
	if raw := values.Get("limit"); raw != "" {
		q.Limit, err = strconv.Atoi(raw)
	}
	cursor := values.Get("cursor")
	values.Del("cursor")
	scope := "downloads\n" + i.Tenant + "\n" + i.CredentialHash + "\n" + values.Encode()
	if err == nil && cursor != "" {
		var position string
		if position, _, err = s.PaginationKey.Open(scope, cursor); err == nil {
			q.After = &store.Download{}
			err = json.Unmarshal([]byte(position), q.After)
		}
	}
	if err != nil {
		fail(w, 400, "invalid_query", "Use a limit from 1 to 1000 and the cursor of the page before, with the same filters.")
		return true
	}
	items, more, err := s.DB.Downloads(r.Context(), i, q)
	if err != nil {
		respondErr(w, err)
		return true
	}
	next := ""
	if more {
		last := items[len(items)-1]
		position, _ := json.Marshal(store.Download{Repository: last.Repository, Path: last.Path, Day: last.Day, Digest: last.Digest, Actor: last.Actor})
		if next, err = s.PaginationKey.Seal(scope, string(position), false); err != nil {
			respondErr(w, err)
			return true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "next": next})
	return true
}
