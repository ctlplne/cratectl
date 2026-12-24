// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"ctlplne.dev/cratectl/internal/gomodule"
	"ctlplne.dev/cratectl/internal/store"
	"ctlplne.dev/cratectl/internal/upstream"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/tlog"
)

// goChecksumRelayLimit returns the largest answer to a checksum database
// request, or 0 for a path that the go command never sends.
func goChecksumRelayLimit(p string) int64 {
	if len(p) > 2048 {
		return 0
	}
	if p == "latest" {
		return 16 << 10
	}
	if record, ok := strings.CutPrefix(p, "lookup/"); ok {
		escaped, escapedVersion, ok := strings.Cut(record, "@")
		path, err := module.UnescapePath(escaped)
		version, versionErr := module.UnescapeVersion(escapedVersion)
		if !ok || err != nil || versionErr != nil {
			return 0
		}
		if _, err := gomodule.Canonical(path, version); err != nil {
			return 0
		}
		return 64 << 10
	}
	if tile, err := tlog.ParseTilePath(p); err == nil && tile.H == 8 && tile.Path() == p {
		if tile.L < 0 {
			return 0 // Record tiles are for auditors, not for the go command.
		}
		return int64(tile.W) * 32
	}
	return 0
}

// goChecksumGet reads from a checksum database.
func goChecksumGet(ctx context.Context, endpoint *upstream.Endpoint, p string) (*http.Response, error) {
	return goPersistentGet(ctx, func() (*http.Response, error) {
		return endpoint.Get(ctx, p, http.Header{"Accept": {"text/plain, application/octet-stream"}})
	}, true)
}

// goPersistentGet asks again, twice at most, if a source does not answer or,
// where that is wanted, is busy. One module takes many small reads, and the
// loss of any one fails the go command.
func goPersistentGet(ctx context.Context, get func() (*http.Response, error), retryBusy bool) (*http.Response, error) {
	for attempt := 1; ; attempt++ {
		response, err := get()
		refused := errors.Is(err, upstream.ErrDestination) || errors.Is(err, upstream.ErrRedirect) || errors.Is(err, upstream.ErrPath)
		busy := retryBusy && err == nil && (response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500)
		if err == nil && !busy || refused || attempt == 3 {
			return response, err
		}
		if err == nil {
			response.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 250 * time.Millisecond):
		}
	}
}

// goChecksumDatabase relays the checksum database that a Go proxy names as its
// authority, so that a go command that reaches nothing but cratectl can still
// check what it downloads. The command verifies the signed answers itself;
// cratectl neither vouches for them nor stores them. A group relays the
// database of its first proxy that names it. Any other database is unknown
// here, and the go command then asks it directly.
func (s *Server) goChecksumDatabase(w http.ResponseWriter, r *http.Request, i store.Identity, repo store.Repository, p string) {
	if r.Method != "GET" && r.Method != "HEAD" {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, 405, "method_not_allowed", "Read the checksum database with GET or HEAD.")
		return
	}
	name, request, _ := strings.Cut(p, "/")
	sources := []store.Repository{repo}
	if repo.Mode == "group" {
		sources = nil
		for _, member := range repo.Settings.Members {
			source, err := s.DB.Repository(r.Context(), i, member)
			if err != nil {
				respondErr(w, err)
				return
			}
			sources = append(sources, source)
		}
	}
	var authority *store.GoChecksumAuthority
	for _, source := range sources {
		if a := source.Settings.GoChecksumAuthority; a != nil && source.Mode == "proxy" {
			if known, _, _ := strings.Cut(a.VerifierKey, "+"); known == name {
				authority = a
				break
			}
		}
	}
	limit := goChecksumRelayLimit(request)
	if authority == nil || limit == 0 && request != "supported" {
		fail(w, 404, "checksum_database_unknown", "This repository names no such checksum database, or the request is not one of the go command's.")
		return
	}
	if request == "supported" {
		w.WriteHeader(http.StatusOK)
		return
	}
	// The go command reads many tiles at once, more than a tenant may fetch at
	// a time. They wait for each other: a refusal would fail the whole command.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	for !s.fillSlots.acquire(i.Tenant, time.Now()) {
		select {
		case <-ctx.Done():
			respondErr(w, store.ErrBusy)
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
	defer s.fillSlots.release(i.Tenant)
	credential, err := s.credential(i.Tenant, authority.Endpoint)
	if err != nil {
		respondErr(w, err)
		return
	}
	endpoint, err := upstream.New(authority.Endpoint, credential, s.PrivateUpstreamNetworks...)
	if err != nil {
		respondErr(w, err)
		return
	}
	defer endpoint.Close()
	response, err := goChecksumGet(ctx, endpoint, request)
	if err != nil {
		respondErr(w, errors.Join(errUpstream, err))
		return
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound || response.StatusCode == http.StatusGone {
		fail(w, response.StatusCode, "checksum_unknown", "The checksum database does not know this module version.")
		return
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	encoding := response.Header.Get("Content-Encoding")
	if err != nil || response.StatusCode != http.StatusOK || int64(len(data)) > limit || encoding != "" && encoding != "identity" {
		respondErr(w, errUpstream)
		return
	}
	media := "text/plain; charset=utf-8"
	if strings.HasPrefix(request, "tile/") {
		media = "application/octet-stream"
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" {
		_, _ = w.Write(data)
	}
}
